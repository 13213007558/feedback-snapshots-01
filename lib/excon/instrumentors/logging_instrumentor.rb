module Excon
  class LoggingInstrumentor

    # Stand-in for Logger.new($stderr), matching Logger's default format, so
    # excon does not need to depend on the logger gem.
    module StderrLogger
      def self.info(message)
        timestamp = Time.now.strftime('%Y-%m-%dT%H:%M:%S.%6N')
        $stderr.write("I, [#{timestamp} ##{Process.pid}]  INFO -- : #{message}\n")
      end
    end

    def self.instrument(name, params = {})
      params = params.dup

      logger = params[:logger] || StderrLogger

      # reduce duplication/noise of output
      params.delete(:connection)
      params.delete(:stack)

      log_headers = params.delete(:log_headers)
      # when switched on with no list, use the standard subset; an explicit
      # nil asks for every header (still normalized by PrettyPrinter)
      logged_headers = if !log_headers
                         Excon::PrettyPrinter::UNFILTERED_HEADERS
                       elsif params.key?(:logged_headers)
                         params.delete(:logged_headers)
                       else
                         Utils::DEFAULT_LOGGED_HEADERS
                       end
      params.delete(:logger)

      if params.has_key?(:password)
        params[:password] = "REDACTED"
      end

      if params.has_key?(:headers) && !log_headers && params[:headers].has_key?('Authorization')
        params[:headers] = params[:headers].dup
        params[:headers]['Authorization'] = "REDACTED"
      end

      if name.include?('request')
        info = "request: " + params[:scheme] + "://" + File.join(params[:host], params[:path])

        if params[:query]
          info << "?"

          if params[:query].is_a?(Hash)
            info << params[:query].to_a.map { |key,value| "#{key}=#{value}" }.join('&')
          else
            info << params[:query]
          end
        end
      else
        response_type = name.split('.').last
        if params[:body]
          info = "#{response_type}: " + params[:body]
        end
      end

      if log_headers
        pretty = StringIO.new
        Excon::PrettyPrinter.pp(pretty, params, logged_headers: logged_headers)
        info = [info, pretty.string.chomp].reject { |part| part.nil? || part.empty? }.join("\n")
      end

      logger.info(info) if info && !info.empty?

      yield if block_given?
    end
  end
end
