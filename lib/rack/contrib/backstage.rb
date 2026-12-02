# frozen_string_literal: true

module Rack
  # Rack::Backstage serves the contents of a maintenance page file whenever
  # that file exists. When the file is absent, requests pass through to the
  # wrapped application unchanged.
  #
  # Options:
  #
  #   :exempt_paths  Array of PATH_INFO values that stay reachable while the
  #                  maintenance page is active. Strings match exactly;
  #                  Regexp entries are matched against PATH_INFO.
  #   :disposition   Optional callable (or collector responding to <<) that
  #                  receives one Hash per request. The Hash identifies this
  #                  layer, whether it short-circuited, and whether the
  #                  downstream application was actually called.
  #
  # Example:
  #
  #   use Rack::Backstage, 'public/maintenance.html',
  #     :exempt_paths => ['/health', %r{\A/assets/}],
  #     :disposition => ->(entry) { logger.info(entry.inspect) }
  #
  class Backstage
    File = ::File

    def initialize(app, path, options = {})
      @app = app
      @file = File.expand_path(path)
      @exempt_paths = Array(options[:exempt_paths])
      @disposition = options[:disposition]
    end

    def call(env)
      if File.exist?(@file)
        if exempt?(env)
          response = @app.call(env)
          note(:pass, env, response[0], :maintenance_exempt)
          response
        else
          content = File.read(@file)
          length = content.bytesize.to_s
          note(:short_circuit, env, 503, :maintenance_page)
          [503, {'content-type' => 'text/html', 'content-length' => length}, [content]]
        end
      else
        response = @app.call(env)
        note(:pass, env, response[0], :no_maintenance_page)
        response
      end
    end

    private

    def exempt?(env)
      path = env['PATH_INFO'].to_s
      @exempt_paths.any? do |rule|
        rule.is_a?(Regexp) ? !!(rule =~ path) : rule == path
      end
    end

    def note(action, env, status, reason)
      return unless @disposition

      entry = {
        :layer => :backstage,
        :decision => action,
        :reason => reason,
        :status => status.to_i,
        :path => env['PATH_INFO'].to_s,
        :remote_addr => env['REMOTE_ADDR'],
        :downstream => action == :pass ? :called : :skipped
      }

      if @disposition.respond_to?(:call)
        @disposition.call(entry)
      else
        @disposition << entry
      end
    end
  end
end
