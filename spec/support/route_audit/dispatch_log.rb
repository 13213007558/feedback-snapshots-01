# frozen_string_literal: true

module RouteAudit
  class DispatchLog
    Record = Struct.new(:endpoint, :method, :path, :params, keyword_init: true)

    attr_reader :records

    def initialize
      @records = []
    end

    def record(endpoint, env)
      @records << Record.new(
        endpoint: endpoint.class.name,
        method: env[::Rack::REQUEST_METHOD],
        path: env[::Rack::PATH_INFO],
        params: snapshot(env[RouterParams::KEY])
      )
    end

    def clear
      @records.clear
    end

    def last
      @records.last
    end

    def empty?
      @records.empty?
    end

    private

    def snapshot(value)
      case value
      when Hash
        value.each_with_object({}) { |(key, item), output| output[key] = snapshot(item) }
      when Array
        value.map { |item| snapshot(item) }
      else
        value
      end
    end
  end

  module RouterParams
    KEY = "router.params"
  end

  class Action
    attr_reader :log

    def initialize(log)
      @log = log
    end

    def call(env)
      @log.record(self, env)
      [status, {"content-type" => "text/plain"}, [body(env)]]
    end

    private

    def status
      200
    end

    def body(env)
      "#{self.class.name} #{env.dig(RouterParams::KEY, :id)}"
    end
  end

  module Reports
    class Show < Action
    end

    class Approve < Action
    end

    # A deliberately protected endpoint: the request is dispatched, then the endpoint rejects it.
    class Export < Action
      private

      def status
        403
      end

      def body(_env)
        "export forbidden"
      end
    end
  end
end
