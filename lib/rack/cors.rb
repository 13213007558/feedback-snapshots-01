# frozen_string_literal: true

require 'logger'
require_relative 'cors/resources'
require_relative 'cors/resource'
require_relative 'cors/result'
require_relative 'cors/version'

module Rack
  class Cors
    HTTP_ORIGIN   = 'HTTP_ORIGIN'
    HTTP_X_ORIGIN = 'HTTP_X_ORIGIN'

    HTTP_ACCESS_CONTROL_REQUEST_METHOD  = 'HTTP_ACCESS_CONTROL_REQUEST_METHOD'
    HTTP_ACCESS_CONTROL_REQUEST_HEADERS = 'HTTP_ACCESS_CONTROL_REQUEST_HEADERS'

    PATH_INFO      = 'PATH_INFO'
    REQUEST_METHOD = 'REQUEST_METHOD'

    RACK_LOGGER = 'rack.logger'
    RACK_CORS   =
      # retaining the old key for backwards compatibility
      ENV_KEY = 'rack.cors'

    OPTIONS     = 'OPTIONS'

    DEFAULT_VARY_HEADERS = ['Origin'].freeze

    # A response to a preflight request can differ for every one of these
    # request headers, so shared caches must key on all of them as well.
    PREFLIGHT_VARY_HEADERS = [
      'Origin',
      'Access-Control-Request-Method',
      'Access-Control-Request-Headers'
    ].freeze

    def initialize(app, opts = {}, &block)
      @app = app
      @debug_mode = !!opts[:debug]
      @logger = @logger_proc = nil

      logger = opts[:logger]
      if logger
        if logger.respond_to? :call
          @logger_proc = opts[:logger]
        else
          @logger = logger
        end
      end

      return unless block_given?

      if block.arity == 1
        block.call(self)
      else
        instance_eval(&block)
      end
    end

    def debug?
      @debug_mode
    end

    def allow(&block)
      all_resources << (resources = Resources.new)

      if block.arity == 1
        block.call(resources)
      else
        resources.instance_eval(&block)
      end
    end

    def call(env)
      env[HTTP_ORIGIN] ||= env[HTTP_X_ORIGIN] if env[HTTP_X_ORIGIN]

      path = evaluate_path(env)

      add_headers = nil
      if env[HTTP_ORIGIN]
        debug(env) do
          ['Incoming Headers:',
           "  Origin: #{env[HTTP_ORIGIN]}",
           "  Path-Info: #{path}",
           "  Access-Control-Request-Method: #{env[HTTP_ACCESS_CONTROL_REQUEST_METHOD]}",
           "  Access-Control-Request-Headers: #{env[HTTP_ACCESS_CONTROL_REQUEST_HEADERS]}"].join("\n")
        end

        if env[REQUEST_METHOD] == OPTIONS && env[HTTP_ACCESS_CONTROL_REQUEST_METHOD]
          unless Rack::Utils.valid_path?(path)
            return [400, append_vary_headers({}, preflight_vary_headers(path)), []]
          end

          headers = process_preflight(env, path)
          headers = append_vary_headers(headers, preflight_vary_headers(path))
          debug(env) do
            "Preflight Headers:\n" +
              headers.collect { |kv| "  #{kv.join(': ')}" }.join("\n")
          end
          return [200, headers, []]
        else
          add_headers = process_cors(env, path)
        end
      else
        Result.miss(env, Result::MISS_NO_ORIGIN)
      end

      # The path was resolved before calling the app because env[PATH_INFO] gets
      # changed after that and it won't match the resource patterns anymore (at
      # least in rails 4.1.6).
      status, headers, body = @app.call env

      if add_headers
        headers = add_headers.merge(headers)
        debug(env) do
          add_headers.each_pair do |key, value|
            headers["x-rack-cors-original-#{key}"] = value if headers.key?(key)
          end
        end
      end

      # Vary header should ALWAYS mention Origin if there's ANY chance for the
      # response to be different depending on the Origin header value.
      # Better explained here: http://www.fastly.com/blog/best-practices-for-using-the-vary-header/
      headers = append_vary_headers(headers, resource_vary_headers_for_path(path))

      result = env[ENV_KEY]
      result.append_header(headers) if debug? && result

      [status, headers, body]
    end

    protected

    def debug(env, message = nil, &block)
      (@logger || select_logger(env)).debug(message, &block) if debug?
    end

    def select_logger(env)
      @logger = if @logger_proc
                  logger_proc = @logger_proc
                  @logger_proc = nil
                  logger_proc.call

                elsif defined?(Rails) && Rails.respond_to?(:logger) && Rails.logger
                  Rails.logger

                elsif env[RACK_LOGGER]
                  env[RACK_LOGGER]

                else
                  ::Logger.new(STDOUT).tap { |logger| logger.level = ::Logger::Severity::DEBUG }
                end
    end

    def evaluate_path(env)
      path = env[PATH_INFO]

      if path
        path = Rack::Utils.unescape_path(path)

        path = Rack::Utils.clean_path_info(path) if Rack::Utils.valid_path?(path)
      end

      path
    end

    # Preflight responses are generated from the request headers, so along with
    # any resource specific vary headers they must vary on every header the
    # decision depends on. This is applied to hits, misses and denied requests
    # alike so shared caches never serve a preflight result to another origin.
    def preflight_vary_headers(path)
      resource_headers = resource_vary_headers_for_path(path)
      return [] if resource_headers.empty?

      (PREFLIGHT_VARY_HEADERS + resource_headers).uniq
    end

    # The Origin header always has to be part of the vary conditions for a
    # resource that can produce CORS headers. A custom :vary list adds to it
    # rather than replacing it.
    def resource_vary_headers(resource)
      custom = resource.vary_headers || []
      (DEFAULT_VARY_HEADERS + custom).uniq
    end

    # A path can be configured in more than one allow block. Any of those
    # resources may end up handling the request, so the response has to vary on
    # the union of their conditions. Paths without any CORS rule are left alone
    # so ordinary internal responses keep their existing caching behaviour.
    def resource_vary_headers_for_path(path)
      return [] unless path && Rack::Utils.valid_path?(path)

      all_resources.flat_map { |r| r.resources_for_path(path) }.flat_map { |r| resource_vary_headers(r) }.uniq
    end

    # Merge our vary conditions into any vary header already set by the
    # application (e.g. Accept-Language and Accept-Encoding) without
    # duplicating field names. A '*' vary means the response must not be
    # reused at all, so it is left untouched.
    def append_vary_headers(headers, cors_vary_headers)
      return headers if cors_vary_headers.empty?

      key = headers.keys.find { |k| k.to_s.casecmp?('vary') } || 'vary'
      vary = headers[key]
      existing = vary ? [vary].flatten.flat_map { |v| v.split(/,\s*/) }.map(&:strip).reject(&:empty?) : []
      return headers if existing.include?('*')

      combined = existing.dup
      cors_vary_headers.each do |header|
        combined << header unless combined.any? { |h| h.casecmp?(header) }
      end
      headers[key] = combined.join(', ')
      headers
    end

    def all_resources
      @all_resources ||= []
    end

    def process_preflight(env, path)
      result = Result.preflight(env)

      resource, error = match_resource(path, env)
      unless resource
        result.miss(error)
        return {}
      end

      resource.process_preflight(env, result)
    end

    def process_cors(env, path)
      resource, error = match_resource(path, env)
      if resource
        Result.hit(env)
        cors = resource.to_headers(env)
        cors

      else
        Result.miss(env, error)
        nil
      end
    end

    def match_resource(path, env)
      origin = env[HTTP_ORIGIN]

      origin_matched = false
      all_resources.each do |r|
        next unless r.allow_origin?(origin, env)

        origin_matched = true
        found = r.match_resource(path, env)
        return [found, nil] if found
      end

      [nil, origin_matched ? Result::MISS_NO_PATH : Result::MISS_NO_ORIGIN]
    end
  end
end
