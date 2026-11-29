# frozen_string_literal: true
module SecureHeaders
  class Middleware
    def initialize(app)
      @app = app
    end

    # merges the hash of headers into the current header set.
    def call(env)
      req = Rack::Request.new(env)
      recorder = Diagnostics.recorder_for(req)

      begin
        status, headers, response = @app.call(env)
      rescue => error
        recorder.failed!(nil, nil, error)
        raise
      end

      # Rack::Headers is available in Rack 3.x and later
      # So we should pull the headers into that structure if possible
      if defined?(Rack::Headers)
        headers = Rack::Headers[headers]
      end

      raw_cookies = headers["Set-Cookie"]
      cookie_config = nil

      begin
        config = SecureHeaders.config_for(req)
        cookie_config = config.cookies
        unless cookie_config == OPT_OUT
          cookie_config = override_secure(env, cookie_config)
          flag_cookies!(headers, cookie_config)
        end
        headers.merge!(SecureHeaders.header_hash_for(req))
      rescue => error
        recorder.failed!(raw_cookies, cookie_config, error)
        raise
      end

      recorder.completed!(headers, raw_cookies, cookie_config)
      [status, headers, response]
    end

    private

    # inspired by https://github.com/tobmatth/rack-ssl-enforcer/blob/6c014/lib/rack/ssl-enforcer.rb#L183-L194
    def flag_cookies!(headers, config)
      cookies = headers["Set-Cookie"]
      return unless cookies

      cookies_array = cookies.is_a?(Array) ? cookies : cookies.split("\n")
      secured_cookies = cookies_array.map { |cookie| SecureHeaders::Cookie.new(cookie, config).to_s }
      headers["Set-Cookie"] = cookies.is_a?(Array) ? secured_cookies : secured_cookies.join("\n")
    end

    # disable Secure cookies for non-https requests
    def override_secure(env, config = {})
      if scheme(env) != "https" && config != OPT_OUT
        config[:secure] = OPT_OUT
      end

      config
    end

    # derived from https://github.com/tobmatth/rack-ssl-enforcer/blob/6c014/lib/rack/ssl-enforcer.rb#L119
    def scheme(env)
      if env["HTTPS"] == "on" || env["HTTP_X_SSL_REQUEST"] == "on"
        "https"
      elsif env["HTTP_X_FORWARDED_PROTO"]
        env["HTTP_X_FORWARDED_PROTO"].split(",")[0]
      else
        env["rack.url_scheme"]
      end
    end
  end
end
