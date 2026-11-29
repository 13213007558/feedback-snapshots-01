# frozen_string_literal: true
require "spec_helper"

module SecureHeaders
  describe Middleware do
    let(:app) { lambda { |env| [200, env, "app"] } }
    let(:cookie_app) { lambda { |env| [200, env.merge("Set-Cookie" => "foo=bar"), "app"] } }

    let(:middleware) { Middleware.new(app) }
    let(:cookie_middleware) { Middleware.new(cookie_app) }

    before(:each) do
      reset_config
      Configuration.default
    end

    it "sets the headers" do
      _, env = middleware.call(Rack::MockRequest.env_for("https://looocalhost", {}))
      expect_default_values(env)
    end

    it "respects overrides" do
      request = Rack::Request.new("HTTP_X_FORWARDED_SSL" => "on")
      SecureHeaders.override_x_frame_options(request, "DENY")
      _, env = middleware.call request.env
      expect(env[XFrameOptions::HEADER_NAME]).to eq("DENY")
    end

    it "uses named overrides" do
      Configuration.override("my_custom_config") do |config|
        config.csp[:script_src] = %w(example.org)
      end
      request = Rack::Request.new({})
      SecureHeaders.use_secure_headers_override(request, "my_custom_config")
      _, env = middleware.call request.env
      expect(env[ContentSecurityPolicyConfig::HEADER_NAME]).to match("example.org")
    end

    context "Rack::Headers conversion" do
      it "converts headers to Rack::Headers when Rack::Headers is defined" do
        if defined?(Rack::Headers)
          _, headers, = middleware.call(Rack::MockRequest.env_for("https://localhost", {}))
          expect(headers.is_a?(Rack::Headers)).to be true
        else
          skip "Rack::Headers is not defined in this version of Rack"
        end
      end

      it "keeps headers as a hash when Rack::Headers is not defined" do
        # Temporarily hide the Rack::Headers constant if it exists
        if defined?(Rack::Headers)
          hide_const("Rack::Headers")
        end

        _, headers, = middleware.call(Rack::MockRequest.env_for("https://localhost", {}))
        expect(headers.is_a?(Hash)).to be true
      end
    end

    context "cookies" do
      before(:each) do
        reset_config
      end
      context "cookies should be flagged" do
        it "flags cookies as secure" do
          Configuration.default { |config| config.cookies = { secure: true, httponly: OPT_OUT, samesite: OPT_OUT } }
          request = Rack::Request.new("HTTPS" => "on")
          _, env = cookie_middleware.call request.env
          expect(env["Set-Cookie"]).to eq("foo=bar; secure")
        end
      end

      it "allows opting out of cookie protection with OPT_OUT alone" do
        Configuration.default { |config| config.cookies = OPT_OUT }

        # do NOT make this request https. non-https requests modify a config,
        # causing an exception when operating on OPT_OUT. This ensures we don't
        # try to modify the config.
        request = Rack::Request.new({})
        _, env = cookie_middleware.call request.env
        expect(env["Set-Cookie"]).to eq("foo=bar")
      end

      context "cookies should not be flagged" do
        it "does not flags cookies as secure" do
          Configuration.default { |config| config.cookies = { secure: OPT_OUT, httponly: OPT_OUT, samesite: OPT_OUT }  }
          request = Rack::Request.new("HTTPS" => "on")
          _, env = cookie_middleware.call request.env
          expect(env["Set-Cookie"]).to eq("foo=bar")
        end
      end
    end

    context "cookies" do
      before(:each) do
        reset_config
      end
      it "flags cookies from configuration" do
        Configuration.default { |config| config.cookies = { secure: true, httponly: true, samesite: { lax: true } } }
        request = Rack::Request.new("HTTPS" => "on")
        _, env = cookie_middleware.call request.env

        expect(env["Set-Cookie"]).to eq("foo=bar; secure; HttpOnly; SameSite=Lax")
      end

      it "flags cookies with a combination of SameSite configurations" do
        cookie_middleware = Middleware.new(lambda { |env| [200, env.merge("Set-Cookie" => "_session=foobar\n_guest=true"), "app"] })

        Configuration.default { |config| config.cookies = { samesite: { lax: { except: ["_session"] }, strict: { only: ["_session"] } }, httponly: OPT_OUT, secure: OPT_OUT } }
        request = Rack::Request.new("HTTPS" => "on")
        _, env = cookie_middleware.call request.env

        expect(env["Set-Cookie"]).to match("_session=foobar; SameSite=Strict")
        expect(env["Set-Cookie"]).to match("_guest=true; SameSite=Lax")
      end

      it "keeps cookies as array after flagging if they are already an array" do
        cookie_middleware = Middleware.new(lambda { |env| [200, env.merge("Set-Cookie" => ["_session=foobar", "_guest=true"]), "app"] })

        Configuration.default { |config| config.cookies = { samesite: { lax: { except: ["_session"] }, strict: { only: ["_session"] } }, httponly: OPT_OUT, secure: OPT_OUT } }
        request = Rack::Request.new("HTTPS" => "on")
        _, env = cookie_middleware.call request.env

        expect(env["Set-Cookie"]).to match_array(["_session=foobar; SameSite=Strict", "_guest=true; SameSite=Lax"])
      end

      it "disables secure cookies for non-https requests" do
        Configuration.default { |config| config.cookies = { secure: true, httponly: OPT_OUT, samesite: OPT_OUT } }

        request = Rack::Request.new("HTTPS" => "off")
        _, env = cookie_middleware.call request.env
        expect(env["Set-Cookie"]).to eq("foo=bar")
      end

      it "sets the secure cookie flag correctly on interleaved http/https requests" do
        Configuration.default { |config| config.cookies = { secure: true, httponly: OPT_OUT, samesite: OPT_OUT } }

        request = Rack::Request.new("HTTPS" => "off")
        _, env = cookie_middleware.call request.env
        expect(env["Set-Cookie"]).to eq("foo=bar")

        request = Rack::Request.new("HTTPS" => "on")
        _, env = cookie_middleware.call request.env
        expect(env["Set-Cookie"]).to eq("foo=bar; secure")
      end
    end

    context "CSP report address migration" do
      # Two application pools share this process. Both happen to name their
      # CSP report group "csp-endpoint", but each pool has its own approved
      # report recipient. While ops migrates the report address, in-flight
      # requests must keep the binding their policy was processed with.
      let(:migration_app) do
        lambda do |env|
          if env["PATH_INFO"] == "/old-page"
            # The config change lands while this request is still in flight:
            # a named override carrying the new approved recipient.
            Configuration.override("migrated_report_address") do |config|
              config.reporting_endpoints = { "csp-endpoint" => "https://new.example.com/csp-reports" }
            end
          end
          [200, {}, "OK"]
        end
      end
      let(:migration_middleware) { Middleware.new(migration_app) }

      before(:each) do
        reset_config
        Configuration.default do |config|
          config.csp = {
            default_src: %w('self'),
            script_src: %w('self'),
            # legacy directive kept as a compat control: old clients that do
            # not understand Reporting-Endpoints still know where to report.
            report_uri: %w(https://old.example.com/legacy-csp-report),
            report_to: "csp-endpoint"
          }
          config.reporting_endpoints = { "csp-endpoint" => "https://old.example.com/csp-reports" }
        end
      end

      it "binds each response's report group to the recipient approved for the policy being processed" do
        # Request 1: started before (and finishes after) the config change.
        _, env1, = migration_middleware.call(Rack::MockRequest.env_for("https://example.com/old-page"))

        # Request 2: routed through the migrated policy.
        req2 = Rack::Request.new(Rack::MockRequest.env_for("https://example.com/page"))
        SecureHeaders.use_secure_headers_override(req2, "migrated_report_address")
        _, env2, = migration_middleware.call(req2.env)

        # Request 1 read the old policy: same group name, old approved recipient.
        expect(env1[ContentSecurityPolicyConfig::HEADER_NAME]).to include("report-to csp-endpoint")
        expect(env1[ReportingEndpoints::HEADER_NAME]).to eq('csp-endpoint="https://old.example.com/csp-reports"')
        # Compat control: the old-client-readable directive is still there.
        expect(env1[ContentSecurityPolicyConfig::HEADER_NAME]).to include("report-uri https://old.example.com/legacy-csp-report")

        # Request 2 read the migrated policy: same group name, new approved recipient.
        expect(env2[ContentSecurityPolicyConfig::HEADER_NAME]).to include("report-to csp-endpoint")
        expect(env2[ReportingEndpoints::HEADER_NAME]).to eq('csp-endpoint="https://new.example.com/csp-reports"')
      end

      it "lets a request carry its own endpoints so the header follows the policy being processed" do
        _, env1, = migration_middleware.call(Rack::MockRequest.env_for("https://example.com/old-page"))

        req2 = Rack::Request.new(Rack::MockRequest.env_for("https://example.com/page"))
        SecureHeaders.override_reporting_endpoints(req2, "csp-endpoint" => "https://new.example.com/csp-reports")
        _, env2, = migration_middleware.call(req2.env)

        expect(env1[ReportingEndpoints::HEADER_NAME]).to eq('csp-endpoint="https://old.example.com/csp-reports"')
        expect(env2[ContentSecurityPolicyConfig::HEADER_NAME]).to include("report-to csp-endpoint")
        expect(env2[ReportingEndpoints::HEADER_NAME]).to eq('csp-endpoint="https://new.example.com/csp-reports"')
      end
    end

    context "when disabled" do
      before(:each) do
        reset_config
        Configuration.disable!
      end

      it "does not set any headers" do
        _, env = middleware.call(Rack::MockRequest.env_for("https://localhost", {}))

        # Verify no security headers are set by checking all configured header classes
        Configuration::HEADERABLE_ATTRIBUTES.each do |attr|
          klass = Configuration::CONFIG_ATTRIBUTES_TO_HEADER_CLASSES[attr]
          # Handle CSP specially since it has multiple classes
          if attr == :csp
            expect(env[ContentSecurityPolicyConfig::HEADER_NAME]).to be_nil
            expect(env[ContentSecurityPolicyReportOnlyConfig::HEADER_NAME]).to be_nil
          elsif klass.const_defined?(:HEADER_NAME)
            expect(env[klass::HEADER_NAME]).to be_nil
          end
        end
      end

      it "does not flag cookies" do
        _, env = cookie_middleware.call(Rack::MockRequest.env_for("https://localhost", {}))
        expect(env["Set-Cookie"]).to eq("foo=bar")
      end
    end
  end
end
