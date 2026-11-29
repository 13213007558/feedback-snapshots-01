# frozen_string_literal: true
require "spec_helper"

module SecureHeaders
  describe Diagnostics do
    before(:each) do
      reset_config
    end

    def https_env(path = "/logout")
      Rack::MockRequest.env_for("https://example.test#{path}", {})
    end

    def report_for(env)
      JSON.parse(JSON.generate(Diagnostics.for(Rack::Request.new(env))))
    end

    describe "clear-site-data reporting" do
      it "reports configured types as revoked when they were written" do
        Configuration.default { |config| config.clear_site_data = ["cache", "cookies"] }
        app = lambda { |env| [200, env, "ok"] }
        env = https_env

        Middleware.new(app).call(env)

        clear_site_data = report_for(env)["clear_site_data"]
        expect(clear_site_data["configured_types"]).to eq(%w(cache cookies))
        expect(clear_site_data["written_types"]).to eq(%w(cache cookies))
        expect(clear_site_data["revoked_types"]).to eq(%w(cache cookies))
        expect(clear_site_data["prepared_not_written_types"]).to eq([])
        expect(clear_site_data["status"]).to eq("revoked")
      end

      it "reports configured types as prepared but not written when the header is absent" do
        Configuration.default { |config| config.clear_site_data = ["cache", "cookies"] }
        app = lambda { |_env| raise "response generation failed" }
        env = https_env

        expect { Middleware.new(app).call(env) }.to raise_error(RuntimeError)

        report = report_for(env)
        clear_site_data = report["clear_site_data"]
        expect(report["response"]["completed"]).to be false
        expect(report["response"]["error_class"]).to eq("RuntimeError")
        expect(clear_site_data["written_types"]).to eq([])
        expect(clear_site_data["revoked_types"]).to eq([])
        expect(clear_site_data["prepared_not_written_types"]).to eq(%w(cache cookies))
        expect(clear_site_data["status"]).to eq("prepared_not_written")
      end

      it "reports a scope that was configured but not written when the header merge fails" do
        Configuration.default { |config| config.clear_site_data = ["cache", "cookies"] }
        app = lambda { |env| [200, env, "ok"] }
        env = https_env
        middleware = Middleware.new(app)

        allow(SecureHeaders).to receive(:header_hash_for).and_raise("header generation failed")

        expect { middleware.call(env) }.to raise_error("header generation failed")

        clear_site_data = report_for(env)["clear_site_data"]
        expect(clear_site_data["written_types"]).to eq([])
        expect(clear_site_data["prepared_not_written_types"]).to eq(%w(cache cookies))
      end

      it "reports no scope as not configured" do
        Configuration.default
        env = https_env

        Middleware.new(lambda { |e| [200, e, "ok"] }).call(env)

        clear_site_data = report_for(env)["clear_site_data"]
        expect(clear_site_data["status"]).to eq("not_configured")
      end

      it "reports unexpected types written by someone else" do
        Configuration.default
        app = lambda { |env| [200, env.merge(ClearSiteData::HEADER_NAME => %("storage")), "ok"] }
        env = https_env

        Middleware.new(app).call(env)

        clear_site_data = report_for(env)["clear_site_data"]
        expect(clear_site_data["unexpected_types"]).to eq(["storage"])
        expect(clear_site_data["status"]).to eq("unexpected_only")
      end
    end

    describe "cookie reporting" do
      before(:each) do
        Configuration.default do |config|
          config.cookies = { secure: true, httponly: true, samesite: { lax: true } }
        end
      end

      it "separates added attributes from attributes the cookie already had" do
        app = lambda do |env|
          [200, env.merge("Set-Cookie" => ["_session=secret; SameSite=None; Secure", "theme=dark"]), "ok"]
        end
        env = https_env

        Middleware.new(app).call(env)

        cookies = report_for(env)["cookies"]["cookies"]
        session = cookies.find { |cookie| cookie["name"] == "_session" }
        theme = cookies.find { |cookie| cookie["name"] == "theme" }

        expect(session["existing"]).to eq("secure" => true, "samesite" => "None")
        expect(session["preexisting"]).to eq("secure" => true, "samesite" => true)
        expect(session["applied"]).to eq("httponly" => "")
        expect(session["status"]).to eq("mixed")
        expect(session["conflicts"]).to eq("samesite" => { "configured" => "Lax", "existing" => "None" })

        expect(theme["existing"]).to eq({})
        expect(theme["applied"]).to eq("secure" => "", "httponly" => "", "samesite" => "Lax")
        expect(theme["conflicts"]).to eq({})
        expect(theme["status"]).to eq("added")
      end

      it "reports a cookie that already carried everything as already present" do
        app = lambda do |env|
          [200, env.merge("Set-Cookie" => "_session=secret; SameSite=Strict; Secure; HttpOnly"), "ok"]
        end
        env = https_env

        Middleware.new(app).call(env)

        cookie = report_for(env)["cookies"]["cookies"].first
        expect(cookie["applied"]).to eq({})
        expect(cookie["preexisting"]).to eq("secure" => true, "httponly" => true, "samesite" => true)
        expect(cookie["conflicts"]).to eq({})
        expect(cookie["status"]).to eq("already_present")
      end

      it "never records cookie values" do
        app = lambda do |env|
          [200, env.merge("Set-Cookie" => ["_session=super-secret-value; Path=/", "theme=also-secret"]), "ok"]
        end
        env = https_env

        Middleware.new(app).call(env)

        serialized = JSON.generate(Diagnostics.for(Rack::Request.new(env)))
        expect(serialized).to include("_session")
        expect(serialized).not_to include("super-secret-value")
        expect(serialized).not_to include("also-secret")
      end

      it "keeps cookies from other business logic visible by name and status" do
        app = lambda do |env|
          [200, env.merge("Set-Cookie" => ["session=abc", "marketing_campaign=spring"]), "ok"]
        end
        env = https_env

        Middleware.new(app).call(env)

        cookies = report_for(env)["cookies"]
        expect(cookies["count"]).to eq(2)
        expect(cookies["cookies"].map { |cookie| cookie["name"] }).to eq(%w(session marketing_campaign))
        expect(cookies["summary"]["added"]).to eq(2)
      end

      it "records cookies from a failed response as prepared, not applied" do
        app = lambda { |env| [200, env.merge("Set-Cookie" => "session=abc"), "ok"] }
        env = https_env
        middleware = Middleware.new(app)

        allow(SecureHeaders).to receive(:header_hash_for).and_raise("boom")

        expect { middleware.call(env) }.to raise_error("boom")

        cookies = report_for(env)["cookies"]
        expect(cookies["delivered"]).to be false
        expect(cookies["cookies"].first["name"]).to eq("session")
        expect(cookies["cookies"].first["applied"]).to eq({})
        expect(cookies["cookies"].first["prepared_not_written"]).to eq(
          "secure" => "", "httponly" => "", "samesite" => "Lax"
        )
        expect(cookies["cookies"].first["status"]).to eq("prepared_not_written")
      end

      it "records an app failure before any headers as prepared, not applied" do
        env = https_env
        middleware = Middleware.new(lambda { |_env| raise "app failed" })

        expect { middleware.call(env) }.to raise_error("app failed")

        cookies = report_for(env)["cookies"]
        expect(cookies["delivered"]).to be false
        expect(cookies["count"]).to eq(0)
      end
    end

    describe ".compare_headers" do
      it "reports what the normal response revoked that the failed response did not" do
        normal = {
          "Clear-Site-Data" => %("cache", "cookies"),
          "Set-Cookie" => ["sid=abc; Secure; HttpOnly; SameSite=Lax", "theme=dark"],
        }
        failed = { "Set-Cookie" => ["sid=abc", "theme=dark; Secure"] }

        comparison = Diagnostics.compare_headers(normal, failed)

        expect(comparison["clear_site_data"]["only_in_normal"]).to eq(%w(cache cookies))
        expect(comparison["clear_site_data"]["only_in_failed"]).to eq([])

        sid = comparison["cookies"].find { |cookie| cookie["name"] == "sid" }
        expect(sid["only_in_normal"]).to eq(%w(httponly samesite secure))
        expect(sid["only_in_failed"]).to eq([])

        theme = comparison["cookies"].find { |cookie| cookie["name"] == "theme" }
        expect(theme["only_in_failed"]).to eq(%w(secure))
      end

      it "does not include cookie values" do
        comparison = Diagnostics.compare_headers(
          { "Set-Cookie" => "sid=normal-secret" },
          { "Set-Cookie" => "sid=failed-secret" }
        )

        expect(JSON.generate(comparison)).not_to include("secret")
      end

      it "treats a missing failed header set as an empty response" do
        comparison = Diagnostics.compare_headers(
          { "Clear-Site-Data" => %("cookies"), "Set-Cookie" => "sid=abc; Secure" },
          nil
        )

        expect(comparison["clear_site_data"]["only_in_normal"]).to eq(["cookies"])
        expect(comparison["cookies"].first["only_in_normal"]).to eq(["secure"])
      end
    end

    describe "resilience" do
      it "does not break the response when diagnostics fail" do
        Configuration.default
        env = https_env
        middleware = Middleware.new(lambda { |e| [200, e, "ok"] })

        allow(Diagnostics).to receive(:prepared_clear_site_data).and_raise("diagnostics unavailable")

        status, _headers, body = middleware.call(env)

        expect(status).to eq(200)
        expect(body).to eq("ok")
        expect(report_for(env)["diagnostics_error"]).to eq("RuntimeError")
      end
    end
  end
end
