require "helper"

# Mutant runs a method's mutations against the specs that describe that
# method, so list the methods these strict-callback specs exercise.
STRICT_METHODS = %w[callback_phase authenticate normal_callback strict_callback raw_info].freeze

describe "OmniAuth::Strategies::OAuth2 strict callback", :mutant_expression => STRICT_METHODS.map { |name| "OmniAuth::Strategies::OAuth2##{name}" } do
  # A strict strategy that fetches its profile with the new token, the way
  # the README's subclass does, with raw_info feeding the fetcher blocks.
  let(:strict_strategy) do
    Class.new(OmniAuth::Strategies::OAuth2) do
      option :name, "example"
      option :client_options, :site => "https://example.com"
      option :strict_callback, true

      uid { raw_info["id"] }
      info { {:name => raw_info["name"]} }
      extra { {"raw_info" => raw_info} }

      def raw_info
        @raw_info ||= access_token.get("/me").parsed
      end
    end
  end

  # A derived strategy without the new option, which keeps building the auth
  # hash from raw_info through the fetcher blocks, as provider gems do.
  let(:legacy_strategy) do
    Class.new(OmniAuth::Strategies::OAuth2) do
      option :name, "example"
      option :client_options, :site => "https://example.com"

      uid { raw_info["id"] }
      info { {:name => raw_info["name"]} }

      def raw_info
        @raw_info ||= access_token.get("/me").parsed
      end
    end
  end

  # What each request that reached the downstream app looked like. A failed
  # callback never reaches it: OmniAuth's failure endpoint answers instead.
  let(:seen) { [] }
  let(:app) do
    strategy_class = strategy
    snapshots = seen
    Rack::Builder.new do
      use OmniAuth::Test::PhonySession
      use strategy_class, "abc", "def"
      run lambda { |env|
        snapshots << {
          "auth" => env["omniauth.auth"]&.to_hash,
          "prior_user" => env["rack.session"]["current_user"],
        }
        [200, {}, ["ok"]]
      }
    end.to_app
  end
  # A sign-in stored for the "secret" state, plus a prior login the
  # callback must not disturb until the new identity is committed.
  let(:session) { {"omniauth.sign_ins" => {"secret" => {}}, "current_user" => "previous-user"} }

  around do |example|
    validation_phase = OmniAuth.config.request_validation_phase
    OmniAuth.config.request_validation_phase = nil
    example.run
  ensure
    OmniAuth.config.request_validation_phase = validation_phase
  end

  def stub_token(access_token)
    stub_request(:post, "https://example.com/oauth/token")
      .to_return(:status => 200, :body => JSON.generate("access_token" => access_token), :headers => {"Content-Type" => "application/json"})
  end

  def stub_profile(access_token, body, status: 200)
    stub_request(:get, "https://example.com/me")
      .with(:headers => {"Authorization" => "Bearer #{access_token}"})
      .to_return(:status => status, :body => JSON.generate(body), :headers => {"Content-Type" => "application/json"})
  end

  def callback(session)
    get "/auth/example/callback", {"code" => "code", "state" => "secret"}, "rack.session" => session
  end

  # How many profile requests carried the given bearer token. Uses
  # WebMock's request registry directly, so each attempt's credential can be
  # counted independently across the two callbacks sharing one session.
  def profile_requests(access_token)
    pattern = WebMock::RequestPattern.new(:get, "https://example.com/me")
      .with(:headers => {"Authorization" => "Bearer #{access_token}"})
    WebMock::RequestRegistry.instance.times_executed(pattern)
  end

  def token_requests
    WebMock::RequestRegistry.instance
      .times_executed(WebMock::RequestPattern.new(:post, "https://example.com/oauth/token"))
  end

  describe "a failed profile request followed by a successful callback" do
    let(:strategy) { strict_strategy }

    it "keeps the prior login on the failure and commits the new identity on the retry" do
      stub_token("first-token")
      # The request succeeds, but the profile carries no identity.
      stub_profile("first-token", {})

      callback(session)

      expect(last_request.env["omniauth.error.type"]).to eq(:missing_info)
      # The failure took the existing failure path, without an auth hash, and
      # the downstream app never ran.
      expect(last_response.headers["Location"]).to start_with("/auth/failure?message=missing_info")
      expect(last_request.env["omniauth.auth"]).to be_nil
      expect(seen).to eq([])
      # The failed attempt cleaned up its temporary sign-in, leaving the
      # prior login alone.
      expect(session["omniauth.sign_ins"]).to eq({})
      expect(session["current_user"]).to eq("previous-user")
      # The profile request used the token exchanged in this attempt.
      expect(profile_requests("first-token")).to eq(1)

      # A second sign-in over the same session, started after the failure.
      session["omniauth.sign_ins"] = {"secret" => {}}
      stub_token("second-token")
      stub_profile("second-token", {"id" => "new-user", "name" => "New User"})

      callback(session)

      expect(last_request.env["omniauth.error.type"]).to be_nil
      auth = seen.last["auth"]
      expect(auth["uid"]).to eq("new-user")
      expect(auth["info"]["name"]).to eq("New User")
      expect(auth["credentials"]["token"]).to eq("second-token")
      expect(seen.last["prior_user"]).to eq("previous-user")
      # Each profile request used its own attempt's token, never the other's.
      expect(profile_requests("second-token")).to eq(1)
      expect(profile_requests("first-token")).to eq(1)
      # The successful attempt also consumed its sign-in, keeping the prior
      # login in the session.
      expect(session["omniauth.sign_ins"]).to eq({})
      expect(session["current_user"]).to eq("previous-user")
      # Only the successful retry reached the app.
      expect(seen.size).to eq(1)
    end

    it "sets omniauth.auth only after the profile request succeeds" do
      stub_request(:post, "https://example.com/oauth/token").to_return do
        expect(seen).to be_empty
        {:status => 200, :headers => {"Content-Type" => "application/json"}, :body => JSON.generate("access_token" => "token")}
      end
      profile_requested = false
      stub_request(:get, "https://example.com/me").to_return do
        profile_requested = true
        # The app has not run yet: nothing is committed before the profile.
        expect(seen).to be_empty
        {:status => 200, :headers => {"Content-Type" => "application/json"}, :body => JSON.generate("id" => "u", "name" => "U")}
      end

      callback(session)

      expect(profile_requested).to be true
      expect(seen.size).to eq(1)
      expect(seen.last["auth"]["uid"]).to eq("u")
    end
  end

  describe "profile failure handling" do
    let(:strategy) { strict_strategy }

    it "fails with :missing_info when the profile is an empty hash" do
      stub_token("token")
      stub_profile("token", {})

      callback(session)

      expect(last_request.env["omniauth.error.type"]).to eq(:missing_info)
      expect(last_request.env["omniauth.error"]).to be_a(OmniAuth::Strategies::OAuth2::CallbackError)
      expect(last_request.env["omniauth.auth"]).to be_nil
      expect(seen).to eq([])
      expect(session["omniauth.sign_ins"]).to eq({})
    end

    it "fails with :missing_info when the profile lacks a uid or a name" do
      stub_token("token")
      stub_profile("token", {"name" => "No ID"})

      callback(session)

      expect(last_request.env["omniauth.error.type"]).to eq(:missing_info)
      expect(session["omniauth.sign_ins"]).to eq({})
    end

    it "fails with :invalid_credentials when the profile request is an OAuth2 error" do
      stub_token("token")
      stub_request(:get, "https://example.com/me").to_return(:status => 401, :body => '{"error":"invalid_token"}', :headers => {"Content-Type" => "application/json"})

      callback(session)

      expect(last_request.env["omniauth.error.type"]).to eq(:invalid_credentials)
      expect(last_request.env["omniauth.auth"]).to be_nil
      expect(seen).to eq([])
      expect(session["omniauth.sign_ins"]).to eq({})
    end

    it "fails with :timeout when the profile request times out" do
      stub_token("token")
      stub_request(:get, "https://example.com/me").to_timeout

      callback(session)

      expect(last_request.env["omniauth.error.type"]).to eq(:timeout)
      expect(last_request.env["omniauth.auth"]).to be_nil
      expect(seen).to eq([])
      expect(session["omniauth.sign_ins"]).to eq({})
    end

    it "fails with :failed_to_connect when the profile request cannot connect" do
      stub_token("token")
      stub_request(:get, "https://example.com/me").to_raise(SocketError.new("getaddrinfo: Name or service not known"))

      callback(session)

      expect(last_request.env["omniauth.error.type"]).to eq(:failed_to_connect)
      expect(last_request.env["omniauth.auth"]).to be_nil
      expect(seen).to eq([])
      expect(session["omniauth.sign_ins"]).to eq({})
    end

    it "routes a user-cancelled callback through the existing failure path and removes the sign-in" do
      get "/auth/example/callback", {"state" => "secret", "error" => "access_denied", "error_reason" => "user_denied"}, "rack.session" => session

      expect(last_request.env["omniauth.error.type"]).to eq(:user_denied)
      expect(last_request.env["omniauth.auth"]).to be_nil
      expect(seen).to eq([])
      expect(session["omniauth.sign_ins"]).to eq({})
      expect(session["current_user"]).to eq("previous-user")
      # No token or profile request is made for a cancelled sign-in.
      expect(token_requests).to eq(0)
      expect(profile_requests("token")).to eq(0)
    end
  end

  describe "a strict base strategy that does not override raw_info" do
    let(:strategy) do
      Class.new(OmniAuth::Strategies::OAuth2) do
        option :name, "example"
        option :client_options, :site => "https://example.com"
        option :strict_callback, true
      end
    end

    it "fails with :missing_info after exchanging the token, without a profile request" do
      stub_token("token")

      callback(session)

      expect(last_request.env["omniauth.error.type"]).to eq(:missing_info)
      expect(last_request.env["omniauth.auth"]).to be_nil
      expect(seen).to eq([])
      expect(session["omniauth.sign_ins"]).to eq({})
      # The token exchange happened; the nil raw_info made no profile call.
      expect(token_requests).to eq(1)
      expect(profile_requests("token")).to eq(0)
    end
  end

  describe "without the new option" do
    let(:strategy) { legacy_strategy }

    it "publishes the auth hash built from raw_info through the normal callback" do
      stub_token("token")
      stub_profile("token", {"id" => "legacy-user", "name" => "Legacy"})

      callback(session)

      expect(last_request.env["omniauth.error.type"]).to be_nil
      auth = seen.last["auth"]
      expect(auth["uid"]).to eq("legacy-user")
      expect(auth["info"]["name"]).to eq("Legacy")
      expect(auth["credentials"]["token"]).to eq("token")
      # The single profile request still uses this callback's token.
      expect(profile_requests("token")).to eq(1)
      expect(session["omniauth.sign_ins"]).to eq({})
    end

    it "does not treat an empty profile as a strict failure" do
      stub_token("token")
      stub_profile("token", {})

      callback(session)

      expect(last_request.env["omniauth.error.type"]).to be_nil
      expect(seen.last["auth"]["credentials"]["token"]).to eq("token")
    end
  end
end
