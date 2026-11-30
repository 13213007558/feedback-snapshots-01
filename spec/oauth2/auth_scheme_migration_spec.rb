# frozen_string_literal: true

# Acceptance scenario for a rollback-able authentication migration.
#
# Two applications share the OAuth2 client wrapper but have separate policy
# scopes. Authorization-code round trips keep the scheme approved when they
# started, while machine grants follow the policy at call time. A rejected
# exchange must not be retried with the same credentials in another place.
RSpec.describe "authentication scheme migration" do
  let(:token_path) { "/oauth/token" }
  let(:policy) { OAuth2::AuthSchemePolicy.new(default: :request_body) }
  let(:requests) { [] }
  let(:stubs) do
    recorded = requests
    Faraday::Adapter::Test::Stubs.new do |stub|
      stub.get("/oauth/authorize") { |_env| [200, {}, "consent"] }
      stub.post(token_path) do |env|
        recorded << {
          authorization: env[:request_headers]["Authorization"],
          body: normalize_body(env[:body]),
        }
        if normalize_body(env[:body]).values.map(&:to_s).join.include?("reject_me")
          [401, {"Content-Type" => "application/json"}, JSON.dump(error: "invalid_client")]
        else
          [200, {"Content-Type" => "application/json"}, JSON.dump(access_token: "token-#{recorded.size}")]
        end
      end
    end
  end

  def client_for(app)
    adapter = stubs
    OAuth2::Client.new("#{app}-id", "#{app}-secret", site: "http://auth.example.org", auth_scheme_policy: policy, auth_app: app) do |builder|
      builder.adapter :test, adapter
    end
  end

  def normalize_body(body)
    parsed = body.is_a?(Hash) ? body : Rack::Utils.parse_nested_query(body.to_s)
    parsed.each_with_object({}) { |(key, value), normalized| normalized[key.to_s] = value }
  end

  def basic_header(app)
    OAuth2::Authenticator.encode_basic_auth("#{app}-id", "#{app}-secret")
  end

  it "migrates one application without changing an application that opted out" do
    billing = client_for("billing")
    reports = client_for("reports")

    billing.client_credentials.get_token
    expect(requests.last).to eq(
      authorization: nil,
      body: {"grant_type" => "client_credentials", "client_id" => "billing-id", "client_secret" => "billing-secret"}
    )

    policy.switch(app: "billing", grant_type: "client_credentials", scheme: :basic_auth)

    billing.client_credentials.get_token
    expect(requests.last).to eq(authorization: basic_header("billing"), body: {"grant_type" => "client_credentials"})

    reports.client_credentials.get_token
    expect(requests.last).to eq(
      authorization: nil,
      body: {"grant_type" => "client_credentials", "client_id" => "reports-id", "client_secret" => "reports-secret"}
    )
  end

  it "keeps the scheme of an authorization-code round trip that started before the migration" do
    billing = client_for("billing")
    trip = billing.auth_code.start(redirect_uri: "https://app.example.org/callback")
    expect(trip.auth_scheme).to eq(:request_body)

    # Deploy the migration while the user is at the authorization server.
    policy.switch(app: "billing", scheme: :basic_auth)

    billing.auth_code.get_token("code-1", {}, {}, round_trip: trip)
    expect(requests.last[:authorization]).to be_nil
    expect(requests.last[:body]).to include("client_id" => "billing-id", "client_secret" => "billing-secret")

    # A round trip that starts after the migration uses the new scheme.
    fresh_trip = billing.auth_code.start(redirect_uri: "https://app.example.org/callback")
    expect(fresh_trip.auth_scheme).to eq(:basic_auth)

    billing.auth_code.get_token("code-2", {}, {}, round_trip: fresh_trip)
    expect(requests.last).to eq(
      authorization: basic_header("billing"),
      body: {"grant_type" => "authorization_code", "code" => "code-2"}
    )
  end

  it "pins the scheme for callbacks that use authorize_url without start" do
    billing = client_for("billing")
    billing.auth_code.authorize_url(state: "legacy-state")

    policy.switch(app: "billing", grant_type: "authorization_code", scheme: :basic_auth)

    billing.auth_code.get_token("code-legacy", state: "legacy-state")
    expect(requests.last[:authorization]).to be_nil
    expect(requests.last[:body]).to include("client_id" => "billing-id", "client_secret" => "billing-secret")

    billing.auth_code.get_token("code-new")
    expect(requests.last[:authorization]).to eq(basic_header("billing"))
  end

  it "survives a round trip persisted across process boundaries" do
    billing = client_for("billing")
    persisted = billing.auth_code.start.to_h

    policy.switch(app: "billing", grant_type: "authorization_code", scheme: :basic_auth)

    OAuth2::AuthCodeRoundTrip.from_h(persisted).get_token(billing, "code-3")
    expect(requests.last[:authorization]).to be_nil
  end

  it "reports invalid_client once without moving credentials to another scheme" do
    billing = client_for("billing")
    policy.switch(app: "billing", grant_type: "client_credentials", scheme: :basic_auth)

    expect do
      billing.get_token({"grant_type" => "client_credentials", "scope" => "reject_me"})
    end.to raise_error(OAuth2::Error, /invalid_client/)

    expect(requests.size).to eq(1)
    expect(requests.first[:authorization]).to eq(basic_header("billing"))
    expect(requests.first[:body]).not_to include("client_secret")
  end

  it "does not retry after invalid_client even when raise_errors is false" do
    adapter = stubs
    billing = OAuth2::Client.new("billing-id", "billing-secret", site: "http://auth.example.org", raise_errors: false, auth_scheme_policy: policy, auth_app: "billing") do |builder|
      builder.adapter :test, adapter
    end

    response = billing.request(:post, token_path, body: {"grant_type" => "client_credentials", "scope" => "reject_me"})
    expect(response.status).to eq(401)
    expect(response.parsed["error"]).to eq("invalid_client")
    expect(requests.size).to eq(1)
  end

  it "returns the failed exchange without retrying when raise_errors is false" do
    adapter = stubs
    billing = OAuth2::Client.new("billing-id", "billing-secret", site: "http://auth.example.org", raise_errors: false, auth_scheme_policy: policy, auth_app: "billing") do |builder|
      builder.adapter :test, adapter
    end

    result = billing.get_token({"grant_type" => "client_credentials", "scope" => "reject_me"})
    expect(result).to be_a(OAuth2::AccessToken)
    expect(result.response.status).to eq(401)
    expect(requests.size).to eq(1)
    expect(requests.first[:body]).to include("client_id" => "billing-id", "client_secret" => "billing-secret")
  end

  it "rolls back only the scope it is given" do
    billing = client_for("billing")
    reports = client_for("reports")

    policy.switch(app: "billing", grant_type: "client_credentials", scheme: :basic_auth)
    policy.switch(app: "reports", grant_type: "client_credentials", scheme: :basic_auth)
    policy.switch(app: "billing", grant_type: "authorization_code", scheme: :basic_auth)

    policy.rollback(app: "billing", grant_type: "client_credentials")

    billing.client_credentials.get_token
    expect(requests.last[:authorization]).to be_nil

    reports.client_credentials.get_token
    expect(requests.last[:authorization]).to eq(basic_header("reports"))

    # billing's authorization-code override is still in place.
    billing.auth_code.get_token("code-4")
    expect(requests.last[:authorization]).to eq(basic_header("billing"))
  end

  it "allows a single exchange to override the policy without changing it" do
    billing = client_for("billing")
    policy.switch(app: "billing", grant_type: "client_credentials", scheme: :basic_auth)

    billing.client_credentials.get_token(auth_scheme: :request_body)
    expect(requests.last[:authorization]).to be_nil
    expect(requests.last[:body]).to include("client_secret" => "billing-secret")

    billing.client_credentials.get_token
    expect(requests.last[:authorization]).to eq(basic_header("billing"))
  end

  it "exchanges two applications' flows interleaved without mixing schemes" do
    billing = client_for("billing")
    reports = client_for("reports")

    billing_trip = billing.auth_code.start
    reports_trip = reports.auth_code.start

    policy.switch(app: "billing", grant_type: "authorization_code", scheme: :basic_auth)
    policy.switch(app: "billing", grant_type: "client_credentials", scheme: :basic_auth)

    billing.client_credentials.get_token
    expect(requests.last).to eq(authorization: basic_header("billing"), body: {"grant_type" => "client_credentials"})

    reports.client_credentials.get_token
    expect(requests.last[:authorization]).to be_nil

    reports.auth_code.get_token("reports-code", {}, {}, round_trip: reports_trip)
    expect(requests.last[:authorization]).to be_nil

    billing.auth_code.get_token("billing-code", {}, {}, round_trip: billing_trip)
    expect(requests.last[:authorization]).to be_nil

    billing.auth_code.get_token("billing-code-2")
    expect(requests.last).to eq(
      authorization: basic_header("billing"),
      body: {"grant_type" => "authorization_code", "code" => "billing-code-2"}
    )
  end

  it "keeps a stateless callback on the scheme captured by authorize_url" do
    billing = client_for("billing")
    billing.auth_code.authorize_url(redirect_uri: "https://app.example.org/callback")

    policy.switch(app: "billing", grant_type: "authorization_code", scheme: :basic_auth)
    policy.switch(app: "billing", grant_type: "client_credentials", scheme: :basic_auth)

    billing.auth_code.get_token("stateless-code", redirect_uri: "https://app.example.org/callback")
    expect(requests.last[:authorization]).to be_nil

    # The capture is consumed, so the next callback follows the current policy.
    billing.auth_code.get_token("stateless-code-2", redirect_uri: "https://app.example.org/callback")
    expect(requests.last[:authorization]).to eq(basic_header("billing"))
  end

  it "starts a round trip with an explicit scheme or generated state" do
    billing = client_for("billing")
    explicit = billing.auth_code.start({}, auth_scheme: :basic_auth)
    expect(explicit.auth_scheme).to eq(:basic_auth)
    expect(explicit.state).not_to be_empty
    expect(explicit.authorize_url).to include("state=#{explicit.state}")

    billing.auth_code.get_token("explicit-code", state: explicit.state)
    expect(requests.last[:authorization]).to eq(basic_header("billing"))

    blank = billing.auth_code.start(state: "")
    expect(blank.state).not_to be_empty
    expect(blank.auth_scheme).to eq(:request_body)
  end

  it "keeps legacy clients on their configured auth_scheme" do
    legacy = OAuth2::Client.new("legacy-id", "legacy-secret", site: "http://auth.example.org", auth_scheme: :request_body) do |builder|
      builder.adapter :test, stubs
    end

    legacy.client_credentials.get_token
    expect(requests.last).to eq(
      authorization: nil,
      body: {"grant_type" => "client_credentials", "client_id" => "legacy-id", "client_secret" => "legacy-secret"}
    )
  end
end
