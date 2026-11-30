# frozen_string_literal: true

RSpec.describe OAuth2::AuthCodeRoundTrip do
  subject(:round_trip) do
    described_class.new(
      authorize_url: "https://auth.example.org/oauth/authorize?state=abc",
      state: "abc",
      auth_scheme: :request_body,
      auth_app: "billing",
      redirect_uri: "https://app.example.org/callback"
    )
  end

  describe "#to_h" do
    it "returns a persistable snapshot" do
      expect(round_trip.to_h).to eq(
        authorize_url: "https://auth.example.org/oauth/authorize?state=abc",
        state: "abc",
        auth_scheme: :request_body,
        auth_app: "billing",
        redirect_uri: "https://app.example.org/callback"
      )
    end
  end

  describe ".from_h" do
    it "rebuilds from symbol keys" do
      rebuilt = described_class.from_h(round_trip.to_h)
      expect(rebuilt.to_h).to eq(round_trip.to_h)
      expect(rebuilt.auth_scheme).to eq(:request_body)
    end

    it "rebuilds from string keys" do
      payload = round_trip.to_h.each_with_object({}) { |(key, value), hash| hash[key.to_s] = value.to_s }
      rebuilt = described_class.from_h(payload)

      expect(rebuilt.authorize_url).to eq(round_trip.authorize_url)
      expect(rebuilt.state).to eq("abc")
      expect(rebuilt.auth_scheme).to eq(:request_body)
      expect(rebuilt.auth_app).to eq("billing")
      expect(rebuilt.redirect_uri).to eq("https://app.example.org/callback")
    end

    it "raises KeyError when an attribute is missing" do
      payload = round_trip.to_h.reject { |key, _value| key == :state }
      expect { described_class.from_h(payload) }.to raise_error(KeyError, /state/)
    end
  end

  describe "#request_opts" do
    it "pins the scheme and application" do
      expect(round_trip.request_opts).to eq(auth_scheme: :request_body, auth_app: "billing")
    end

    it "omits a nil application" do
      without_app = described_class.new(authorize_url: "u", state: "s", auth_scheme: :basic_auth)
      expect(without_app.request_opts).to eq(auth_scheme: :basic_auth)
    end
  end

  describe "#inspect" do
    it "does not expose the client secret" do
      expect(round_trip.inspect).not_to include("secret")
    end
  end

  describe "#get_token" do
    it "delegates to the auth code strategy with this round trip" do
      client = instance_double(OAuth2::Client)
      strategy = instance_double(OAuth2::Strategy::AuthCode)
      allow(client).to receive(:auth_code).and_return(strategy)

      expect(strategy).to receive(:get_token).
        with("the-code", {"scope" => "read"}, {"refresh_token" => "r"}, round_trip: round_trip).
        and_return(:token)

      expect(round_trip.get_token(client, "the-code", {"scope" => "read"}, {"refresh_token" => "r"})).to eq(:token)
    end
  end
end
