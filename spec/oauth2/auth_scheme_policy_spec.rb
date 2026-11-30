# frozen_string_literal: true

RSpec.describe OAuth2::AuthSchemePolicy do
  subject(:policy) { described_class.new(default: :request_body) }

  describe "#resolve" do
    it "uses the default when no scope matches" do
      expect(policy.resolve(app: "billing", grant_type: "client_credentials")).to eq(:request_body)
    end

    it "resolves a grant-type override" do
      policy.switch(scheme: :basic_auth, grant_type: "client_credentials")
      expect(policy.resolve(app: "billing", grant_type: "client_credentials")).to eq(:basic_auth)
      expect(policy.resolve(app: "reports", grant_type: "client_credentials")).to eq(:basic_auth)
    end

    it "resolves an application override" do
      policy.switch(scheme: :basic_auth, app: "billing")
      expect(policy.resolve(app: "billing", grant_type: "authorization_code")).to eq(:basic_auth)
      expect(policy.resolve(app: "reports", grant_type: "authorization_code")).to eq(:request_body)
    end

    it "prefers the application/grant cell over both broader scopes" do
      policy.switch(scheme: :basic_auth, app: "billing")
      policy.switch(scheme: :tls_client_auth, grant_type: "client_credentials")
      policy.switch(scheme: :request_body, app: "billing", grant_type: "client_credentials")

      expect(policy.resolve(app: "billing", grant_type: "client_credentials")).to eq(:request_body)
      expect(policy.resolve(app: "billing", grant_type: "authorization_code")).to eq(:basic_auth)
      expect(policy.resolve(app: "reports", grant_type: "client_credentials")).to eq(:tls_client_auth)
    end

    it "prefers the application over the grant type" do
      policy.switch(scheme: :basic_auth, app: "billing")
      policy.switch(scheme: :tls_client_auth, grant_type: "client_credentials")
      expect(policy.resolve(app: "billing", grant_type: "client_credentials")).to eq(:basic_auth)
    end

    it "accepts symbol scopes" do
      policy.switch(scheme: :basic_auth, app: :billing)
      expect(policy.resolve(app: "billing", grant_type: "client_credentials")).to eq(:basic_auth)
    end

    it "falls back to default when only one scope is given" do
      policy.switch(scheme: :basic_auth, app: "billing")
      expect(policy.resolve(app: "reports")).to eq(:request_body)
      expect(policy.resolve(grant_type: "client_credentials")).to eq(:request_body)
    end

    it "accepts constructor scopes" do
      configured = described_class.new(
        default: :request_body,
        apps: {"billing" => :basic_auth},
        grants: {"client_credentials" => :tls_client_auth},
        app_grants: {["billing", "authorization_code"] => :private_key_jwt}
      )

      expect(configured.resolve(app: "billing", grant_type: "authorization_code")).to eq(:private_key_jwt)
      expect(configured.resolve(app: "billing", grant_type: "client_credentials")).to eq(:basic_auth)
      expect(configured.resolve(app: "reports", grant_type: "client_credentials")).to eq(:tls_client_auth)
      expect(configured.resolve(app: "reports", grant_type: "authorization_code")).to eq(:request_body)
    end
  end

  describe "#switch" do
    it "changes only its own scope" do
      policy.switch(scheme: :basic_auth, app: "billing", grant_type: "client_credentials")
      expect(policy.resolve(app: "billing", grant_type: "client_credentials")).to eq(:basic_auth)
      expect(policy.resolve(app: "billing", grant_type: "authorization_code")).to eq(:request_body)
      expect(policy.resolve(app: "reports", grant_type: "client_credentials")).to eq(:request_body)
    end

    it "returns self" do
      expect(policy.switch(scheme: :basic_auth)).to be(policy)
    end
  end

  describe "#rollback" do
    it "removes a single application/grant cell" do
      policy.switch(scheme: :basic_auth, app: "billing", grant_type: "client_credentials")
      policy.switch(scheme: :basic_auth, grant_type: "client_credentials")

      policy.rollback(app: "billing", grant_type: "client_credentials")

      expect(policy.resolve(app: "billing", grant_type: "client_credentials")).to eq(:basic_auth)
    end

    it "removes all overrides for an application but not for another" do
      policy.switch(scheme: :basic_auth, app: "billing", grant_type: "client_credentials")
      policy.switch(scheme: :tls_client_auth, app: "billing")
      policy.switch(scheme: :basic_auth, app: "reports")
      policy.switch(scheme: :basic_auth, grant_type: "authorization_code")

      policy.rollback(app: "billing")

      expect(policy.resolve(app: "billing", grant_type: "client_credentials")).to eq(:request_body)
      expect(policy.resolve(app: "billing", grant_type: "authorization_code")).to eq(:basic_auth)
      expect(policy.resolve(app: "reports", grant_type: "client_credentials")).to eq(:basic_auth)
    end

    it "removes a grant override" do
      policy.switch(scheme: :basic_auth, grant_type: "client_credentials")
      policy.rollback(grant_type: "client_credentials")
      expect(policy.resolve(grant_type: "client_credentials")).to eq(:request_body)
    end

    it "removes every override but keeps the default" do
      policy.switch(scheme: :basic_auth, app: "billing")
      policy.switch(scheme: :tls_client_auth, grant_type: "client_credentials")

      policy.rollback

      expect(policy.default_scheme).to eq(:request_body)
      expect(policy.resolve(app: "billing", grant_type: "client_credentials")).to eq(:request_body)
      expect(policy.to_h[:apps]).to be_empty
      expect(policy.to_h[:grants]).to be_empty
      expect(policy.to_h[:app_grants]).to be_empty
    end
  end

  describe "#dup" do
    it "copies scopes without sharing later changes" do
      policy.switch(scheme: :basic_auth, app: "billing")
      copy = policy.dup
      policy.rollback(app: "billing")

      expect(copy.resolve(app: "billing")).to eq(:basic_auth)
      expect(policy.resolve(app: "billing")).to eq(:request_body)
    end
  end

  describe "#to_h" do
    it "snapshots the configured scopes" do
      policy.switch(scheme: :basic_auth, app: "billing")
      policy.switch(scheme: :tls_client_auth, grant_type: "client_credentials")
      policy.switch(scheme: :request_body, app: "billing", grant_type: "authorization_code")

      expect(policy.to_h).to eq(
        default: :request_body,
        apps: {"billing" => :basic_auth},
        grants: {"client_credentials" => :tls_client_auth},
        app_grants: {["billing", "authorization_code"] => :request_body}
      )
    end
  end

  describe "#inspect" do
    it "shows the scopes" do
      policy.switch(scheme: :basic_auth, app: "billing")
      expect(policy.inspect).to include("billing", "basic_auth")
    end
  end
end
