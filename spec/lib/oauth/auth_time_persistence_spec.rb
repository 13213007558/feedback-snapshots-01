# frozen_string_literal: true

require "rails_helper"

describe "auth_time persistence in the OAuth flows" do
  let(:user) { create :user, current_sign_in_at: Time.zone.at(1_000) }
  let(:application) { create :application, scopes: "openid profile" }
  let(:authenticated_at) { Time.zone.at(1_000) }

  describe Doorkeeper::OpenidConnect::OAuth::Authorization::Code do
    let(:pre_auth) do
      double(
        :pre_auth,
        client: Doorkeeper::OAuth::Client.new(application),
        redirect_uri: application.redirect_uri,
        scopes: Doorkeeper::OAuth::Scopes.from_string("openid profile"),
        nonce: "123456",
        code_challenge: nil,
        code_challenge_method: nil,
        custom_access_token_attributes: {},
        auth_time: authenticated_at,
        auth_time_captured: true,
      )
    end

    subject { Doorkeeper::OAuth::Authorization::Code.new(pre_auth, user) }

    it "stores the captured authentication time on the grant" do
      grant = subject.issue_token!

      expect(grant.auth_time).to eq authenticated_at.to_i
      expect(grant.auth_time_captured).to be true
    end
  end

  describe Doorkeeper::OpenidConnect::OAuth::AuthorizationCodeRequest do
    subject do
      Doorkeeper::OAuth::AuthorizationCodeRequest.new(server, grant, client).tap do |request|
        request.instance_variable_set "@response", response
        request.instance_variable_set "@access_token", token
      end
    end

    let(:server) { double }
    let(:client) { double }
    let(:grant) do
      create :access_grant, application: application, resource_owner_id: user.id,
                            scopes: "openid", auth_time: authenticated_at.to_i,
                            auth_time_captured: true,
                            openid_request: create(:openid_request, nonce: "123456")
    end
    let(:token) { create :access_token, application: application, resource_owner_id: user.id, scopes: "openid" }
    let(:response) { Doorkeeper::OAuth::TokenResponse.new token }

    it "copies the authentication time from the grant onto the access token" do
      subject.send :after_successful_response

      expect(token.reload.auth_time).to eq authenticated_at.to_i
      expect(token.auth_time_captured).to be true
    end

    it "keeps the claim on the ID Token it builds" do
      subject.send :after_successful_response

      expect(response.id_token.claims[:auth_time]).to eq authenticated_at.to_i
    end
  end

  describe Doorkeeper::OAuth::RefreshTokenRequest do
    let!(:source) do
      create :access_token, application: application, resource_owner_id: user.id,
                            scopes: "openid", use_refresh_token: true,
                            expires_in: 1.hour.to_i,
                            auth_time: authenticated_at.to_i, auth_time_captured: true
    end

    def refresh
      credentials = Struct.new(:uid, :secret).new(application.uid, application.plaintext_secret)
      request = Doorkeeper::OAuth::RefreshTokenRequest.new(
        Doorkeeper.configuration, source, credentials, { refresh_token: source.refresh_token }
      )
      request.authorize
    end

    it "carries the source's authentication time to the renewed token" do
      renewed = refresh.issued_token

      expect(renewed.id).not_to eq source.id
      expect(renewed.auth_time).to eq authenticated_at.to_i
      expect(renewed.auth_time_captured).to be true
    end
  end
end
