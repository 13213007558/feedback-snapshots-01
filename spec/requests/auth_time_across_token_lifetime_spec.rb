# frozen_string_literal: true

require "rails_helper"

# Pins `auth_time` across the whole credential lifetime: the authentication
# that authorized a grant, the code exchange, a refresh renewal, and a genuine
# reauthentication. OIDC Core 1.0 §2 defines `auth_time` as the time the
# End-User authenticated; a refresh re-issues the ID Token with a fresh `iat`
# but must keep asserting that original event, and must never substitute the
# resource owner's latest sign-in.
describe "auth_time across token issuance and renewal", type: :request do
  include ActiveSupport::Testing::TimeHelpers

  let(:authenticated_at) { Time.zone.at(1_700_000_000) }
  let(:user) { create :user, current_sign_in_at: authenticated_at }
  let!(:application) { create :application, scopes: "openid profile" }

  before do
    Doorkeeper.configure do
      optional_scopes :openid
      grant_flows %w[authorization_code refresh_token]
      use_refresh_token

      resource_owner_authenticator do
        session[:current_user] = params[:current_user] if params[:current_user].present?
        if params[:authenticated_at].present?
          session[:auth_time] = params[:authenticated_at]
        end

        User.find_by(id: session[:current_user])
      end

      skip_authorization { true }
    end

    Doorkeeper::OpenidConnect.configure do
      issuer "dummy"
      signing_key Doorkeeper::OpenidConnect.configuration.signing_key

      resource_owner_from_access_token { |token| User.find_by(id: token.resource_owner_id) }

      # The per-session source. At the token endpoint there is no session, so
      # a callback-based implementation would only see the latest sign-in.
      auth_time_from_session { |session, _request| session[:auth_time] }

      reauthenticate_resource_owner { |_owner, _return_to| redirect_to "/reauthenticate" }

      subject { |owner| owner.id }
    end
  end

  # Decode locally, exactly as a relying party would inspect the claims.
  def decoded_claims(response_body)
    JWT.decode(JSON.parse(response_body)["id_token"], nil, false).first
  end

  def authorize_code!(at:, max_age: nil)
    params = {
      response_type: "code",
      client_id: application.uid,
      redirect_uri: application.redirect_uri,
      scope: "openid profile",
      current_user: user.id,
      authenticated_at: at.iso8601,
    }
    params[:max_age] = max_age if max_age

    get "/oauth/authorize", params: params

    return :reauthentication_required if response.location.to_s.end_with?("/reauthenticate")

    Rack::Utils.parse_query(URI.parse(response.location).query)["code"]
  end

  def exchange!(code)
    post "/oauth/token", params: {
      grant_type: "authorization_code",
      code: code,
      client_id: application.uid,
      client_secret: application.plaintext_secret,
      redirect_uri: application.redirect_uri,
    }
  end

  def refresh!(refresh_token)
    post "/oauth/token", params: {
      grant_type: "refresh_token",
      refresh_token: refresh_token,
      client_id: application.uid,
      client_secret: application.plaintext_secret,
    }
  end

  it "keeps the original authentication time through issuance and renewal, then advances only on reauthentication" do
    issued = nil
    issued_refresh_token = nil

    travel_to authenticated_at do
      # 1. Issuance: the authorization interaction proves the authentication.
      exchange!(authorize_code!(at: authenticated_at))
      issued = decoded_claims(response.body)
      issued_refresh_token = JSON.parse(response.body)["refresh_token"]

      expect(issued["auth_time"]).to eq(authenticated_at.to_i)
      expect(issued["iat"]).to eq(authenticated_at.to_i)
    end

    # 2. Renewal: the clock moves a day, another device signs in more
    #    recently, and the RP refreshes. The new ID Token has a fresh `iat`
    #    but must keep asserting the original authentication.
    travel_to(authenticated_at + 1.day) do
      user.update!(current_sign_in_at: Time.zone.now)

      refresh!(issued_refresh_token)
      renewed = decoded_claims(response.body)

      expect(renewed["iat"]).to eq((authenticated_at + 1.day).to_i)
      expect(renewed["auth_time"]).to eq(authenticated_at.to_i)

      # The token row itself carries the proof forward for the next renewal.
      row = Doorkeeper::AccessToken.order(:id).last
      expect(row.auth_time).to eq(authenticated_at.to_i)
      expect(row.auth_time_captured).to be true
    end

    # 3. Reauthentication: the application raises its freshness requirement,
    #    the old session is rejected, and a real login produces a new
    #    authentication time.
    travel_to(authenticated_at + 2.days) do
      expect(authorize_code!(at: authenticated_at, max_age: 60))
        .to eq(:reauthentication_required)

      reauthenticated_at = Time.zone.now
      exchange!(authorize_code!(at: reauthenticated_at, max_age: 60))
      reauthenticated = decoded_claims(response.body)

      expect(reauthenticated["auth_time"]).to eq(reauthenticated_at.to_i)
      expect(reauthenticated["auth_time"]).to be > issued["auth_time"]
    end
  end

  context "when the application raises its freshness requirement" do
    it "treats the captured (old) time as authoritative and the owner's recent sign-in as irrelevant" do
      renewed_auth_time = nil

      travel_to authenticated_at do
        exchange!(authorize_code!(at: authenticated_at))
        @refresh_token = JSON.parse(response.body)["refresh_token"]
      end

      travel_to(authenticated_at + 1.day) do
        # The owner signed in elsewhere a moment ago; this is exactly the value
        # the legacy resource-owner callback would report.
        user.update!(current_sign_in_at: Time.zone.now)

        refresh!(@refresh_token)
        renewed = decoded_claims(response.body)
        renewed_auth_time = renewed["auth_time"]

        # New source: the preserved authentication event.
        expect(renewed_auth_time).to eq(authenticated_at.to_i)
        # Old source: the owner's latest sign-in, which is *not* this
        # credential's authentication time.
        expect(user.reload.current_sign_in_at.to_i).to eq((authenticated_at + 1.day).to_i)
        expect(renewed_auth_time).not_to eq(user.current_sign_in_at.to_i)
      end

      # Under a raised requirement, the preserved time decides freshness.
      travel_to(authenticated_at + 1.day + 30) do
        fresh_enough = Time.zone.now.to_i - renewed_auth_time
        expect(fresh_enough).to be > 60
      end
    end
  end

  context "when the source credential predates the feature" do
    it "records an explicit unknown on renewal instead of inventing a time" do
      legacy = travel_to(authenticated_at - 1.day) do
        create :access_token,
               application: application,
               resource_owner_id: user.id,
               scopes: "openid profile",
               use_refresh_token: true,
               expires_in: 30.days.to_i,
               auth_time: nil,
               auth_time_captured: false
      end

      travel_to(authenticated_at) do
        # A fresh sign-in on another device would tempt a callback-based
        # fallback to report `authenticated_at`; the renewal must not.
        user.update!(current_sign_in_at: Time.zone.now)

        refresh!(legacy.refresh_token)
        renewed = decoded_claims(response.body)

        expect(renewed).not_to include("auth_time")

        row = Doorkeeper::AccessToken.order(:id).last
        expect(row.auth_time).to be_nil
        expect(row.auth_time_captured).to be true
      end
    end
  end

  context "when the session records no authentication time" do
    it "captures an explicit unknown rather than falling back to the owner's sign-in" do
      travel_to authenticated_at do
        get "/oauth/authorize", params: {
          response_type: "code",
          client_id: application.uid,
          redirect_uri: application.redirect_uri,
          scope: "openid profile",
          current_user: user.id,
          # No `authenticated_at`: the session has nothing to prove.
        }
        code = Rack::Utils.parse_query(URI.parse(response.location).query)["code"]

        exchange!(code)
        issued = decoded_claims(response.body)

        expect(issued).not_to include("auth_time")

        row = Doorkeeper::AccessToken.order(:id).last
        expect(row.auth_time).to be_nil
        expect(row.auth_time_captured).to be true
      end
    end
  end

  context "with the implicit flow" do
    before do
      Doorkeeper.configure do
        optional_scopes :openid
        grant_flows %w[implicit_oidc]
        resource_owner_authenticator do
          session[:current_user] = params[:current_user] if params[:current_user].present?
          session[:auth_time] = params[:authenticated_at] if params[:authenticated_at].present?
          User.find_by(id: session[:current_user])
        end
        skip_authorization { true }
      end
    end

    it "records the authentication time that issued the token directly" do
      travel_to authenticated_at do
        get "/oauth/authorize", params: {
          response_type: "id_token",
          client_id: application.uid,
          redirect_uri: application.redirect_uri,
          scope: "openid profile",
          current_user: user.id,
          authenticated_at: authenticated_at.iso8601,
          nonce: "abc",
          state: "s",
        }

        id_token = Rack::Utils.parse_query(URI.parse(response.location).fragment)["id_token"]
        claims = JWT.decode(id_token, nil, false).first

        expect(claims["auth_time"]).to eq authenticated_at.to_i

        row = Doorkeeper::AccessToken.order(:id).last
        expect(row.auth_time).to eq authenticated_at.to_i
        expect(row.auth_time_captured).to be true
      end
    end
  end
end
