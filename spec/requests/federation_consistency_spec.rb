# frozen_string_literal: true

require "rails_helper"
require "jwt"
require_relative "../acceptance/federation_registry"
require_relative "../acceptance/chain_verifier"

# Federation-consistency acceptance driven against the dummy application over real
# HTTP. The gem serves a single issuer here, so the two logical tenants are
# modelled by a host-side Federation::Registry (the same policy object the
# offline harness uses); every artifact the policy judges is fetched from the
# running engine — WebFinger JRD, the OIDC discovery document, the live JWKS and
# a genuinely issued ID Token.
#
# The companion offline runnable (spec/acceptance/federation_consistency_check.rb)
# covers the per-tenant multi-issuer case without needing a database; this spec
# pins the same trust rules against the engine's actual endpoints.
describe "Federation consistency across discovery, approval and issuance", type: :request do
  # Mirror of the host identity-platform registry for the duration of one run.
  # Both tenants are served by the dummy issuer ("dummy"), distinguished by
  # their confirmed login domains, users and approved clients.
  let(:issuer) { "dummy" }
  let(:user_a) { create :user }
  let(:user_b) { create :user }
  let(:app_a) { create :application }
  let(:app_b) { create :application }

  let(:registry) do
    Federation::Registry.new([
      Federation::Tenant.new(
        id: "tenant-a",
        display_name: "Acme Co (legacy host: legacy-id-login-b.example)",
        issuer: issuer,
        confirmed_domains: %w[login.a.example acme.example],
        pending_domains: %w[acme-alias.example],
        approved_client_uids: [app_a.uid],
        users: [mirror_user(user_a, "tenant-a")],
      ),
      Federation::Tenant.new(
        id: "tenant-b",
        display_name: "Banyan Group",
        issuer: issuer,
        confirmed_domains: %w[login.b.example],
        pending_domains: %w[banyan-alias.example],
        approved_client_uids: [app_b.uid],
        users: [mirror_user(user_b, "tenant-b")],
      ),
    ])
  end
  let(:verifier) { Federation::ChainVerifier.new(registry) }

  # The registry only needs the surface the verifier reads: an id (to match the
  # token's resource owner) and the subject the dummy OIDC config mints
  # (`resource_owner.id`, see the dummy initializer's `subject` block).
  def mirror_user(user, _tenant_id)
    Struct.new(:id, :subject).new(user.id, user.id.to_s)
  end

  before do
    # Password grant gives a deterministic, session-free ID Token over HTTP,
    # mirroring spec/requests/password_grant_id_token_spec.rb. The OIDC block
    # stays on the dummy initializer (issuer "dummy"); only Doorkeeper's grant
    # configuration is narrowed for these examples and reset by rails_helper.
    Doorkeeper.configure do
      optional_scopes :openid
      grant_flows %w[password]
      resource_owner_from_credentials do
        User.find_by(id: params[:user_id])
      end
    end
  end

  # Issues a real ID Token through the token endpoint for the given client/user.
  def issue_id_token(application, user)
    post "/oauth/token", params: {
      grant_type: "password",
      scope: "openid",
      user_id: user.id,
      client_id: application.uid,
      client_secret: application.plaintext_secret,
    }
    expect(response).to have_http_status(:ok)
    data = JSON.parse(response.body)
    expect(data["id_token"]).to be_present
    data["id_token"]
  end

  # Verifies a JWT the way a relying party must: against the engine's live JWKS
  # endpoint, matching the published kid and pinning the advertised algorithm.
  def verify_against_live_jwks(id_token)
    get "/oauth/discovery/keys"
    expect(response).to have_http_status(:ok)
    jwks = JSON.parse(response.body).fetch("keys")

    _payload, header = JWT.decode(id_token, nil, false)
    entry = jwks.find { |key| key["kid"] == header["kid"] }
    expect(entry).to be_present

    jwk = JWT::JWK.import(entry.transform_keys(&:to_sym))
    JWT.decode(id_token, jwk.verify_key, true, algorithms: [entry["alg"]])
    Federation::SignatureResult.new(
      valid: true, by_kid: true,
      detail: "verified with JWKS kid #{entry["kid"]} (#{entry["alg"]})",
    )
  end

  def attempt_for(domain:, expected_tenant_id:, client:, user:, discovered_issuer:, id_token:)
    payload, header = JWT.decode(id_token, nil, false)
    Federation::Attempt.new(
      label: domain, resource: "acct:user@#{domain}", domain: domain,
      expected_tenant_id: expected_tenant_id, discovered_issuer: discovered_issuer,
      client_uid: client.uid, user_id: user.id, id_token: id_token,
      decoded_payload: payload, decoded_header: header,
    )
  end

  # Host WebFinger gate: the engine's endpoint answers for any resource, so the
  # platform only publishes an issuer JRD for a currently confirmed domain.
  def discover(resource)
    domain = Federation::Registry.domain_from_resource(resource)
    tenant = registry.tenant_for_domain(domain)
    [200, { "subject" => resource,
            "links" => [{ "rel" => Federation::ChainVerifier::WEBFINGER_REL,
                          "href" => tenant.issuer }] }]
  rescue Federation::UnknownDomain => e
    [404, { "error" => "unknown_or_unconfirmed_domain", "detail" => e.message }]
  end

  describe "WebFinger and discovery" do
    it "publishes the OIDC issuer relation for a confirmed alias" do
      get "/.well-known/webfinger", params: { resource: "acct:ada@acme.example" }
      expect(response).to have_http_status(:ok)
      expect(response.media_type).to eq "application/jrd+json"
      body = JSON.parse(response.body)
      expect(body.dig("links", 0, "rel"))
        .to eq "http://openid.net/specs/connect/1.0/issuer"
      expect(body.dig("links", 0, "href")).to eq issuer
    end

    it "serves a discovery document whose issuer and JWKS agree with the token" do
      get "/.well-known/openid-configuration"
      expect(response).to have_http_status(:ok)
      metadata = JSON.parse(response.body)
      expect(metadata["issuer"]).to eq issuer
      expect(metadata["jwks_uri"]).to end_with "/oauth/discovery/keys"
      expect(metadata["id_token_signing_alg_values_supported"]).to eq ["RS256"]
    end

    it "fails closed for a pending alias and a display-name-only host" do
      expect(discover("acct:ada@acme-alias.example").first).to eq 404
      expect(discover("acct:ada@legacy-id-login-b.example").first).to eq 404
    end
  end

  describe "full chain before and after a local configuration change" do
    it "keeps the untouched login complete and stops the revoked alias login" do
      # --- before the change: the confirmed-alias login is a complete chain ---
      id_token = issue_id_token(app_a, user_a)
      status, body = discover("acct:ada@acme.example")
      expect(status).to eq 200
      discovered_issuer = body.dig("links", 0, "href")

      signature = verify_against_live_jwks(id_token)
      attempt = attempt_for(
        domain: "acme.example", expected_tenant_id: "tenant-a",
        client: app_a, user: user_a, discovered_issuer: discovered_issuer,
        id_token: id_token,
      )
      complete, links = verifier.verify(attempt, signature)
      expect(complete).to be(true)
      expect(links.map(&:ok)).to all(be true)

      # --- the local change: withdraw the alias and de-authorize the client ---
      registry["tenant-a"].revoke_domain("acme.example")
      registry["tenant-a"].revoke_client(app_a.uid)

      # Discovery now fails closed against the live registry ...
      expect(discover("acct:ada@acme.example").first).to eq 404

      # ... while the engine still cryptographically signs a fresh token. This is
      # the crux: a valid signature does not make the federation valid.
      new_token = issue_id_token(app_a, user_a)
      new_signature = verify_against_live_jwks(new_token)
      expect(new_signature.valid).to be(true)

      failed_attempt = attempt_for(
        domain: "acme.example", expected_tenant_id: "tenant-a",
        client: app_a, user: user_a, discovered_issuer: nil,
        id_token: new_token,
      )
      complete_after, links_after = verifier.verify(failed_attempt, new_signature)
      expect(complete_after).to be(false)
      expect(links_after.find { |link| link.name == "discovery / confirmed alias" }.ok).to be(false)
      expect(links_after.find { |link| link.name == "approved application" }.ok).to be(false)
      # Cryptographic and claim-shape links remain sound on their own.
      expect(links_after.find { |link| link.name == "signature / JWKS" }.ok).to be(true)
      expect(links_after.find { |link| link.name == "audience" }.ok).to be(true)

      # --- the other tenant is untouched and still end-to-end complete ---
      token_b = issue_id_token(app_b, user_b)
      _status_b, body_b = discover("acct:bo@login.b.example")
      signature_b = verify_against_live_jwks(token_b)
      attempt_b = attempt_for(
        domain: "login.b.example", expected_tenant_id: "tenant-b",
        client: app_b, user: user_b,
        discovered_issuer: body_b.dig("links", 0, "href"), id_token: token_b,
      )
      complete_b, links_b = verifier.verify(attempt_b, signature_b)
      expect(complete_b).to be(true)
      expect(links_b.map(&:ok)).to all(be true)
    end
  end
end
