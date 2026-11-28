# frozen_string_literal: true

# Repeatable federation-consistency acceptance run for enabling a batch of tenant
# domain aliases. It exercises the full partner entry point — WebFinger discovery,
# the actually approved application, and the identity claims finally issued — and
# performs ONE local configuration change between discovery and issuance, then
# re-checks every trust decision against the live state.
#
# It drives the real doorkeeper-openid_connect code for the security-sensitive
# parts (Doorkeeper::OpenidConnect.configure, IdToken#as_jws_token and the JWKS
# published via signing_keys_normalized), while the host identity-platform policy
# (alias confirmation, client approval) lives in Federation::Registry /
# Federation::ChainVerifier, mirroring the split described in those files.
#
# Run offline with the vendored gems through `script/federation-consistency`, or
# under a normal `bundle install` with:
#
#     bundle exec ruby spec/acceptance/federation_consistency_check.rb
require "active_support/all"
require "rails"
require "active_record"
require "doorkeeper"
require "jwt"

$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
require "doorkeeper/openid_connect"

require_relative "federation_registry"
require_relative "chain_verifier"

module Federation
  class ConsistencyCheck
    # Minimal in-memory stand-ins. They only implement the surface the gem reads,
    # so the acceptance run needs no database (and therefore no sqlite3), while
    # still exercising the real IdToken / ClaimsBuilder / JWKS code.
    Scopes = Struct.new(:list) do
      def exists?(scope)
        list.map(&:to_s).include?(scope.to_s)
      end
    end

    App = Struct.new(:uid)
    User = Struct.new(:id, :name, :tenant_id, :auth_time) do
      def subject
        "u#{tenant_id}-#{id}"
      end
    end

    # What the gem treats as an access token: an application, the granted scopes,
    # and the resolved resource owner.
    Token = Struct.new(:application, :scopes, :resource_owner_id, :owner)

    # One captured login: the discovery snapshot, the request inputs, and the
    # finally issued artifacts.
    Record = Struct.new(
      :label, :resource, :domain, :discovered_issuer, :client_uid, :user,
      :signed_jwt, :payload, :header, :signature, :complete, :links,
      keyword_init: true,
    )

    REL = ChainVerifier::WEBFINGER_REL

    def initialize
      Time.zone = "UTC"
      Doorkeeper.configure { orm :active_record }
      @signing_keys = generate_signing_keys
      @registry = build_registry
      @verifier = ChainVerifier.new(@registry)
      @records = []
    end

    def run
      section("Setup: two tenants, one confirmed alias login")
      print_registry

      section("Phase 1 — discovery for all three logins (before the change)")
      phase_one_discovery = three_logins.map { |login| [login, discover(login)] }.to_h
      phase_one_discovery.each { |login, (status, body)| print_discovery(login, status, body) }

      section("Phase 1b — discovery must fail closed for non-confirmed domains")
      negative_discovery_checks

      section("Phase 2 — ONE local configuration change between discovery and issuance")
      apply_local_change
      print_registry

      section("Phase 3 — re-discover (live) and issue the three ID tokens")
      three_logins.each do |login|
        record = issue(login)
        @records << record
        print_issuance(record)
      end

      section("Phase 4 — federation-chain verdicts against the live state")
      @records.each { |record| print_verdict(record) }

      section("Result")
      print_summary
      assert_expected_verdicts
    end

    private

    def generate_signing_keys
      # One RSA keypair per tenant: each issuer publishes its own JWKS, matching
      # how separately configured identity providers operate.
      {
        "tenant-a" => OpenSSL::PKey::RSA.generate(2048),
        "tenant-b" => OpenSSL::PKey::RSA.generate(2048),
      }
    end

    def build_registry
      user_a = User.new(101, "Ada Linden", "tenant-a", Time.at(1_700_000_000))
      user_b = User.new(202, "Bo Marlowe", "tenant-b", Time.at(1_700_000_100))

      tenants = [
        Tenant.new(
          id: "tenant-a",
          # The display name deliberately contains a host-shaped string that is
          # not a confirmed domain of any tenant. Routing never reads it; the
          # Phase 1b probe on this host proves a conclusion was not inferred
          # from the display name.
          display_name: "Acme Co (legacy host: legacy-id-login-b.example)",
          issuer: "https://login.a.example",
          confirmed_domains: %w[login.a.example acme.example],
          pending_domains: %w[acme-alias.example],
          approved_client_uids: %w[client-alpha client-gamma],
          users: [user_a],
        ),
        Tenant.new(
          id: "tenant-b",
          display_name: "Banyan Group",
          issuer: "https://login.b.example",
          confirmed_domains: %w[login.b.example],
          pending_domains: %w[banyan-alias.example],
          approved_client_uids: %w[client-beta],
          users: [user_b],
        ),
      ]
      Registry.new(tenants)
    end

    # The three login attempts under acceptance. Record 2 is the required
    # "login using a confirmed alias"; it is the one the later change targets.
    def three_logins
      [
        { label: "R1 canonical (control)", resource: "acct:ada@login.a.example",
          domain: "login.a.example", client_uid: "client-alpha", user_id: 101,
          tenant_id: "tenant-a" },
        { label: "R2 confirmed alias login", resource: "acct:ada@acme.example",
          domain: "acme.example", client_uid: "client-gamma", user_id: 101,
          tenant_id: "tenant-a" },
        { label: "R3 other tenant", resource: "acct:bo@login.b.example",
          domain: "login.b.example", client_uid: "client-beta", user_id: 202,
          tenant_id: "tenant-b" },
      ]
    end

    # Platform WebFinger gate in front of the gem's endpoint. The gem would echo
    # any resource; the platform only returns an issuer JRD for a *currently
    # confirmed* domain, which is what makes a revoked/unknown alias fail closed.
    def discover(login)
      domain = Registry.domain_from_resource(login[:resource])
      tenant = @registry.tenant_for_domain(domain)
      [
        200,
        {
          "subject" => login[:resource],
          "links" => [{ "rel" => REL, "href" => tenant.issuer }],
        },
      ]
    rescue Federation::UnknownDomain => e
      [404, { "error" => "unknown_or_unconfirmed_domain", "detail" => e.message }]
    end

    # Discovery must never infer a tenant from a display name or from an alias
    # that is configured but not yet confirmed. Each of these must be refused
    # before any issuer is published.
    def negative_discovery_checks
      probes = [
        ["pending alias", "acct:ada@acme-alias.example"],
        ["unknown domain", "acct:ada@does-not-exist.example"],
        # A host string that appears only inside a tenant's display_name, never
        # in any confirmed/pending domain set. Routing reads confirmed domains
        # alone, so the display-name mention must not make it resolvable.
        ["display-name-only string", "acct:ada@legacy-id-login-b.example"],
      ]
      probes.each do |kind, resource|
        status, body = discover(resource: resource)
        ok = status == 404 && body["error"] == "unknown_or_unconfirmed_domain"
        mark = ok ? "refused" : "WRONGLY ACCEPTED"
        puts "  [#{mark}] #{kind.ljust(24)} #{resource} -> HTTP #{status}"
        raise "discovery failed closed check broke for #{resource}" unless ok
      end
    end

    def apply_local_change
      # A single, atomic local change with two coordinated effects on tenant-a:
      # the confirmed alias used by R2 is withdrawn, and the client R2 uses is
      # de-authorized. R1's canonical domain and client are untouched, and
      # tenant-b is untouched — so the run isolates exactly which links break.
      tenant_a = @registry["tenant-a"]
      tenant_a.revoke_domain("acme.example")
      tenant_a.revoke_client("client-gamma")
    end

    def issue(login)
      domain = Registry.domain_from_resource(login[:resource])
      status, discovery = discover(login)
      discovered_issuer = status == 200 ? discovery.dig("links", 0, "href") : nil

      tenant = begin
        @registry.tenant_for_domain(domain)
      rescue Federation::UnknownDomain
        @registry[login[:tenant_id]]
      end
      user = tenant.find_user(login[:user_id])

      configure_tenant(tenant)
      jwt, payload, header = sign_id_token(tenant, user, login[:client_uid])
      signature = verify_signature(tenant, jwt)

      attempt = Attempt.new(
        label: login[:label], resource: login[:resource], domain: domain,
        expected_tenant_id: login[:tenant_id],
        discovered_issuer: discovered_issuer, client_uid: login[:client_uid],
        user_id: login[:user_id], id_token: jwt,
        decoded_payload: payload, decoded_header: header,
      )
      complete, links = @verifier.verify(attempt, signature)

      Record.new(
        label: login[:label], resource: login[:resource], domain: domain,
        discovered_issuer: discovered_issuer, client_uid: login[:client_uid],
        user: user, signed_jwt: jwt, payload: payload, header: header,
        signature: signature, complete: complete, links: links,
      )
    end

    # Reconfigures the engine for this tenant, exactly as a per-tenant issuer
    # would. The gem accepts repeated configure calls in one process, which is
    # what makes this in-memory multi-tenant run possible.
    def configure_tenant(tenant)
      key_pem = @signing_keys.fetch(tenant.id).to_pem
      Doorkeeper::OpenidConnect.configure do
        issuer tenant.issuer
        signing_key key_pem
        subject { |resource_owner, _app| resource_owner.subject }
        resource_owner_from_access_token { |token| token.owner }
        auth_time_from_resource_owner { |resource_owner| resource_owner.auth_time }
        claims do
          claim(:name, scope: :openid, response: %i[id_token user_info]) do |resource_owner|
            resource_owner.name
          end
        end
      end
    end

    def sign_id_token(tenant, user, client_uid)
      application = App.new(client_uid)
      token = Token.new(application, Scopes.new([:openid]), user.id, user)
      jwt = Doorkeeper::OpenidConnect::IdToken.new(token, "nonce-#{user.id}").as_jws_token
      # Decode without verification first so the header/payload are available even
      # for a token whose federation is broken; the cryptographic check is done
      # separately against the live JWKS.
      payload, header = JWT.decode(jwt, nil, false)
      [jwt, payload, header]
    end

    # Verifies the JWT the way a relying party must: against the issuer's *live*
    # JWKS, matching the `kid`, and pinning the algorithm.
    def verify_signature(tenant, jwt)
      configure_tenant(tenant)
      jwks = Doorkeeper::OpenidConnect.signing_keys_normalized
      _payload, header = JWT.decode(jwt, nil, false)
      entry = jwks.find { |key| key[:kid] == header["kid"] }
      unless entry
        return SignatureResult.new(valid: false, by_kid: false,
                                   detail: "kid #{header["kid"].inspect} not found in live JWKS")
      end

      jwk = JWT::JWK.import(entry)
      JWT.decode(jwt, jwk.verify_key, true, algorithms: [Doorkeeper::OpenidConnect.signing_algorithm.to_s])
      SignatureResult.new(valid: true, by_kid: true,
                          detail: "verified with JWKS kid #{entry[:kid]} (#{entry[:alg]})")
    rescue JWT::DecodeError => e
      SignatureResult.new(valid: false, by_kid: false,
                          detail: "signature rejected: #{e.class}: #{e.message}")
    end

    def assert_expected_verdicts
      by_label = @records.map { |record| [record.label, record.complete] }.to_h
      expected = {
        "R1 canonical (control)" => true,
        "R2 confirmed alias login" => false,
        "R3 other tenant" => true,
      }
      failures = expected.reject { |label, want| by_label[label] == want }
      return if failures.empty?

      raise "acceptance assertion failed: #{failures.inspect} (got #{by_label.inspect})"
    end

    def section(title)
      puts
      puts "=" * 78
      puts title
      puts "=" * 78
    end

    def print_registry
      @registry.tenants.each do |tenant|
        puts "tenant #{tenant.id} (#{tenant.display_name})"
        puts "  issuer:             #{tenant.issuer}"
        puts "  confirmed domains:  #{tenant.confirmed_domains.to_a.inspect}"
        puts "  pending domains:    #{tenant.pending_domains.to_a.inspect}"
        puts "  approved clients:   #{tenant.approved_client_uids.to_a.inspect}"
      end
    end

    def print_discovery(login, status, body)
      puts "#{login[:label]}  GET /.well-known/webfinger?resource=#{login[:resource]}"
      puts "  -> HTTP #{status} #{body.to_json}"
    end

    def print_issuance(record)
      puts "#{record.label}"
      puts "  live re-discovery issuer: #{record.discovered_issuer.inspect}"
      puts "  JWT header: #{record.header.slice("alg", "kid", "typ").inspect}"
      puts "  ID token claims: #{record.payload.inspect}"
    end

    def print_verdict(record)
      verdict = record.complete ? "COMPLETE federation chain — confirm" : "STOP confirmation here"
      puts "#{record.label}: #{verdict}"
      record.links.each { |link| puts link.to_s }
      puts "  (signature on its own: #{record.signature.detail})"
    end

    def print_summary
      @records.each do |record|
        word = record.complete ? "COMPLETE" : "STOP"
        puts "  #{record.label.ljust(28)} => #{word}"
      end
      puts
      puts "R1 stays end-to-end valid (canonical domain + client untouched)."
      puts "R2 is cryptographically well-signed but its alias was withdrawn and its"
      puts "client de-authorized, so discovery/approval fail and confirmation stops."
      puts "R3 belongs to the untouched tenant and remains a complete chain."
    end
  end
end

Federation::ConsistencyCheck.new.run if $PROGRAM_NAME == __FILE__
