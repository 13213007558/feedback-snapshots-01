# frozen_string_literal: true

require_relative "federation_registry"

module Federation
  # The outcome of one ordered link in the federation chain.
  LinkResult = Struct.new(:name, :ok, :detail, keyword_init: true) do
    def to_s
      mark = ok ? "PASS" : "FAIL"
      "  [#{mark}] #{name} — #{detail}"
    end
  end

  # The cryptographic verdict on the issued JWT, kept separate from the trust
  # policy: a token can be perfectly signed and still belong to a broken
  # federation (revoked alias, unapproved client). Conflating the two is exactly
  # the mistake this acceptance run guards against.
  SignatureResult = Struct.new(:valid, :by_kid, :detail, keyword_init: true)

  # Everything the verifier needs to judge one login attempt. The discovery
  # fields are the values the relying party actually captured at discovery time;
  # every trust decision is nonetheless re-checked against the *live* registry.
  # `expected_tenant_id` is the tenant the login set out to reach; it is only a
  # fallback for resolving the tenant once the domain no longer routes, so each
  # later link can still be evaluated independently instead of cascading a
  # discovery failure into every other link.
  Attempt = Struct.new(
    :label, :resource, :domain, :expected_tenant_id, :discovered_issuer,
    :client_uid, :user_id, :id_token, :decoded_payload, :decoded_header,
    keyword_init: true,
  )

  # Walks the federation chain link by link and reports the first link that
  # fails. The chain is only complete when every link passes; the first failure
  # is where confirmation must stop.
  class ChainVerifier
    WEBFINGER_REL = "http://openid.net/specs/connect/1.0/issuer"

    def initialize(registry)
      @registry = registry
    end

    # @param signature_result [SignatureResult] cryptographic verification of the JWT
    # @return [Array(Boolean, Array<LinkResult>)] complete? and the ordered link results
    def verify(attempt, signature_result)
      # The tenant the live domain currently routes to (nil once an alias is
      # withdrawn), and the tenant the login originally targeted. The latter
      # keeps the later links independently evaluable rather than cascading.
      routed = live_tenant(attempt.domain)
      expected = @registry.tenants.find { |tenant| tenant.id == attempt.expected_tenant_id }
      user = expected&.find_user(attempt.user_id)

      links = [
        discovery_link(attempt, routed, expected),
        client_link(attempt, routed, expected),
        issuer_link(attempt, expected),
        subject_link(attempt, expected, user),
        audience_link(attempt),
        signature_link(signature_result),
      ]

      [links.all?(&:ok), links]
    end

    private

    def live_tenant(domain)
      @registry.tenant_for_domain(domain)
    rescue Federation::UnknownDomain
      nil
    end

    # Link 1 — discovery. The domain used to log in must be a *currently
    # confirmed* domain of the tenant the login targets, and the WebFinger
    # issuer captured at discovery must be that tenant's issuer. A revoked alias
    # fails here even though discovery itself once succeeded.
    def discovery_link(attempt, routed, expected)
      if routed.nil?
        reason = @registry.pending_domain?(attempt.domain) ? "only a pending (not yet confirmed) alias" : "revoked or never enabled"
        return LinkResult.new(
          name: "discovery / confirmed alias", ok: false,
          detail: "#{attempt.domain.inspect} is #{reason}; it no longer routes to tenant #{attempt.expected_tenant_id}",
        )
      end

      if routed.id != expected.id
        return LinkResult.new(
          name: "discovery / confirmed alias", ok: false,
          detail: "#{attempt.domain.inspect} now routes to tenant #{routed.id}, not #{expected.id}",
        )
      end

      if attempt.discovered_issuer != expected.issuer
        return LinkResult.new(
          name: "discovery / confirmed alias", ok: false,
          detail: "discovered issuer #{attempt.discovered_issuer.inspect} != tenant issuer #{expected.issuer.inspect}",
        )
      end

      LinkResult.new(
        name: "discovery / confirmed alias", ok: true,
        detail: "#{attempt.domain.inspect} confirmed for tenant #{expected.id}; WebFinger rel #{WEBFINGER_REL} -> #{expected.issuer}",
      )
    end

    # Link 2 — the actually approved application. Decided from the target
    # tenant's live approved-client set, not from the token's `aud` and not from
    # the client's self-asserted name. Evaluated against the expected tenant so a
    # withdrawn alias does not mask an independent client de-authorization.
    def client_link(attempt, _routed, expected)
      if expected.nil?
        return LinkResult.new(name: "approved application", ok: false, detail: "no target tenant, approval cannot be evaluated")
      end

      if expected.client_approved?(attempt.client_uid)
        LinkResult.new(
          name: "approved application", ok: true,
          detail: "client #{attempt.client_uid.inspect} is in tenant #{expected.id}'s approved set",
        )
      else
        LinkResult.new(
          name: "approved application", ok: false,
          detail: "client #{attempt.client_uid.inspect} is NOT approved by tenant #{expected.id}",
        )
      end
    end

    # Link 3 — issuer binding. The `iss` claim in the issued token must equal
    # the issuer the target tenant publishes.
    def issuer_link(attempt, expected)
      actual = attempt.decoded_payload["iss"]
      if expected && actual == expected.issuer
        LinkResult.new(name: "issuer binding", ok: true, detail: "id_token.iss #{actual.inspect} matches tenant issuer")
      else
        wanted = expected&.issuer || "(no tenant)"
        LinkResult.new(name: "issuer binding", ok: false, detail: "id_token.iss #{actual.inspect} != #{wanted.inspect}")
      end
    end

    # Link 4 — subject. The `sub` must identify a user that belongs to the same
    # tenant the login targeted, so an alias can never mint a subject for another
    # tenant's user.
    def subject_link(attempt, expected, user)
      actual = attempt.decoded_payload["sub"]
      if expected.nil?
        return LinkResult.new(name: "subject / tenant binding", ok: false, detail: "no target tenant for sub #{actual.inspect}")
      end

      if user.nil?
        return LinkResult.new(name: "subject / tenant binding", ok: false,
                              detail: "sub #{actual.inspect} does not resolve to a user of tenant #{expected.id}")
      end

      if actual == user.subject
        LinkResult.new(name: "subject / tenant binding", ok: true,
                       detail: "sub #{actual.inspect} is user #{user.id} of tenant #{expected.id}")
      else
        LinkResult.new(name: "subject / tenant binding", ok: false,
                       detail: "sub #{actual.inspect} != expected #{user.subject.inspect} for tenant #{expected.id}")
      end
    end

    # Link 5 — audience. The token must be issued to the client that requested
    # it (the OIDC REQUIRED `aud`), so an approved client cannot be swapped for
    # another after approval.
    def audience_link(attempt)
      actual = attempt.decoded_payload["aud"]
      if actual == attempt.client_uid
        LinkResult.new(name: "audience", ok: true, detail: "id_token.aud #{actual.inspect} equals the requesting client")
      else
        LinkResult.new(name: "audience", ok: false,
                       detail: "id_token.aud #{actual.inspect} != requesting client #{attempt.client_uid.inspect}")
      end
    end

    # Link 6 — signature. Purely cryptographic: does the tenant's live JWKS
    # verify the JWT, and is the `kid` one the tenant publishes?
    def signature_link(result)
      if result.valid
        LinkResult.new(name: "signature / JWKS", ok: true, detail: result.detail)
      else
        LinkResult.new(name: "signature / JWKS", ok: false, detail: result.detail)
      end
    end
  end
end
