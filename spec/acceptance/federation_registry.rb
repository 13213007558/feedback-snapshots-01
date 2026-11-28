# frozen_string_literal: true

require "set"

# Host identity-platform layer that sits in front of the doorkeeper-openid_connect
# engine. The engine's own WebFinger endpoint answers for *every* `resource` it is
# given and always returns the same issuer (see DiscoveryController#webfinger_response),
# so "does this login domain belong to this tenant, and is it confirmed?" is a
# platform responsibility, not something the gem can decide on its own.
#
# This file is deliberately written against plain Ruby with no Rails or gem
# dependencies: the same registry and chain verifier back both the repeatable
# offline acceptance harness (`federation_consistency_check.rb`) and the request
# spec that drives the dummy application over real HTTP
# (`spec/requests/federation_consistency_spec.rb`).
module Federation
  # Raised when a caller asks the registry to route a login domain that is not in
  # the tenant's *confirmed* domain set. Surfacing this as an exception (rather
  # than returning nil) makes "discovery must stop here" impossible to ignore.
  class UnknownDomain < StandardError; end

  # A single tenant as the identity platform models it. `display_name` is
  # intentionally free-form and is never consulted for routing or trust: it
  # exists so the acceptance run can prove a conclusion was not inferred from a
  # display name.
  class Tenant
    attr_reader :id, :display_name, :issuer, :users
    attr_accessor :confirmed_domains, :pending_domains, :approved_client_uids

    def initialize(id:, display_name:, issuer:, confirmed_domains:, pending_domains: [],
                   approved_client_uids: [], users: [])
      @id = id
      @display_name = display_name
      @issuer = issuer
      @confirmed_domains = confirmed_domains.to_set
      @pending_domains = pending_domains.to_set
      @approved_client_uids = approved_client_uids.to_set
      @users = users
    end

    def domain_confirmed?(domain)
      @confirmed_domains.include?(domain)
    end

    # Pending aliases are explicitly *not* routable. Keeping them in a separate
    # set (instead of just omitting them) lets the harness assert that an alias
    # present in configuration but not yet confirmed is refused, rather than
    # silently treated as missing.
    def domain_pending?(domain)
      @pending_domains.include?(domain)
    end

    def client_approved?(client_uid)
      @approved_client_uids.include?(client_uid)
    end

    def revoke_domain(domain)
      @confirmed_domains.delete(domain)
      @pending_domains.add(domain)
    end

    def revoke_client(client_uid)
      @approved_client_uids.delete(client_uid)
    end

    def find_user(user_id)
      @users.find { |user| user.id == user_id }
    end
  end

  # The single source of truth the platform consults at every step of a
  # federation. It is mutable on purpose so the acceptance run can perform the
  # local configuration change between discovery and issuance and then have the
  # *live* state drive every later decision.
  class Registry
    def initialize(tenants = [])
      @tenants = {}
      tenants.each { |tenant| add(tenant) }
    end

    def add(tenant)
      @tenants[tenant.id] = tenant
    end

    def [](tenant_id)
      @tenants.fetch(tenant_id)
    end

    def tenants
      @tenants.values
    end

    # The ONLY supported way to turn a login domain into a tenant. Routing keys
    # off confirmed domains alone: display names and pending aliases are never
    # matched, so a rename or a pre-enablement configuration cannot redirect a
    # login to the wrong tenant.
    def tenant_for_domain(domain)
      tenant = tenants.find { |candidate| candidate.domain_confirmed?(domain) }
      raise UnknownDomain, "no confirmed domain matches #{domain.inspect}" if tenant.nil?

      tenant
    end

    def confirmed_domain?(domain)
      tenants.any? { |tenant| tenant.domain_confirmed?(domain) }
    end

    def pending_domain?(domain)
      tenants.any? { |tenant| tenant.domain_pending?(domain) }
    end

    def client_approved_for_domain?(domain, client_uid)
      tenant_for_domain(domain).client_approved?(client_uid)
    end

    # Extracts the host part from an `acct:` resource, an `https://` URL, or a
    # bare host. WebFinger resources normally arrive as `acct:user@host` (RFC
    # 7033 §4.1); the other shapes are accepted so the harness can show the same
    # routing for every entry point a partner might use.
    def self.domain_from_resource(resource)
      value = resource.to_s.sub(/\Aacct:/, "")
      value = value.split("@", 2).last if value.include?("@")
      value = value.sub(%r{\Ahttps?://}, "").split("/", 2).first
      value.downcase
    end
  end
end
