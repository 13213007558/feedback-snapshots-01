# frozen_string_literal: true

module OAuth2
  # Resolves the client authentication scheme used at the token endpoint.
  #
  # A policy keeps a default scheme plus scoped overrides:
  #
  # * an application scope, selected by the client's +:auth_app+ option;
  # * a grant-type scope (for example +"authorization_code"+ or
  #   +"client_credentials"+);
  # * a combined application/grant scope.
  #
  # Resolution order, most specific first:
  #
  # 1. application plus grant type
  # 2. application
  # 3. grant type
  # 4. default
  #
  # Switching or rolling back changes only the scope it is given. A policy is
  # safe to share between clients for different applications; each client
  # resolves its own application's entry.
  #
  # @example Migrate one application while another keeps the old scheme
  #   policy = OAuth2::AuthSchemePolicy.new(default: :request_body)
  #   policy.switch(app: "billing", scheme: :basic_auth)
  #   policy.resolve(app: "billing", grant_type: "client_credentials")
  #   # => :basic_auth
  #   policy.resolve(app: "reports", grant_type: "client_credentials")
  #   # => :request_body
  #
  # @example Roll the migration back for one application only
  #   policy.rollback(app: "billing")
  #   policy.resolve(app: "billing", grant_type: "client_credentials")
  #   # => :request_body
  class AuthSchemePolicy
    # @return [Symbol, String] the fallback scheme for every unresolved scope
    attr_reader :default_scheme

    # @param [Symbol, String] default the fallback authentication scheme
    # @param [Hash] apps application defaults, e.g. { "billing" => :basic_auth }
    # @param [Hash] grants grant-type defaults, e.g. { "authorization_code" => :basic_auth }
    # @param [Hash] app_grants application/grant overrides,
    #   e.g. { ["billing", "client_credentials"] => :basic_auth }
    def initialize(default: :basic_auth, apps: {}, grants: {}, app_grants: {})
      @mutex = Mutex.new
      @default_scheme = default
      @apps = {}
      @grants = {}
      @app_grants = {}
      apps.each { |app, scheme| @apps[normalize_app(app)] = scheme }
      grants.each { |grant_type, scheme| @grants[normalize_grant(grant_type)] = scheme }
      app_grants.each do |(app, grant_type), scheme|
        @app_grants[[normalize_app(app), normalize_grant(grant_type)]] = scheme
      end
    end

    # Resolve the scheme for an application and/or grant type.
    #
    # @param [String, Symbol, nil] app application scope
    # @param [String, Symbol, nil] grant_type grant-type scope
    # @return [Symbol, String] the most specific configured scheme
    def resolve(app: nil, grant_type: nil)
      app = normalize_app(app)
      grant_type = normalize_grant(grant_type)
      @mutex.synchronize do
        if app && grant_type && @app_grants.key?([app, grant_type])
          @app_grants[[app, grant_type]]
        elsif app && @apps.key?(app)
          @apps[app]
        elsif grant_type && @grants.key?(grant_type)
          @grants[grant_type]
        else
          @default_scheme
        end
      end
    end
    alias_method :snapshot, :resolve

    # Change the scheme for one scope and leave every other scope untouched.
    #
    # @param [Symbol, String] scheme the new authentication scheme
    # @param [String, Symbol, nil] app application scope, or nil for global
    # @param [String, Symbol, nil] grant_type grant scope, or nil for all grants
    # @return [self]
    def switch(scheme:, app: nil, grant_type: nil)
      app = normalize_app(app)
      grant_type = normalize_grant(grant_type)
      @mutex.synchronize do
        if app && grant_type
          @app_grants[[app, grant_type]] = scheme
        elsif app
          @apps[app] = scheme
        elsif grant_type
          @grants[grant_type] = scheme
        else
          @default_scheme = scheme
        end
      end
      self
    end

    # Remove overrides for one scope so resolution falls back to inherited
    # policy. Other scopes are not changed.
    #
    # With both +app+ and +grant_type+, only that cell is removed. With only
    # +app+, all overrides for that application are removed. With only
    # +grant_type+, the global grant override is removed. With neither, every
    # override is removed and +default_scheme+ is left in place.
    #
    # @param [String, Symbol, nil] app application scope
    # @param [String, Symbol, nil] grant_type grant scope
    # @return [self]
    def rollback(app: nil, grant_type: nil)
      app = normalize_app(app)
      grant_type = normalize_grant(grant_type)
      @mutex.synchronize do
        if app && grant_type
          @app_grants.delete([app, grant_type])
        elsif app
          @apps.delete(app)
          @app_grants.delete_if { |(entry_app, _grant), _scheme| entry_app == app }
        elsif grant_type
          @grants.delete(grant_type)
        else
          @apps.clear
          @grants.clear
          @app_grants.clear
        end
      end
      self
    end

    # Return an independent copy of this policy.
    #
    # @return [AuthSchemePolicy]
    def dup
      copy = self.class.new(default: @default_scheme)
      @mutex.synchronize do
        @apps.each { |app, scheme| copy.switch(app: app, scheme: scheme) }
        @grants.each { |grant_type, scheme| copy.switch(grant_type: grant_type, scheme: scheme) }
        @app_grants.each do |(app, grant_type), scheme|
          copy.switch(app: app, grant_type: grant_type, scheme: scheme)
        end
      end
      copy
    end

    # @return [Hash] a snapshot of the configured scopes
    def to_h
      @mutex.synchronize do
        {
          default: @default_scheme,
          apps: @apps.dup,
          grants: @grants.dup,
          app_grants: @app_grants.dup,
        }
      end
    end

    # @return [String]
    def inspect
      "#<#{self.class.name} #{to_h.inspect}>"
    end

    # Normalize an application scope for storage and lookup.
    #
    # @param [String, Symbol, nil] app
    # @return [String, nil]
    def normalize_app(app)
      return nil if app.nil?

      app.to_s
    end

    # Normalize a grant type for storage and lookup.
    #
    # @param [String, Symbol, nil] grant_type
    # @return [String, nil]
    def normalize_grant(grant_type)
      return nil if grant_type.nil?

      grant_type.to_s
    end
  end
end
