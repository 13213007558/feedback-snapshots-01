# frozen_string_literal: true
# = uri/shared_reference.rb
#
# License:: You can redistribute it and/or modify it under the same term as Ruby.
#
# See URI for general documentation
#

require_relative 'common'
require_relative 'generic'
require 'openssl'

module URI

  #
  # A shareable reference to a resource named by a URI.
  #
  # A SharedReference separates two things that are often confused:
  #
  # * the *public label* written into a ticket, which contains only the parts
  #   of the URI that the profile allows to be shown, and
  # * the *correlation basis*, which is the (usually smaller) set of URI
  #   components that identify the resource for duplicate-ticket grouping.
  #
  # The correlation identifier is never the URI itself.  It is a keyed digest
  # derived from the resource basis, the issuing team's secret, the purpose of
  # the reference, and the team's current authorization version.  Consequently
  # two teams given the same URI receive unrelated identifiers, and a new
  # authorization version does not reuse an identifier from a revoked one.
  #
  # The original URI object is never modified and is not retained by the
  # reference, so callers keep using it for connections as before.
  #
  # == Example
  #
  #   require 'uri'
  #
  #   https_profile = URI::SharedReference::HTTPSProfile.new(
  #     public_query_keys: %w[tab view],
  #     identity_query_keys: %w[case]
  #   )
  #
  #   team = URI::SharedReference::Team.new(
  #     'helpdesk',
  #     secret: 'helpdesk-only-key',
  #     authorization_version: 'grant-2026-11'
  #   )
  #
  #   uri = URI.parse('https://support.example.test/cases/4711?case=4711&trace=internal')
  #   ref = URI::SharedReference.issue(
  #     uri,
  #     team: team,
  #     purpose: 'duplicate-ticket-correlation',
  #     profile: https_profile
  #   )
  #
  #   ref.public_label    #=> "https://support.example.test/cases/4711?tab"
  #   ref.correlation_id  #=> "usr1_...."
  #   ref.same_resource?(ref) #=> true
  #
  class SharedReference
    # Base class for configuration errors.
    class Error < URI::Error; end

    # Raised when a profile cannot describe the given URI.
    class UnsupportedURIError < Error; end

    # Raised when a profile, team, or purpose is not usable.
    class ConfigurationError < Error; end

    # Fields in the order used by URI::LDAP for its search components.
    LDAP_SEARCH_COMPONENTS = [:dn, :attributes, :scope, :filter, :extensions].freeze

    # Components that may safely appear in a public LDAP label.  Filter and
    # extension values are the LDAP equivalents of private query values; they
    # may participate in the correlation basis, but are never displayed.
    LDAP_PUBLIC_COMPONENTS = [:dn, :attributes, :scope].freeze

    # The digest domain separator.  Changing the format of a correlation
    # identifier requires a new value here so identifiers from different
    # formats cannot be mistaken for one another.
    DIGEST_DOMAIN = 'uri-shared-reference-v1'

    # The prefix that makes a correlation identifier recognizable in a ticket.
    IDENTIFIER_PREFIX = 'usr1_'

    # The purpose used when the caller does not bind one explicitly.
    DEFAULT_PURPOSE = 'duplicate-ticket-correlation'

    #
    # A team that issues shared references.
    #
    # +secret+ is used as the HMAC key and is never exposed by +inspect+ or
    # written into a reference.  +authorization_version+ is part of the
    # correlation basis: when a team's authorization is revoked and a new
    # version is installed, identifiers derived under the old version are not
    # reused.
    #
    class Team
      # The team name.  It is included as a digest field, not as a secret.
      attr_reader :name

      # The team's current authorization version.
      attr_reader :authorization_version

      #
      # :call-seq:
      #   Team.new(name, secret: secret, authorization_version: version)
      #
      def initialize(name, secret:, authorization_version: nil, version: nil)
        authorization_version ||= version
        unless name.is_a?(String) && !name.empty?
          raise ConfigurationError, 'team name must be a non-empty String'
        end
        unless secret.respond_to?(:to_str) && !secret.to_str.empty?
          raise ConfigurationError, 'team secret must be a non-empty String'
        end
        unless authorization_version.is_a?(String) && !authorization_version.empty?
          raise ConfigurationError, 'authorization_version must be a non-empty String'
        end

        @name = name.dup.freeze
        @secret = secret.to_str.dup.freeze
        @authorization_version = authorization_version.dup.freeze
        @revoked_versions = []
      end

      # Installs a new authorization version.  References issued afterwards
      # use the new version and therefore do not reuse old identifiers.
      def authorization_version=(version)
        unless version.is_a?(String) && !version.empty?
          raise ConfigurationError, 'authorization_version must be a non-empty String'
        end
        version = version.dup.freeze
        return @authorization_version if version == @authorization_version
        if @revoked_versions.include?(version)
          raise ConfigurationError,
                "authorization version #{version.inspect} was revoked and cannot be reused"
        end

        @revoked_versions << @authorization_version
        @authorization_version = version
      end

      # Alias for +authorization_version+.
      def version
        authorization_version
      end

      # Alias for +authorization_version=+.
      def version=(value)
        self.authorization_version = value
      end

      # Alias for +authorization_version=+, used when an authorization is
      # reissued.  A version that was previously revoked cannot be selected
      # again.
      def rotate_authorization!(version)
        self.authorization_version = version
      end

      # :nodoc:
      def secret
        @secret
      end
      protected :secret

      # :nodoc:
      def inspect
        "#<#{self.class} #{name.inspect} authorization_version=#{authorization_version.inspect}>"
      end
    end

    #
    # Base class for URI-specific public- and identity-field profiles.
    #
    class Profile
      # :nodoc:
      def initialize(*)
        raise ConfigurationError, "#{self.class} is abstract"
      end

      # :nodoc:
      def descriptor
        raise ConfigurationError, "#{self.class} is abstract"
      end

      # :nodoc:
      def supports?(uri)
        raise ConfigurationError, "#{self.class} is abstract"
      end
    end

    #
    # Profile for HTTPS resources.
    #
    # The query string of an HTTPS URI is a sequence of named options.  Only
    # option *names* selected by +public_query_keys+ appear in the public
    # label; their values never do.  Only option values whose names are in
    # +identity_query_keys+ participate in the correlation basis.  Changes to
    # any other option value leave the identifier unchanged.
    #
    # Scheme, host, port, and path always participate in the resource
    # identity.  The fragment and userinfo are never used.
    #
    class HTTPSProfile < Profile
      # The schemes this profile understands.
      SCHEMES = ['https'].freeze

      # Option names whose presence may be shown in the public label.
      attr_reader :public_query_keys

      # Option names whose values participate in the correlation basis.
      attr_reader :identity_query_keys

      #
      # :call-seq:
      #   HTTPSProfile.new(public_query_keys: %w[tab], identity_query_keys: %w[case])
      #
      def initialize(public_query_keys: [], identity_query_keys: [])
        @public_query_keys = normalize_keys(public_query_keys, 'public_query_keys')
        @identity_query_keys = normalize_keys(identity_query_keys, 'identity_query_keys')
      end

      # :nodoc:
      def supports?(uri)
        SCHEMES.include?(uri.scheme.to_s.downcase)
      end

      # :nodoc:
      def descriptor
        "https:public=#{public_query_keys.join(',')};identity=#{identity_query_keys.join(',')}"
      end

      # :nodoc:
      def public_label(uri)
        label = "#{uri.scheme.to_s.downcase}://#{uri.host}"
        label << ":#{uri.port}" if uri.port && uri.port != uri.default_port
        label << normalized_path(uri.path)

        keys = query_pairs(uri.query).map(&:first)
        shown = keys.uniq.select { |key| public_query_keys.include?(key) }.sort
        label << '?' << shown.map { |key| URI.encode_www_form_component(key) }.join('&') unless shown.empty?
        label
      end

      # :nodoc:
      def identity_parts(uri)
        parts = [
          ['scheme', uri.scheme.to_s.downcase],
          ['host', uri.host.to_s.downcase],
          ['port', (uri.port || uri.default_port).to_s],
          ['path', normalized_path(uri.path)]
        ]

        selected = query_pairs(uri.query).select { |key, _| identity_query_keys.include?(key) }
        selected.sort_by { |key, value| [key, value] }.each do |key, value|
          parts << ["query:#{key}", value]
        end
        parts
      end

      private

      def normalize_keys(keys, argument)
        Array(keys).map { |key|
          unless key.is_a?(String) || key.is_a?(Symbol)
            raise ConfigurationError, "#{argument} must contain Strings or Symbols"
          end
          key.to_s.freeze
        }.uniq.sort.freeze
      end

      def normalized_path(path)
        path.nil? || path.empty? ? '/' : path
      end

      def query_pairs(query)
        return [] unless query
        URI.decode_www_form(query)
      rescue ArgumentError => error
        raise Error, "invalid query string: #{error.message}"
      end
    end

    #
    # Profile for LDAP (and LDAPS) searches.
    #
    # An LDAP URI has a base DN and three search components in its query:
    # attributes, scope, filter, and (optionally) extensions.  The selected
    # +public_components+ appear in the public label.  Only the components
    # selected by +identity_components+ participate in the correlation basis.
    # Changing unselected components, such as requested attributes or client
    # extensions, leaves the identifier unchanged.
    #
    # Filter and extension values are never allowed in the public label, even
    # if supplied, because they commonly contain private search terms or
    # credentials.  They may still be part of the correlation basis.
    #
    class LDAPProfile < Profile
      # The schemes this profile understands.
      SCHEMES = ['ldap', 'ldaps'].freeze

      # Search components that may appear in the public label.
      attr_reader :public_components

      # Search components that participate in the correlation basis.
      attr_reader :identity_components

      #
      # :call-seq:
      #   LDAPProfile.new(
      #     public_components: [:dn, :attributes, :scope],
      #     identity_components: [:dn, :scope, :filter]
      #   )
      #
      def initialize(public_components: [:dn, :attributes, :scope],
                     identity_components: [:dn, :scope, :filter])
        @public_components = normalize_components(public_components, 'public_components')
        @identity_components = normalize_components(identity_components, 'identity_components')

        forbidden = @public_components & [:filter, :extensions]
        unless forbidden.empty?
          raise ConfigurationError,
                "private LDAP components cannot be public: #{forbidden.join(', ')}"
        end
      end

      # :nodoc:
      def supports?(uri)
        SCHEMES.include?(uri.scheme.to_s.downcase)
      end

      # :nodoc:
      def descriptor
        "ldap:public=#{public_components.join(',')};identity=#{identity_components.join(',')}"
      end

      # :nodoc:
      def public_label(uri)
        label = "#{uri.scheme.to_s.downcase}://#{uri.host}"
        label << ":#{uri.port}" if uri.port && uri.port != uri.default_port
        label << uri.path.to_s if public_components.include?(:dn)

        values = []
        values << (public_components.include?(:attributes) ? uri.attributes : nil)
        values << (public_components.include?(:scope) ? uri.scope : nil)

        last = values.rindex { |value| value && !value.empty? }
        if last
          label << '?' << values[0..last].map { |value| (value || '').to_s }.join('?')
        end
        label
      end

      # :nodoc:
      def identity_parts(uri)
        parts = [
          ['scheme', uri.scheme.to_s.downcase],
          ['host', uri.host.to_s.downcase],
          ['port', (uri.port || uri.default_port).to_s]
        ]

        LDAP_SEARCH_COMPONENTS.each do |component|
          next unless identity_components.include?(component)
          value = uri.__send__(component)
          value = value.to_s.downcase if component == :scope
          parts << [component.to_s, value.to_s]
        end
        parts
      end

      private

      def normalize_components(components, argument)
        Array(components).map { |component|
          unless component.is_a?(String) || component.is_a?(Symbol)
            raise ConfigurationError, "#{argument} must contain Strings or Symbols"
          end
          component = component.to_sym
          unless LDAP_SEARCH_COMPONENTS.include?(component)
            raise ConfigurationError, "unknown LDAP component: #{component}"
          end
          component
        }.uniq.freeze
      end
    end

    # The public, sanitized label written into a ticket.
    attr_reader :public_label
    alias label public_label

    # The opaque, keyed identifier used for duplicate-ticket grouping.
    attr_reader :correlation_id
    alias identifier correlation_id

    # The purpose binding the identifier; references for different purposes
    # never share an identifier.
    attr_reader :purpose

    # The name of the issuing team.  The team's secret is not retained.
    attr_reader :team_name
    alias team team_name

    # The authorization version in effect when the reference was issued.
    attr_reader :authorization_version

    #
    # :call-seq:
    #   SharedReference.issue(uri, team:, profile:, purpose: DEFAULT_PURPOSE)
    #   -> reference
    #
    # Builds a shared reference for +uri+ without modifying it.  +uri+ may be
    # a URI::Generic object or a String accepted by URI.parse.  +purpose+
    # binds the identifier to a fixed use; the default is duplicate-ticket
    # correlation, and two different purposes never share an identifier.
    #
    def self.issue(uri, team:, profile:, purpose: DEFAULT_PURPOSE)
      unless team.is_a?(Team)
        raise ConfigurationError, 'team must be a URI::SharedReference::Team'
      end
      unless profile.is_a?(Profile)
        raise ConfigurationError, 'profile must be a URI::SharedReference::Profile'
      end
      unless purpose.is_a?(String) && !purpose.empty?
        raise ConfigurationError, 'purpose must be a non-empty String'
      end

      uri = coerce_uri(uri)
      unless profile.supports?(uri)
        raise UnsupportedURIError,
              "#{profile.class} cannot describe a #{uri.scheme.inspect} URI"
      end

      public_label = profile.public_label(uri).freeze
      correlation_id = derive_identifier(team, purpose, profile, uri).freeze

      new(public_label: public_label,
          correlation_id: correlation_id,
          purpose: purpose.dup.freeze,
          team_name: team.name,
          authorization_version: team.authorization_version)
    end

    #
    # Returns true when +value+ is a SharedReference.  A connection caller
    # can use this to refuse a ticket record where an original URI object is
    # required, without inspecting its fields.
    #
    def self.shared_reference?(value)
      value.is_a?(SharedReference)
    end

    # :nodoc:
    def self.coerce_uri(value)
      return value if value.is_a?(URI::Generic)
      return URI.parse(value.to_str) if value.respond_to?(:to_str)
      raise ArgumentError, 'expected a URI::Generic or a String'
    end
    private_class_method :coerce_uri

    # :nodoc:
    def self.derive_identifier(team, purpose, profile, uri)
      fields = [
        DIGEST_DOMAIN,
        team.name,
        team.authorization_version,
        purpose,
        profile.class.name,
        profile.descriptor
      ]
      profile.identity_parts(uri).each do |name, value|
        fields << name.to_s
        fields << value.to_s
      end

      # Length-prefix every field so two different component lists cannot
      # produce the same concatenated input.
      canonical = fields.map { |field| "#{field.bytesize}:#{field}" }.join

      digest = OpenSSL::HMAC.digest('SHA256', team.__send__(:secret), canonical)
      IDENTIFIER_PREFIX + digest.unpack1('H*')
    end
    private_class_method :derive_identifier

    # :nodoc:
    def initialize(public_label:, correlation_id:, purpose:, team_name:, authorization_version:)
      @public_label = public_label
      @correlation_id = correlation_id
      @purpose = purpose
      @team_name = team_name
      @authorization_version = authorization_version
      freeze
    end
    private_class_method :new

    #
    # Returns true when both references belong to the same purpose and team
    # and name the same resource basis.
    #
    def same_resource?(other)
      other.is_a?(SharedReference) &&
        purpose == other.purpose &&
        team_name == other.team_name &&
        correlation_id == other.correlation_id
    end

    # The value a ticket system can use as a bucket key for duplicates.
    def group_key
      correlation_id
    end

    # This object is a shared reference, not a connectable URI.
    def shared?
      true
    end

    #
    # The ticket representation.  It contains only the public label, the
    # opaque identifier, and non-sensitive binding metadata; it never contains
    # the original query string or other internal URI parameters.
    #
    def to_h
      {
        label: public_label,
        correlation_id: correlation_id,
        purpose: purpose,
        team: team_name,
        authorization_version: authorization_version
      }
    end

    # Same as +to_h+ with String keys, ready to be serialized into a ticket.
    def to_ticket
      {
        'label' => public_label,
        'correlation_id' => correlation_id,
        'purpose' => purpose,
        'team' => team_name,
        'authorization_version' => authorization_version
      }
    end

    # The public label.  The identifier is deliberately not part of this
    # string, so a display or logging path that only uses +to_s+ cannot leak
    # the correlation value.
    def to_s
      public_label
    end

    # :nodoc:
    def inspect
      "#<#{self.class} label=#{public_label.inspect} correlation_id=#{correlation_id.inspect}>"
    end
  end

  #
  # Builds a URI::SharedReference.  See URI::SharedReference.issue.
  #
  def self.shared_reference(uri, **options)
    SharedReference.issue(uri, **options)
  end

  class Generic
    #
    # Builds a URI::SharedReference for this URI without modifying it.
    # See URI::SharedReference.issue.
    #
    def shared_reference(**options)
      SharedReference.issue(self, **options)
    end
  end
end
