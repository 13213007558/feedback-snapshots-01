require 'net/sftp/errors'

module Net; module SFTP

  # An explicit, out-of-band approval attestation for an attribute change.
  #
  # The AttributePolicy encodes which fields the maintenance window allows
  # directly and which require a separate approval; the approval workflow
  # itself is outside the client. Once the business has obtained approval, it
  # hands the grant to the SETSTAT/FSETSTAT call (via the +:approval+ option)
  # and the covered fields are submitted.
  #
  #   approval = Net::SFTP::AttributeApproval.new(
  #     reference: "CHG-20261208-07",
  #     fields: [:permissions, :owner]
  #   )
  #   sftp.setstat!(path, { mtime: t, permissions: 0644, owner: "deploy" },
  #                 approval: approval)
  class AttributeApproval
    # The approval ticket/reference, used for audit trails and reports.
    attr_reader :reference

    # The attribute keys covered by this approval (symbols).
    attr_reader :fields

    # Who/what granted the approval, if recorded.
    attr_reader :granted_by

    # The human-readable reason for the approval, if recorded.
    attr_reader :reason

    def initialize(fields: [], reference: nil, granted_by: nil, reason: nil)
      @fields = Array(fields).map { |field| field.to_sym }.uniq
      @reference = reference
      @granted_by = granted_by
      @reason = reason
    end

    # Returns true if this approval covers the given attribute +field+.
    def covers?(field)
      @fields.include?(field.to_sym)
    end

    # A JSON-friendly representation of the grant.
    def to_h
      {
        reference: reference,
        fields: fields,
        granted_by: granted_by,
        reason: reason
      }
    end

    # Coerces a hash (with string or symbol keys) or an existing
    # AttributeApproval into an AttributeApproval. +nil+ stays +nil+.
    def self.coerce(approval)
      return nil if approval.nil?
      return approval if approval.is_a?(AttributeApproval)
      if approval.is_a?(Hash)
        options = {}
        approval.each { |key, value| options[key.to_sym] = value }
        new(**options)
      else
        raise ArgumentError, "approval must be an AttributeApproval or a Hash, got #{approval.inspect}"
      end
    end
  end

  # The classified result of checking one SETSTAT (by path) or FSETSTAT (by
  # handle) attribute hash against both the negotiated protocol version's
  # attribute codec and the optional AttributePolicy.
  #
  # Every requested field ends up in exactly one decision bucket:
  #
  # * +:allowed+            - the protocol encodes it and the rule permits it
  # * +:approval_required+  - the rule gates it behind a separate approval
  #                           that was not granted for this call
  # * +:denied+             - the rule explicitly forbids it
  # * +:unsupported+        - the negotiated protocol version cannot encode it
  #
  # A review is built before any SFTP packet is sent. #enforce! raises a
  # distinct exception for capability problems and approval refusals; the
  # attached review keeps the two dispositions (and every field) queryable.
  class AttributeReview
    # The operation entry point: :setstat (path) or :fsetstat (handle).
    attr_reader :operation

    # The path or handle the operation targets.
    attr_reader :target

    # The negotiated SFTP protocol version in effect (e.g. 4 or 6).
    attr_reader :protocol_version

    # The normalized attribute hash being requested (symbol keys).
    attr_reader :attributes

    # Map of attribute field (symbol) to its decision symbol.
    attr_reader :decisions

    # Name of the policy that produced the authorization decisions, or nil
    # when no policy is configured.
    attr_reader :policy_name

    # The AttributeApproval presented with the call, if any.
    attr_reader :approval

    def initialize(operation:, target:, protocol_version:, attributes:, decisions:,
                   policy_name: nil, approval: nil)
      @operation = operation
      @target = target
      @protocol_version = protocol_version
      @attributes = attributes
      @decisions = decisions
      @policy_name = policy_name
      @approval = AttributeApproval.coerce(approval)
    end

    # Builds a review for the given +protocol+ driver and raw attribute hash.
    # +policy+ may be nil (capability check only; every encodable field is
    # allowed).
    def self.build(protocol, operation, target, attrs, policy: nil, approval: nil)
      normalized = {}
      Array(attrs).each do |key, value|
        normalized[key.to_sym] = value
      end

      version = protocol ? protocol.version : nil
      supported = protocol ? protocol.attributes_class.writable_keys.map(&:to_sym) : normalized.keys
      supported_set = supported.uniq

      grant = AttributeApproval.coerce(approval)
      decisions = {}
      normalized.each_key do |field|
        if supported_set.include?(field)
          decision = policy ? policy.classify(field) : :allowed
          decision = :allowed if decision == :approval_required && grant && grant.covers?(field)
          decisions[field] = decision
        else
          decisions[field] = :unsupported
        end
      end

      new(
        operation: operation,
        target: target,
        protocol_version: version,
        attributes: normalized,
        decisions: decisions,
        policy_name: policy ? policy.name : nil,
        approval: grant
      )
    end

    # Fields the negotiated protocol version cannot encode.
    def unsupported_fields
      fields_for(:unsupported)
    end

    # Fields the policy explicitly forbids.
    def denied_fields
      fields_for(:denied)
    end

    # Fields the policy requires approval for, without a covering grant.
    def approval_required_fields
      fields_for(:approval_required)
    end

    # Fields that may be submitted with this request.
    def allowed_fields
      fields_for(:allowed)
    end

    # True when every field is encodable and authorized, so the request may
    # be submitted as a single atomic SETSTAT/FSETSTAT packet.
    def submittable?
      unsupported_fields.empty? && denied_fields.empty? && approval_required_fields.empty?
    end

    # Raises the appropriate AttributeOperationError when the request must
    # not be submitted; returns self otherwise. Must be called before the
    # protocol layer constructs or sends the packet.
    def enforce!
      if unsupported_fields.any?
        raise UnsupportedAttributeError.new(self)
      end
      unless submittable?
        raise AttributePolicyRejected.new(self)
      end
      self
    end

    # A JSON-friendly, separately queryable record of the codec capability
    # and the business approval disposition for this request.
    def to_h
      {
        operation: operation,
        target: target,
        protocol_version: protocol_version,
        policy: policy_name,
        approval: approval ? approval.to_h : nil,
        attributes: sanitize_values(attributes),
        decisions: decisions,
        allowed_fields: allowed_fields,
        approval_required_fields: approval_required_fields,
        denied_fields: denied_fields,
        unsupported_fields: unsupported_fields,
        submittable: submittable?
      }
    end

    private

      def fields_for(decision)
        decisions.select { |_field, value| value == decision }.keys
      end

      def sanitize_values(hash)
        hash.each_with_object({}) do |(key, value), memo|
          memo[key] = case value
                      when Integer, String, Symbol, TrueClass, FalseClass, NilClass
                        value
                      when Array
                        value.map { |item| item.is_a?(Hash) ? sanitize_values(item) : item.to_s }
                      when Hash
                        sanitize_values(value)
                      else
                        value.to_s
                      end
        end
      end
  end

  # An optional, per-field attribute operation rule for Net::SFTP::Session.
  #
  # Attach one to a session (so both #setstat by path and #fsetstat by handle
  # enforce it):
  #
  #   policy = Net::SFTP::AttributePolicy.maintenance_window
  #   sftp = Net::SFTP::Session.new(ssh, 6, attribute_policy: policy)
  #
  # Or pass it per call (it overrides the session policy for that request):
  #
  #   sftp.setstat!(path, attrs, attribute_policy: policy)
  #   sftp.fsetstat!(handle, attrs, policy)
  #
  # The maintenance-window preset permits the timestamp fields the ops script
  # needs (:atime, :mtime and their nanosecond components) and gates owner
  # and permission fields (:uid, :gid, :owner, :group, :permissions) behind
  # a separate approval. Any other field also requires approval by default;
  # pass +default: :allow+ or build a custom policy to change that.
  class AttributePolicy
    # The rule's name, carried on rejection errors and review records.
    attr_reader :name

    # Fields classified as directly allowed.
    attr_reader :allow

    # Fields classified as requiring a separate approval grant.
    attr_reader :require_approval

    # Fields explicitly forbidden.
    attr_reader :deny

    # The decision applied to fields not listed in any bucket.
    attr_reader :default_decision

    # Optional callable receiving a field symbol and returning a decision
    # (+:allowed+, +:approval_required+, or +:denied+).
    attr_reader :decider

    DECISIONS = %i[allowed approval_required denied].freeze

    # Builds a custom rule. +allow+, +require_approval+, and +deny+ are arrays
    # of attribute keys (symbols or strings). +default+ is one of
    # +:allow/+:allowed+, +:approval_required+, or +:deny/+:denied+. A block
    # may be supplied as a per-field decider with the same return values.
    def initialize(name: nil, allow: [], require_approval: [], deny: [], default: :deny, &decider)
      @name = name
      @allow = normalize_fields(allow)
      @require_approval = normalize_fields(require_approval)
      @deny = normalize_fields(deny)
      @default_decision = normalize_decision(default)
      @decider = decider

      overlaps = (@allow & @deny) | (@allow & @require_approval) | (@deny & @require_approval)
      raise ArgumentError, "attribute policy fields cannot be in more than one bucket: #{overlaps.map(&:inspect).join(", ")}" if overlaps.any?
    end

    # The maintenance-window rule: timestamp updates are permitted; changing
    # owner/group or permissions requires a separate approval. Every other
    # attribute field defaults to requiring approval as well.
    def self.maintenance_window(name: "maintenance-window", **options)
      new(
        name: name,
        allow: %i[atime mtime atime_nseconds mtime_nseconds],
        require_approval: %i[uid gid owner group permissions],
        deny: [],
        default: :approval_required,
        **options
      )
    end

    # A rule that authorizes every encodable field (equivalent to having no
    # policy, but useful when an explicit policy object is required).
    def self.allow_all(name: "allow-all")
      new(name: name, default: :allowed)
    end

    # Returns the authorization decision for a single attribute +field+.
    # Protocol capability is evaluated separately by AttributeReview.
    def classify(field)
      key = field.to_sym
      if @decider
        decision = @decider.call(key)
        return normalize_decision(decision) if decision
      end
      return :allowed if @allow.include?(key)
      return :denied if @deny.include?(key)
      return :approval_required if @require_approval.include?(key)
      @default_decision
    end

    # Builds a review for this policy against the given protocol driver.
    def review(protocol, operation, target, attributes, approval: nil)
      AttributeReview.build(protocol, operation, target, attributes,
                            policy: self, approval: approval)
    end

    # A JSON-friendly description of the rule configuration.
    def to_h
      {
        "name" => name,
        "allow" => allow.map(&:to_s),
        "require_approval" => require_approval.map(&:to_s),
        "deny" => deny.map(&:to_s),
        "default_decision" => default_decision.to_s,
        "decider" => !@decider.nil?
      }
    end

    private

      def normalize_fields(fields)
        Array(fields).map { |field| field.to_sym }.uniq
      end

      def normalize_decision(decision)
        case decision.to_sym
        when :allow, :allowed then :allowed
        when :deny, :denied then :denied
        when :approval_required then :approval_required
        else raise ArgumentError, "unknown attribute decision #{decision.inspect}; expected one of #{DECISIONS.inspect}"
        end
      end
  end

  # The prompt's wording calls this a "rule"; AttributeRule is the explicit
  # alias for the same policy object.
  AttributeRule = AttributePolicy

end; end
