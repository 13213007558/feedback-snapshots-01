module Net; module SFTP

  # The base exception class for the SFTP system.
  class Exception < RuntimeError; end

  # Raised when the SFTP channel closes while requests are pending or before
  # the session is open, and when sending on a closed session.
  class SessionClosedError < Net::SFTP::Exception
    def initialize(message = "SFTP session closed")
      super
    end
  end

  # A exception class for reporting a non-success result of an operation.
  class StatusException < Net::SFTP::Exception

    # The response object that caused the exception.
    attr_reader :response

    # The error code (numeric)
    attr_reader :code

    # The description of the error
    attr_reader :description

    # Any incident-specific text given when the exception was raised
    attr_reader :text

    # Create a new status exception that reports the given code and
    # description.
    def initialize(response, text=nil)
      @response, @text = response, text
      @code = response.code
      @description = response.message
      @description = Response::MAP[@code] if @description.nil? || @description.empty?
    end

    # Override the default message format, to include the code and
    # description.
    def message
      m = super.dup
      m << " #{text}" if text
      m << " (#{code}, #{description.inspect})"
    end

  end

  # Base class for failures detected by the optional attribute operation
  # rule before a SETSTAT/FSETSTAT packet is submitted. Every such failure
  # carries the fully classified +review+ (see Net::SFTP::AttributeReview),
  # so callers can tell protocol-capability problems apart from approval
  # decisions and inspect every field of the rejected request.
  class AttributeOperationError < Net::SFTP::Exception

    # The AttributeReview that classified the request's fields.
    attr_reader :review

    def initialize(review, message=nil)
      @review = review
      super(message || default_message)
    end

    # Always false: the rule runs before the request packet is encoded and
    # sent, so a raised attribute operation error means the whole change was
    # not submitted to the server.
    def submitted?
      false
    end

    private

      def default_message
        "SFTP attribute change was not submitted"
      end
  end

  # Raised when an attribute hash contains a field that the negotiated SFTP
  # protocol version's Attributes codec cannot encode. This is a server
  # protocol-capability condition, distinct from an approval refusal
  # (Net::SFTP::AttributePolicyRejected). The whole request is held back.
  class UnsupportedAttributeError < AttributeOperationError

    # The negotiated SFTP protocol version (e.g. 4 or 6).
    attr_reader :protocol_version

    # The attribute keys that this protocol version does not support.
    attr_reader :unsupported_fields

    def initialize(review)
      @protocol_version = review.protocol_version
      @unsupported_fields = review.unsupported_fields
      fields = unsupported_fields.map(&:inspect).join(", ")
      super(review, "SFTP protocol version #{protocol_version} does not support attribute field(s) #{fields}; " \
                    "the entire attribute change was not submitted")
    end
  end

  # Raised when the configured Net::SFTP::AttributePolicy (or the caller's
  # approval attestation) refuses one or more fields of a SETSTAT/FSETSTAT
  # request. The complete attribute hash is validated as one unit before any
  # packet is sent, so on rejection the server receives nothing for the
  # change and the business can treat the whole operation as uncommitted.
  class AttributePolicyRejected < AttributeOperationError

    # The name of the policy that refused the request, if any.
    attr_reader :policy_name

    # Fields the policy explicitly forbids.
    attr_reader :denied_fields

    # Fields that require a separate approval which was not presented (or did
    # not cover the field).
    attr_reader :approval_required_fields

    # The approval attestation carried with the call, if any.
    attr_reader :approval

    def initialize(review)
      @policy_name = review.policy_name
      @denied_fields = review.denied_fields
      @approval_required_fields = review.approval_required_fields
      @approval = review.approval
      blocked = (denied_fields + approval_required_fields).uniq.map(&:inspect).join(", ")
      rule = policy_name ? " by attribute policy #{policy_name.inspect}" : ""
      super(review, "attribute change rejected#{rule} for field(s) #{blocked}; " \
                    "the entire change was not submitted (no SETSTAT/FSETSTAT packet sent)")
    end
  end

  # Alias for callers that think of the rule as an approval gate.
  AttributeApprovalDenied = AttributePolicyRejected

  # Alias for the capability failure, naming the missing server support.
  AttributeNotSupportedError = UnsupportedAttributeError

end; end
