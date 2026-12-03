# frozen_string_literal: true

require_relative "common"

module URI
  # A connection plan that retains its own parsing contract.
  #
  # Two internal clients can share the URI library while disagreeing about
  # which parsing rules apply: one may still need the legacy RFC 2396
  # behavior, while another has migrated to RFC 3986.  A ConnectionPlan
  # captures the parser that owns it at construction time and keeps using
  # that same object for every relative-reference resolution, so changing
  # the process-wide default (URI.parser=) can never make an established
  # plan silently parse or admit a different target.
  #
  # Admission is decided from the final destination produced after relative
  # reference merging (and any copy), not from the base URI alone.
  class ConnectionPlan
    # The absolute base URI the plan was created from.
    attr_reader :base_uri

    # The parser instance retained by this plan.  This is a concrete object,
    # never a lazily-resolved process default, so the contract is stable.
    attr_reader :parser

    # :call-seq:
    #   ConnectionPlan.new(base, parser: URI::DEFAULT_PARSER)
    #
    # Creates a plan for +base+ (a URI string or URI::Generic) whose parsing
    # contract is +parser+.  The parser is stored explicitly and used for all
    # later resolution, independently of the process-wide default.
    def initialize(base, parser: DEFAULT_PARSER)
      @parser = parser
      @base_uri = parser.__send__(:convert_to_uri, base)
      raise BadURIError, "relative URI: #{@base_uri}" unless @base_uri.absolute?
    end

    # Resolves +relative+ against the retained base URI using the plan's own
    # parser and returns the resulting, absolute final destination URI.
    #
    # The relative reference is parsed by the retained parser (rather than the
    # process default), and the merged copy carries that same parser, so the
    # result cannot drift when another caller changes URI.parser.
    def resolve(relative)
      ref = @parser.__send__(:convert_to_uri, relative)
      @base_uri.merge(ref)
    end

    alias + resolve
  end
end
