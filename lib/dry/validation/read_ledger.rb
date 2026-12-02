# frozen_string_literal: true

module Dry
  module Validation
    # A single observation of an actual field read performed inside a rule
    #
    # Unlike the keys declared with `rule(...)`, which only decide whether a
    # rule is executed (schema dependency gating), a +ReadEvent+ records one
    # concrete access through the rule's +Values+ object: the access method,
    # the spec written by the rule, the normalized path that was traversed and
    # the transformed value that came back.
    #
    # @api public
    class ReadEvent
      # @!attribute [r] sequence
      #   @return [Integer] 1-based read sequence within the owning rule invocation
      #   @api public
      attr_reader :sequence

      # @!attribute [r] rule_index
      #   @return [Integer] 1-based position of the rule in the contract
      #   @api public
      attr_reader :rule_index

      # @!attribute [r] rule_keys
      #   @return [Array] The dependency keys declared on the rule (execution gating only)
      #   @api public
      attr_reader :rule_keys

      # @!attribute [r] method
      #   @return [Symbol] The Values access method used (`:[]`, `:key?`, `:dig`, ...)
      #   @api public
      attr_reader :method

      # @!attribute [r] spec
      #   @return [Object] The path spec exactly as written by the rule
      #   @api public
      attr_reader :spec

      # @!attribute [r] path
      #   @return [Array] Normalized path actually traversed
      #   @api public
      attr_reader :path

      # @!attribute [r] paths
      #   @return [Array<Array>] Every leaf path resolved from the spec (multi-value reads)
      #   @api public
      attr_reader :paths

      # @!attribute [r] value
      #   @return [Object] The transformed value read, for allowed reads
      #   @api public
      attr_reader :value

      # @!attribute [r] decision
      #   @return [Symbol] `:allowed` or `:denied`
      #   @api public
      attr_reader :decision

      # @!attribute [r] location
      #   @return [String] `file:line` of the rule call site that performed the read
      #   @api public
      attr_reader :location

      # @!attribute [r] granted_paths
      #   @return [Array<Array>, nil] Grant paths in effect for the rule (nil = audit-only)
      #   @api public
      attr_reader :granted_paths

      # @api private
      def initialize(sequence:, rule_index:, rule_keys:, method:, spec:, path:, paths:,
                     value:, decision:, location:, granted_paths:)
        @sequence = sequence
        @rule_index = rule_index
        @rule_keys = rule_keys
        @method = method
        @spec = spec
        @path = path
        @paths = paths
        @value = value
        @decision = decision
        @location = location
        @granted_paths = granted_paths
      end

      # @return [Boolean]
      #
      # @api public
      def allowed?
        decision.equal?(:allowed)
      end

      # @return [Boolean]
      #
      # @api public
      def denied?
        decision.equal?(:denied)
      end

      # @return [Hash]
      #
      # @api public
      def to_h
        {
          sequence: sequence,
          rule_index: rule_index,
          rule_keys: rule_keys,
          method: method,
          spec: spec,
          path: path,
          paths: paths,
          value: value,
          decision: decision,
          location: location,
          granted_paths: granted_paths
        }
      end

      # @return [String]
      #
      # @api public
      def inspect
        "#<#{self.class} rule=#{rule_index} #{decision} #{path.inspect} " \
          "via #{method.inspect} at #{location}>"
      end
    end

    # A rule lifecycle observation for one contract call
    #
    # @api public
    class RuleEvent
      # @!attribute [r] kind
      #   @return [Symbol] `:entered` when the rule block was evaluated, `:skipped` otherwise
      #   @api public
      attr_reader :kind

      # @!attribute [r] rule_index
      #   @return [Integer] 1-based position of the rule in the contract
      #   @api public
      attr_reader :rule_index

      # @!attribute [r] rule_keys
      #   @return [Array] Dependency keys declared on the rule
      #   @api public
      attr_reader :rule_keys

      # @!attribute [r] reason
      #   @return [Symbol, nil] Skip reason (currently `:schema_error`)
      #   @api public
      attr_reader :reason

      # @api private
      def initialize(kind:, rule_index:, rule_keys:, reason: nil)
        @kind = kind
        @rule_index = rule_index
        @rule_keys = rule_keys
        @reason = reason
      end

      # @return [Boolean]
      #
      # @api public
      def entered?
        kind.equal?(:entered)
      end

      # @return [Boolean]
      #
      # @api public
      def skipped?
        kind.equal?(:skipped)
      end

      # @return [Hash]
      #
      # @api public
      def to_h
        {kind: kind, rule_index: rule_index, rule_keys: rule_keys, reason: reason}
      end

      # @return [String]
      #
      # @api public
      def inspect
        "#<#{self.class} #{kind} rule=#{rule_index} keys=#{rule_keys.inspect} " \
          "reason=#{reason.inspect}>"
      end
    end

    # Per-call audit trail ("read receipt") for a contract validation
    #
    # The ledger is created fresh for every {Contract#call} and shared by the
    # per-rule gates built while rules execute. It never carries permissions
    # across calls or rules: each {ReadGate} is constructed from one rule's own
    # `reads:` grants.
    #
    # @api public
    class ReadLedger
      # @!attribute [r] entries
      #   @return [Array<ReadEvent, RuleEvent>] All observations in occurrence order
      #   @api public
      attr_reader :entries

      # @!attribute [r] schema_error_paths
      #   @return [Array<Array>] Schema error paths produced before rules ran
      #   @api public
      attr_reader :schema_error_paths

      # @!attribute [r] current_rule_index
      #   @return [Integer, nil] Index of the rule currently executing
      #   @api private
      attr_reader :current_rule_index

      # @api private
      def initialize
        @entries = []
        @rule_events = []
        @read_events = []
        @denials = []
        @schema_error_paths = []
        @current_rule_index = nil
      end

      # Record that a rule's block is about to be evaluated
      #
      # @param rule_index [Integer]
      # @param rule_keys [Array]
      #
      # @return [RuleEvent]
      #
      # @api private
      def rule_entered(rule_index:, rule_keys:)
        @current_rule_index = rule_index
        record_rule_event(RuleEvent.new(kind: :entered, rule_index: rule_index, rule_keys: rule_keys))
      end

      # Record that a rule was not evaluated because a dependency failed schema checks
      #
      # @param rule_index [Integer]
      # @param rule_keys [Array]
      # @param reason [Symbol]
      #
      # @return [RuleEvent]
      #
      # @api private
      def rule_skipped(rule_index:, rule_keys:, reason:)
        @current_rule_index = nil
        record_rule_event(
          RuleEvent.new(kind: :skipped, rule_index: rule_index, rule_keys: rule_keys, reason: reason)
        )
      end

      # Record one observed field read
      #
      # @param event [ReadEvent]
      #
      # @return [ReadEvent]
      #
      # @api private
      def record_read(event)
        @read_events << event
        @denials << event if event.denied?
        @entries << event
        event
      end

      # Snapshot schema error paths for attribution of dependency skips
      #
      # @param paths [Array]
      #
      # @return [void]
      #
      # @api private
      def record_schema_error_paths(paths)
        paths.each do |path|
          normalized = Array(path).map do |segment|
            segment.respond_to?(:to_sym) ? segment.to_sym : segment
          end
          @schema_error_paths << normalized unless @schema_error_paths.include?(normalized)
        end
      end

      # Rule lifecycle events in occurrence order
      #
      # @return [Array<RuleEvent>]
      #
      # @api public
      def rule_events
        @rule_events.dup
      end

      # Rules whose blocks were actually entered
      #
      # @return [Array<RuleEvent>]
      #
      # @api public
      def rule_entries
        @rule_events.select(&:entered?)
      end

      # Rules skipped before their block ran
      #
      # @return [Array<RuleEvent>]
      #
      # @api public
      def rule_skips
        @rule_events.select(&:skipped?)
      end

      # All actual read events, optionally filtered by rule index
      #
      # @param rule_index [Integer, nil]
      #
      # @return [Array<ReadEvent>]
      #
      # @api public
      def reads(rule_index: nil)
        events = rule_index ? @read_events.select { |event| event.rule_index == rule_index } : @read_events
        events.dup
      end

      # Denied read events
      #
      # @return [Array<ReadEvent>]
      #
      # @api public
      def denials
        @denials.dup
      end

      # @return [Boolean]
      #
      # @api public
      def denied?
        !@denials.empty?
      end

      # Compact hash representation suitable for logs and checks
      #
      # @return [Hash]
      #
      # @api public
      def to_h
        {
          schema_error_paths: @schema_error_paths,
          rule_events: @rule_events.map(&:to_h),
          reads: @read_events.map(&:to_h),
          denials: @denials.map(&:to_h)
        }
      end

      private

      def record_rule_event(event)
        @rule_events << event
        @entries << event
        event
      end
    end
  end
end
