# frozen_string_literal: true

module Sidekiq
  module Cutover
    # Immutable routing policy for one reload generation.
    #
    #   :old   every submission goes to the original Redis
    #   :new   every submission goes to the new Redis
    #   :split batches/singles alternate between the two independent Redises
    class RoutingPolicy
      MODES = %i[old new split].freeze

      attr_reader :mode, :generation

      def initialize(mode: :old, generation: 0)
        mode = mode.to_sym
        raise ArgumentError, "unknown routing mode: #{mode.inspect}" unless MODES.include?(mode)

        @mode = mode
        @generation = generation.to_i
      end

      def ==(other)
        other.is_a?(RoutingPolicy) && mode == other.mode && generation == other.generation
      end
      alias_method :eql?, :==
    end

    # Thread-safe backend selector. {#reload!} atomically swaps the active
    # policy so an online queue-entry switch never leaves a caller with a
    # half-configured router. A batch selects its backend once and keeps it for
    # every retry, so a timed-out first delivery and its resend always land on
    # the same Redis.
    class Router
      attr_reader :generation

      def initialize(mode: :old)
        @mutex = Mutex.new
        @policy = RoutingPolicy.new(mode: mode, generation: 0)
        @generation = 0
        @batch_sequence = 0
        @single_sequence = 0
      end

      def mode
        @mutex.synchronize { @policy.mode }
      end

      def policy
        @mutex.synchronize { @policy }
      end

      # Select +:old+ or +:new+ for a submission of +kind+ (:batch or :single).
      def backend_for(kind)
        @mutex.synchronize do
          case @policy.mode
          when :old
            :old
          when :new
            :new
          when :split
            sequence = kind == :batch ? (@batch_sequence += 1) : (@single_sequence += 1)
            sequence.odd? ? :old : :new
          end
        end
      end

      # Atomically install a new policy. When +mode+ is omitted the current mode
      # is kept but the generation advances (a config reload with unchanged
      # routing).
      def reload!(mode: nil)
        @mutex.synchronize do
          mode ||= @policy.mode
          @generation += 1
          @policy = RoutingPolicy.new(mode: mode, generation: @generation)
          @policy
        end
      end
    end
  end
end
