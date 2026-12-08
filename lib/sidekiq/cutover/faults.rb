# frozen_string_literal: true

module Sidekiq
  module Cutover
    # Raised by the fault plan to model a delivery whose acknowledgement was
    # lost or whose deadline expired after the Redis pipeline had run.
    class DeliveryTimeout < Error
    end

    # Raised when a batch cannot be delivered after all attempts.
    class DeliveryError < Error
      def initialize(message, cause: nil)
        super(message)
        set_backtrace(cause.backtrace) if cause.respond_to?(:backtrace)
      end
    end

    # Deterministic, thread-safe fault injection used by the pressure harness.
    # A scheduled fault fires exactly once for the matching
    # (batch id, attempt, delivery point) and is then removed.
    class FaultPlan
      POINTS = %i[before_delivery after_delivery].freeze

      def initialize
        @mutex = Mutex.new
        @schedules = {}
        @events = []
      end

      def timeout_after_delivery(batch_id, attempt: 1)
        schedule(batch_id, attempt, :after_delivery,
          DeliveryTimeout.new("injected delivery timeout for batch #{batch_id} (attempt #{attempt})"))
      end

      def timeout_before_delivery(batch_id, attempt: 1)
        schedule(batch_id, attempt, :before_delivery,
          DeliveryTimeout.new("injected delivery timeout for batch #{batch_id} (attempt #{attempt})"))
      end

      def inject(point:, batch_id:, attempt:)
        fault = @mutex.synchronize do
          @events << {point: point, batch_id: batch_id, attempt: attempt, at: Process.clock_gettime(Process::CLOCK_MONOTONIC)}
          @schedules.delete([batch_id, attempt, point])
        end
        raise fault if fault
      end

      def events
        @mutex.synchronize { @events.dup }
      end

      def scheduled_count
        @mutex.synchronize { @schedules.size }
      end

      private

      def schedule(batch_id, attempt, point, fault)
        raise ArgumentError, "unknown fault point #{point}" unless POINTS.include?(point)

        @mutex.synchronize do
          @schedules[[batch_id.to_s, attempt.to_i, point.to_sym]] = fault
        end
      end
    end
  end
end
