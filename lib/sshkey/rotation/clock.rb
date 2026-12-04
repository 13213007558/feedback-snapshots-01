# frozen_string_literal: true

class SSHKey
  module Rotation
    # Deterministic, injectable clock used by rotation-window checks.
    #
    # The demo drives every state transition through one {FixedClock}, so the
    # accepted public-key set at a parallel-window point and after expiry is
    # reproducible without relying on wall-clock time.
    class FixedClock
      attr_reader :now, :start

      # @param start [Time, Integer, nil] fixed starting instant (UTC)
      def initialize(start = Time.utc(2026, 12, 4, 9, 0, 0))
        @start = coerce(start)
        @now = @start
      end

      # Advance the clock by +seconds+ and return the new instant.
      def advance(seconds)
        @now += seconds.to_i
        @now
      end

      # Move the clock to an explicit instant.
      def seek(value)
        @now = coerce(value)
      end

      # ISO-8601 UTC timestamp of the current instant.
      def iso8601
        @now.utc.iso8601
      end

      # Integer epoch seconds of the current instant.
      def epoch
        @now.to_i
      end

      private

      def coerce(value)
        case value
        when Time then value.utc
        when Integer then Time.at(value).utc
        when String then Time.parse(value).utc
        else raise ArgumentError, "unsupported clock instant: #{value.inspect}"
        end
      end
    end
  end
end
