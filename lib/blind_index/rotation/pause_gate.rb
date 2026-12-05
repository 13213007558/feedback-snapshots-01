module BlindIndex
  module Rotation
    # Deterministic pause/resume gate for the local record double.
    #
    # Wire it as the backfill's +on_batch_read+ hook: the backfill thread
    # signals that a batch has been read and blocks inside the hook until the
    # driver performs the generation switch and the racing online write and
    # calls +release+.
    class PauseGate
      def initialize
        @mutex = Mutex.new
        @condition = ConditionVariable.new
        @pause_next = false
        @reached = false
        @released = false
        @batch = nil
        @report = nil
      end

      # Arm the gate so the next batch-read hook blocks.
      def arm!
        @mutex.synchronize do
          @pause_next = true
          @reached = false
          @released = false
          @batch = nil
          @report = nil
        end
      end

      # Hook signature: +on_batch_read.call(snapshots, report)+.
      def call(batch, report = nil)
        should_pause = false
        @mutex.synchronize do
          @batch = batch
          @report = report
          @reached = true
          @condition.broadcast

          should_pause = @pause_next
          @pause_next = false
          if should_pause
            @released = false
            @condition.wait(@mutex) until @released
          end
        end
      end

      # Blocks until the paused batch has been read; returns its snapshots.
      def wait_for_read(timeout: 10)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
        @mutex.synchronize do
          until @reached
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            raise "PauseGate timed out waiting for batch read" if remaining <= 0
            @condition.wait(@mutex, remaining)
          end
          @batch
        end
      end

      def batch
        @mutex.synchronize { @batch }
      end

      def report
        @mutex.synchronize { @report }
      end

      def release
        @mutex.synchronize do
          @released = true
          @condition.broadcast
        end
      end

      def released?
        @mutex.synchronize { @released }
      end
    end
  end
end
