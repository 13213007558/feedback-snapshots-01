# frozen_string_literal: true

module Rack
  module Test
    # A shareable, privacy-safe record of what happened while a multipart
    # fixture streamed its underlying IO into a request buffer.
    #
    # The record deliberately exposes only an anonymous fixture identifier
    # and streaming telemetry. It never stores the file path, the
    # +original_filename+, or any of the file's bytes, so it is safe to copy
    # verbatim into a bug report or support ticket.
    #
    # Use {Rack::Test::UploadedFile#io_record} (opt-in via +io_record: true+)
    # to obtain one. For the even smaller payload suitable for a ticket, use
    # {#to_ticket}.
    class IoRecord
      # Ordered failure categories surfaced by {#failure}. +:none+ means the
      # last append completed without an error.
      CATEGORIES = %i[
        none
        append_failed
        rewind_failed
        io_closed
        io_error
      ].freeze

      # Monotonic counter backing the anonymous identifiers.
      @sequence = 0
      @sequence_mutex = Mutex.new

      class << self
        # Return the next anonymous, path-independent fixture identifier.
        # The identifier is opaque and contains no path or filename data.
        def next_identifier
          id = @sequence_mutex.synchronize { @sequence += 1 }
          "fixture-%04d" % id
        end
      end

      # The anonymous, shareable identifier for the fixture (e.g.
      # +"fixture-0007"+). Never derived from the path or filename.
      attr_reader :identifier

      # Number of times the fixture has appended itself to a buffer.
      attr_reader :attempts

      # Number of append attempts that raised before completing.
      attr_reader :failures

      # The failure category of the most recent attempt, or +:none+ when the
      # most recent attempt succeeded (or no attempt has happened yet).
      attr_reader :failure

      # The IO position observed when the most recent failure was raised, or
      # +nil+ when the position could not be read.
      attr_reader :failure_position

      # The IO position after the fixture's recovery (+#rewind+) ran, or
      # +nil+ when recovery could not restore the position to the start.
      attr_reader :recovered_position

      # Whether the underlying IO looked reusable at the end of the most
      # recent attempt.
      attr_reader :reusable

      def initialize(identifier = self.class.next_identifier)
        @identifier = identifier
        @attempts = 0
        @failures = 0
        @failure = :none
        @failure_position = nil
        @recovered_position = nil
        @reusable = true
      end

      # Record one append attempt. +error+ is +nil+ on success.
      #
      # +stream+ is the underlying IO; +recovered_position+ is the position
      # after recovery ran (or +nil+ when it could not be restored);
      # +failure_position+ is the position observed when the error was raised,
      # before recovery rewound the stream; +phase+ is +:read+ (streaming or
      # appending) or +:rewind+ (the pre-read rewind failed).
      def record(error, stream, recovered_position, failure_position = nil, phase = :read)
        @attempts += 1

        if error.nil?
          @failure = :none
          @failure_position = nil
        else
          @failures += 1
          @failure = classify(error, stream, phase)
          @failure_position = failure_position
        end

        @recovered_position = recovered_position
        @reusable = reusable_stream?(stream, recovered_position)
        nil
      end

      # Return +true+ when another append can rely on the same IO object.
      #
      # A stream is reusable when it is not closed and its position has been
      # restored to the start, so a subsequent +#append_to+ reads the full
      # content from the beginning.
      def reusable?
        @reusable
      end

      # The minimal, share-safe payload for a support ticket. Contains only
      # the anonymous fixture identifier and the failure classification.
      def to_ticket
        { fixture: @identifier, failure: @failure }
      end

      # Full telemetry as a plain Hash. Paths, filenames, and file bytes are
      # never included.
      def to_h
        {
          identifier: @identifier,
          attempts: @attempts,
          failures: @failures,
          failure: @failure,
          failure_position: @failure_position,
          recovered_position: @recovered_position,
          reusable: @reusable,
        }
      end

      private

      # Classify a failure from where it originated. A stream that is closed
      # or unreadable is an IO-level problem; a failure during the pre-read
      # rewind is a rewind failure; any other error (including one raised by
      # the receiving buffer while it is being appended to) is an append
      # failure that leaves the IO itself intact.
      def classify(error, stream, phase)
        return :io_closed if closed?(stream)
        return :io_error if error.is_a?(SystemCallError)
        return :rewind_failed if phase == :rewind
        return :io_error if error.is_a?(IOError) && !readable?(stream)

        :append_failed
      end

      def reusable_stream?(stream, recovered_position)
        return false if closed?(stream)
        return false unless recovered_position && recovered_position.zero?

        true
      end

      def closed?(stream)
        stream.respond_to?(:closed?) ? stream.closed? : false
      rescue IOError
        true
      end

      def readable?(stream)
        return false if closed?(stream)

        stream.pos
        true
      rescue IOError, SystemCallError
        false
      end
    end

    # @private Null object used when a fixture did not opt in to recording,
    # so the hot path performs no allocation or bookkeeping.
    class NullIoRecord
      def record(*)
        nil
      end
    end
  end
end
