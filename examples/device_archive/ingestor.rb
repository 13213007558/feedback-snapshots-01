# frozen_string_literal: true

require_relative 'records'

module DeviceArchive
  # Outcome of attempting to ingest one frame.
  #
  # +status+ is one of:
  #   :empty      - legacy blank business field (v1, value_length == 0)
  #   :value      - a real business value was indexed
  #   :missing    - modern record with a required field absent (v2, empty)
  #   :truncated  - declared bytes were not all present
  #   :bad_version- unknown generation tag
  class Outcome
    attr_reader :status, :device_id, :version, :value, :reason

    def initialize(status, device_id:, version:, value: nil, reason: nil)
      @status = status
      @device_id = device_id
      @version = version
      @value = value
      @reason = reason
    end

    def indexed?
      status == :value || status == :empty
    end
  end

  # Raised internally when a frame does not contain the bytes it declares.
  class TruncatedFrame < StandardError; end

  # Splits an arbitrary byte stream into length-bounded frames.
  #
  # Data may arrive in chunks of any size; frames are reassembled from a
  # retained tail so the classification of a frame never depends on where the
  # chunk boundary fell.  A frame is only emitted once *all* of its declared
  # bytes are present, so a short frame can never read into the frame behind
  # it - that borrowing is exactly how a malformed record used to register the
  # next device's value as its own.
  class FrameStream
    def initialize
      @buffer = String.new(encoding: Encoding::BINARY)
    end

    # Yields [header, payload_string] for every frame whose full declared size
    # has arrived.  Any leading partial frame stays buffered for a later chunk
    # or for #flush to report as truncated.
    def push(chunk)
      @buffer << chunk.to_s
      while @buffer.bytesize >= HEADER_SIZE
        header = FrameHeader.read(@buffer.byteslice(0, HEADER_SIZE))
        frame_size = HEADER_SIZE + header.payload_length
        break if @buffer.bytesize < frame_size

        payload = @buffer.byteslice(HEADER_SIZE, header.payload_length)
        @buffer = @buffer.byteslice(frame_size, @buffer.bytesize - frame_size)
        yield header, payload
      end
    end

    # A non-empty remainder at end-of-stream is a frame cut off mid-flight.
    # A complete header lets us report the identity the frame claimed; a
    # remainder shorter than a header cannot be identified at all.
    def flush
      remainder = @buffer
      @buffer = String.new(encoding: Encoding::BINARY)
      return if remainder.empty?

      if remainder.bytesize < HEADER_SIZE
        yield :truncated_header, nil
      else
        yield :truncated_payload, FrameHeader.read(remainder.byteslice(0, HEADER_SIZE))
      end
    end
  end

  class Ingestor
    # The published index.  Only fully validated frames are ever written here,
    # so a bad record cannot modify or delete an existing entry.  #index
    # returns a frozen snapshot; mutation happens internally through #ingest.
    def initialize
      @index = {}
      @alarms = []
    end

    def index
      @index.dup.freeze
    end

    def alarms
      @alarms.dup
    end

    # Ingest one complete, length-bounded frame.  Returns an Outcome and never
    # raises on malformed data.
    def ingest(header, payload_bytes)
      outcome = classify(header, payload_bytes)
      record_alarm(outcome)
      apply(outcome)
      outcome
    end

    # Convenience wrapper: feed a whole stream (or one chunk at a time) and
    # get back the ordered outcomes.  Reassembly is handled by FrameStream.
    def process(chunk)
      outcomes = []
      @stream ||= FrameStream.new
      @stream.push(chunk) do |header, payload|
        outcomes << ingest(header, payload)
      end
      outcomes
    end

    def finish
      outcomes = []
      @stream ||= FrameStream.new
      @stream.flush do |kind, header|
        outcome =
          if kind == :truncated_payload
            Outcome.new(:truncated, device_id: header.device_id.to_i,
                                    version: header.version.to_i,
                                    reason: 'frame ends before its declared payload')
          else
            Outcome.new(:truncated, device_id: nil, version: nil,
                                    reason: 'stream ends before a full header')
          end
        record_alarm(outcome)
        outcomes << outcome
      end
      outcomes
    end

    private

    def classify(header, payload_bytes)
      device_id = header.device_id.to_i
      version = header.version.to_i

      unless SUPPORTED_VERSIONS.include?(version)
        return bad(device_id, version, :bad_version, "unknown version #{version}")
      end

      payload = read_payload(payload_bytes)
      return payload if payload.is_a?(Outcome)

      if payload.value_length.zero?
        classify_empty(device_id, version)
      else
        Outcome.new(:value, device_id: device_id, version: version,
                            value: payload.business_value.dup)
      end
    rescue ::IOError, EOFError, TruncatedFrame => e
      Outcome.new(:truncated, device_id: header.device_id.to_i,
                              version: header.version.to_i,
                              reason: e.message)
    end

    def read_payload(payload_bytes)
      declared = ArchivePayload.new.read(payload_bytes)

      # The payload must account for exactly its own bytes.  A value that
      # promises more bytes than the frame carries is truncated rather than
      # being allowed to borrow from the next record.
      consumed = 2 + declared.value_length
      if consumed > payload_bytes.bytesize
        raise TruncatedFrame,
              "value declares #{declared.value_length} bytes but frame has " \
              "#{payload_bytes.bytesize - 2}"
      end

      declared
    end

    def classify_empty(device_id, version)
      if version == MODERN_VERSION
        bad(device_id, version, :missing,
            'modern record requires a business value')
      else
        Outcome.new(:empty, device_id: device_id, version: version,
                            value: String.new(encoding: Encoding::BINARY))
      end
    end

    def bad(device_id, version, status, reason)
      Outcome.new(status, device_id: device_id, version: version,
                         reason: reason)
    end

    def record_alarm(outcome)
      return if outcome.indexed?

      @alarms << {
        status: outcome.status,
        device_id: outcome.device_id,
        version: outcome.version,
        reason: outcome.reason
      }
    end

    # Index mutation happens last and only for validated outcomes.  Bad
    # records never reach this method, so published entries stay intact and
    # every accepted identity/value pair belongs to its own frame.
    def apply(outcome)
      return unless outcome.indexed?

      @index[outcome.device_id] = outcome.value
    end
  end
end
