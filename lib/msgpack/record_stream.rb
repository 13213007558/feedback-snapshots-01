# frozen_string_literal: true

require "msgpack"
require "zlib"

module MessagePack
  # Resilient, boundary-preserving record streaming on top of MessagePack.
  #
  # The upstream Packer finishes encoding into its own buffer long before the
  # destination IO has accepted every byte.  A plain concatenation of
  # MessagePack objects has no record boundary at the transport layer: when a
  # large object is truncated by a short write or an IO error and the caller
  # keeps appending the next record on the same stream, the receiver can never
  # re-align.
  #
  # +RecordStream+ wraps every record in a self-delimiting frame:
  #
  #   magic(4) "MPRS" | version(u8)=1 | flags(u8)=0 | sequence(u64 BE) |
  #   payload_length(u64 BE) | MessagePack payload(payload_length) |
  #   crc32(u32 BE, over header + payload)
  #
  # The writer only advances its committed offset after the *whole frame* has
  # been accepted by the destination, loops over short writes, and fences the
  # stream permanently after any delivery error.  Recovery is an explicit
  # reconnect to a fresh destination followed by resending the failed frame
  # (its sequence is retained).  The reader decodes payloads with the real
  # +MessagePack::Unpacker+ and reports exact consumed positions and typed
  # truncation/protocol errors.
  module RecordStream
    MAGIC = "MPRS".b
    VERSION = 1
    FLAGS = 0
    HEADER_SIZE = 4 + 1 + 1 + 8 + 8 # 22 bytes
    CRC_SIZE = 4
    FRAME_OVERHEAD = HEADER_SIZE + CRC_SIZE
    U64_MAX = (1 << 64) - 1

    # Base class for every RecordStream error.
    class Error < StandardError; end

    # The byte stream does not start with a valid frame header / magic / version.
    class ProtocolError < Error; end

    class BadMagicError < ProtocolError
      attr_reader :offset, :actual

      def initialize(offset, actual)
        @offset = offset
        @actual = actual
        super("bad frame magic at stream offset #{offset}: expected #{MAGIC.inspect}, got #{actual.inspect}")
      end
    end

    class UnsupportedVersionError < ProtocolError
      attr_reader :offset, :version

      def initialize(offset, version)
        @offset = offset
        @version = version
        super("unsupported frame version #{version} at stream offset #{offset} (supported #{VERSION})")
      end
    end

    # A frame's declared length is impossible / out of range.
    class InvalidFrameError < ProtocolError
      attr_reader :offset, :sequence, :declared_length

      def initialize(message, offset:, sequence: nil, declared_length: nil)
        @offset = offset
        @sequence = sequence
        @declared_length = declared_length
        super(message)
      end
    end

    # CRC mismatch: bytes were corrupted or the stream is misaligned.
    class ChecksumError < ProtocolError
      attr_reader :sequence, :offset, :expected_crc, :actual_crc

      def initialize(sequence, offset, expected_crc, actual_crc)
        @sequence = sequence
        @offset = offset
        @expected_crc = expected_crc
        @actual_crc = actual_crc
        super("CRC32 mismatch for frame seq=#{sequence} at offset #{offset}: expected 0x#{format('%08x', expected_crc)}, got 0x#{format('%08x', actual_crc)}")
      end
    end

    # The stream ended in the middle of a frame.  +available_bytes+ is what the
    # receiver actually got; +expected_bytes+ is the segment size it was trying
    # to read.  Previously delivered records are unaffected.
    class TruncatedFrameError < Error
      attr_reader :frame_offset, :sequence, :phase, :expected_bytes, :available_bytes

      def initialize(message, frame_offset:, phase:, expected_bytes:, available_bytes:, sequence: nil)
        @frame_offset = frame_offset
        @phase = phase
        @expected_bytes = expected_bytes
        @available_bytes = available_bytes
        @sequence = sequence
        super(message)
      end
    end

    # MessagePack payload could not be decoded by the real unpacker.
    class DecodeError < ProtocolError
      attr_reader :sequence, :offset

      def initialize(sequence, offset, cause)
        @sequence = sequence
        @offset = offset
        super("MessagePack decode failed for frame seq=#{sequence} at offset #{offset}: #{cause.class}: #{cause.message}")
      end
    end

    # Details of the frame that was in flight when delivery failed.
    FailureInfo = Struct.new(
      :sequence,          # sequence of the frame that failed
      :frame_start_offset,# stream offset where that frame began (= last committed boundary)
      :frame_bytes_accepted, # bytes of the failed frame accepted before the error
      :committed_offset,  # committed offset before the failed frame
      :cause,             # original exception from the destination IO
      keyword_init: true
    ) do
      def partial_frame_bytes
        frame_bytes_accepted
      end

      def inspect
        "#<#{self.class} seq=#{sequence} frame_start=#{frame_start_offset} partial=#{frame_bytes_accepted} cause=#{cause.class}>"
      end
    end

    # Raised when a frame could not be fully delivered.  The writer is fenced and
    # must not be used again; inspect +failure+ for the recovery boundary.
    class WriteError < Error
      attr_reader :failure

      def initialize(failure)
        @failure = failure
        cause = failure.cause
        super("record stream write failed for seq=#{failure.sequence} at offset #{failure.frame_start_offset}: " \
              "#{cause.class}: #{cause.message}")
      end
    end

    # Raised when the caller tries to write to a writer that already failed.
    class BrokenStreamError < Error
      def initialize(failure = nil)
        if failure
          super("record stream is broken after failed frame seq=#{failure.sequence}; " \
                "reconnect a fresh destination and resend from seq=#{failure.sequence}")
        else
          super("record stream is broken")
        end
      end
    end

    # A fully delivered frame's position ledger entry.
    Receipt = Struct.new(
      :sequence, :start_offset, :end_offset, :payload_bytes, :frame_bytes,
      keyword_init: true
    )

    # A record delivered by the real MessagePack unpacker, with its exact
    # byte range in the framed stream.
    DeliveredRecord = Struct.new(
      :sequence, :object, :offset, :end_offset, :payload_bytes, :crc_valid,
      keyword_init: true
    )

    # Encodes records into framed frames and delivers them to an IO-like
    # destination.  All writes go through a bounded write-all loop so that
    # finite-capacity destinations (pipes, custom IO doubles) can accept a
    # frame in many short installments.
    class Writer
      DEFAULT_CHUNK_SIZE = 64 * 1024

      attr_reader :io, :write_chunk_size, :committed_offset, :records_written,
                  :next_sequence, :last_receipt, :failure

      def initialize(io, write_chunk_size: DEFAULT_CHUNK_SIZE, start_sequence: 1)
        raise ArgumentError, "RecordStream::Writer requires a destination IO" if io.nil?
        chunk = write_chunk_size.to_i
        raise ArgumentError, "write_chunk_size must be positive" if chunk <= 0

        @io = io
        @write_chunk_size = chunk
        @next_sequence = start_sequence.to_i
        @committed_offset = 0
        @records_written = 0
        @last_receipt = nil
        @failure = nil
        @broken = false
        @frame_bytes_written = 0
        @mutex = Mutex.new
      end

      def broken?
        @broken
      end

      def open?
        !@broken
      end

      # End offset of the last completely delivered frame; nil before the first
      # successful write.  This is the caller-visible "last complete object
      # position" in the destination byte stream.
      def last_complete_offset
        @committed_offset
      end

      # Encode +object+ as one MessagePack record, frame it, and deliver the
      # whole frame.  Returns a {Receipt}.  Any delivery error fences the writer
      # and raises {WriteError}; encoding errors propagate without fencing.
      def write_record(object)
        @mutex.synchronize do
          raise BrokenStreamError.new(@failure) if @broken

          sequence = @next_sequence
          payload = MessagePack.pack(object)
          payload.force_encoding(Encoding::BINARY)
          payload_length = payload.bytesize
          if payload_length > U64_MAX - FRAME_OVERHEAD
            raise ArgumentError, "record payload too large for frame length field: #{payload_length} bytes"
          end

          header = [MAGIC, VERSION, FLAGS, sequence, payload_length].pack("a4CCQ>Q>")
          crc = Zlib.crc32(header)
          crc = Zlib.crc32(payload, crc) & 0xffffffff
          trailer = [crc].pack("N")

          frame_start = @committed_offset
          @frame_bytes_written = 0

          begin
            write_all(header)
            write_all(payload)
            write_all(trailer)
          rescue StandardError => cause
            @broken = true
            @failure = FailureInfo.new(
              sequence: sequence,
              frame_start_offset: frame_start,
              frame_bytes_accepted: @frame_bytes_written,
              committed_offset: @committed_offset,
              cause: cause
            )
            raise WriteError.new(@failure)
          end

          frame_bytes = HEADER_SIZE + payload_length + CRC_SIZE
          @committed_offset += frame_bytes
          @records_written += 1
          @next_sequence += 1
          @last_receipt = Receipt.new(
            sequence: sequence,
            start_offset: frame_start,
            end_offset: @committed_offset,
            payload_bytes: payload_length,
            frame_bytes: frame_bytes
          )
          @last_receipt
        end
      end

      alias write write_record

      # Close the underlying destination if it supports +#close+.
      def close
        @io.close if @io.respond_to?(:close)
        nil
      end

      private

      # Write every byte of +data+, honoring short writes by the destination.
      # Counts only bytes the destination actually accepted via its return value.
      def write_all(data)
        total = data.bytesize
        offset = 0
        while offset < total
          take = [@write_chunk_size, total - offset].min
          chunk = data.byteslice(offset, take)

          begin
            written = @io.write(chunk)
          rescue Errno::EINTR
            retry
          end

          unless written.is_a?(Integer)
            raise IOError, "destination #{@io.class}#write returned #{written.inspect}, expected an Integer byte count"
          end
          if written <= 0
            raise IOError, "destination #{@io.class}#write accepted 0 bytes with #{total - offset} byte(s) still pending"
          end

          accepted = [written, take].min
          offset += accepted
          @frame_bytes_written += accepted
        end
      end
    end

    # Reads framed records from an IO-like source (anything responding to
    # +#read(n)+) and decodes each payload through a real
    # +MessagePack::Unpacker+.  Tracks the exact number of framed stream bytes
    # consumed and raises typed errors on bad magic/version/checksum or a
    # truncated tail.
    class Reader
      attr_reader :io, :consumed_offset, :delivered_count, :unpacker

      def initialize(io, unpacker: MessagePack::Unpacker.new)
        raise ArgumentError, "RecordStream::Reader requires a source IO" if io.nil?

        @io = io
        @unpacker = unpacker
        @consumed_offset = 0
        @delivered_count = 0
      end

      # Yield each delivered {DeliveredRecord}; returns an enumerator when no
      # block is given.  A clean EOF at a frame boundary ends iteration.  A
      # partial tail raises {TruncatedFrameError} after all complete frames
      # before it have been yielded.
      def each
        return enum_for(:each) unless block_given?

        while (record = next_record)
          yield record
        end
        self
      end

      def to_a
        records = []
        each { |record| records << record }
        records
      end
      alias records to_a

      # Read and decode the next frame.  Returns nil on clean EOF at a boundary.
      def next_record
        frame_start = @consumed_offset
        header = read_bytes(HEADER_SIZE)
        return nil if header.nil?
        if header.bytesize < HEADER_SIZE
          raise TruncatedFrameError.new(
            "truncated frame header at offset #{frame_start}: wanted #{HEADER_SIZE} bytes, " \
            "only #{header.bytesize} arrived",
            frame_offset: frame_start, phase: :header,
            expected_bytes: HEADER_SIZE, available_bytes: header.bytesize
          )
        end

        magic, version, _flags, sequence, payload_length = header.unpack("a4CCQ>Q>")

        unless magic == MAGIC
          raise BadMagicError.new(frame_start, magic)
        end
        unless version == VERSION
          raise UnsupportedVersionError.new(frame_start, version)
        end
        if payload_length > U64_MAX - FRAME_OVERHEAD
          raise InvalidFrameError.new(
            "declared payload length #{payload_length} is implausible",
            offset: frame_start, sequence: sequence, declared_length: payload_length
          )
        end

        expected_total = HEADER_SIZE + payload_length + CRC_SIZE
        payload = read_segment(payload_length, frame_start, sequence, :payload, expected_total)
        trailer = read_segment(CRC_SIZE, frame_start, sequence, :crc, expected_total)

        expected_crc = Zlib.crc32(header)
        expected_crc = Zlib.crc32(payload, expected_crc) & 0xffffffff
        actual_crc = trailer.unpack1("N")
        unless expected_crc == actual_crc
          raise ChecksumError.new(sequence, frame_start, expected_crc, actual_crc)
        end

        object =
          begin
            @unpacker.feed(payload)
            @unpacker.unpack
          rescue MessagePack::UnpackError => cause
            raise DecodeError.new(sequence, frame_start, cause)
          end

        end_offset = @consumed_offset
        @delivered_count += 1
        DeliveredRecord.new(
          sequence: sequence,
          object: object,
          offset: frame_start,
          end_offset: end_offset,
          payload_bytes: payload_length,
          crc_valid: true
        )
      end

      def close
        @io.close if @io.respond_to?(:close)
        nil
      end

      private

      def read_segment(size, frame_start, sequence, phase, expected_total)
        buf = read_bytes(size)
        if buf.nil?
          raise TruncatedFrameError.new(
            "truncated frame seq=#{sequence} at offset #{frame_start}: #{phase} segment missing " \
            "(wanted #{size} bytes, 0 available)",
            frame_offset: frame_start, phase: phase, expected_bytes: size,
            available_bytes: 0, sequence: sequence
          )
        end
        if buf.bytesize < size
          raise TruncatedFrameError.new(
            "truncated frame seq=#{sequence} at offset #{frame_start}: #{phase} segment " \
            "wanted #{size} bytes but only #{buf.bytesize} arrived (frame needs #{expected_total} total)",
            frame_offset: frame_start, phase: phase, expected_bytes: size,
            available_bytes: buf.bytesize, sequence: sequence
          )
        end
        buf
      end

      # Read exactly +size+ bytes, looping over short +IO#read+ results.  Returns
      # nil only when EOF is reached before any byte of this segment.  A partial
      # read followed by EOF returns the short buffer so callers can report it.
      def read_bytes(size)
        buf = String.new.b
        while buf.bytesize < size
          chunk = @io.read(size - buf.bytesize)
          if chunk.nil?
            break
          end
          unless chunk.is_a?(String)
            raise TypeError, "source #{@io.class}#read returned #{chunk.inspect}, expected String or nil"
          end
          break if chunk.empty?
          buf << chunk
        end

        if buf.empty?
          nil
        elsif buf.bytesize == size
          @consumed_offset += size
          buf
        else
          buf # short; caller raises TruncatedFrameError with the available prefix
        end
      end
    end

    # Caller-facing workflow facade.  It owns the current {Writer} and makes the
    # failure -> fence -> reconnect -> resend sequence explicit:
    #
    #   session = RecordStream::Session.new(io)
    #   session.write_record(record)                 # raises RecordStream::WriteError
    #   session.broken?                              # => true
    #   session.reconnect(fresh_io)                  # new writer, same failed seq
    #   session.write_record(same_record)            # resend the missing frame
    class Session
      attr_reader :writer, :write_chunk_size

      def initialize(io, write_chunk_size: Writer::DEFAULT_CHUNK_SIZE, start_sequence: 1)
        @write_chunk_size = write_chunk_size
        @writer = Writer.new(io, write_chunk_size: write_chunk_size, start_sequence: start_sequence)
      end

      def write_record(object)
        @writer.write_record(object)
      end
      alias write write_record

      def broken?
        @writer.broken?
      end

      def failure
        @writer.failure
      end

      def committed_offset
        @writer.committed_offset
      end

      def last_receipt
        @writer.last_receipt
      end

      # Replace the destination after a failure (or to move to a new connection).
      # Sequence numbering resumes at the current writer's +next_sequence+, which
      # is the failed frame's sequence because the counter only advances after a
      # frame is fully delivered.
      def reconnect(new_io, start_sequence: @writer.next_sequence)
        @writer = Writer.new(
          new_io,
          write_chunk_size: @write_chunk_size,
          start_sequence: start_sequence
        )
        self
      end

      def close
        @writer.close
        nil
      end
    end
  end
end
