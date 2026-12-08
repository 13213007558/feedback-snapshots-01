# frozen_string_literal: true

module Zip
  # Reads a stored (uncompressed) entry whose size is not given in its local
  # header (general purpose bit 3 is set).
  #
  # A data descriptor is always followed by either the next entry's local header
  # (0x04034b50) or the start of the central directory (0x02014b50). The reader
  # keeps a bounded buffer that records the absolute archive offset of each byte,
  # searches it for that boundary with a native string search, and validates the
  # descriptor immediately before it against the running crc and the size of the
  # data read so far. Payload bytes that happen to contain either signature are
  # rejected by that validation, so they cannot be mistaken for the end of the
  # entry. The underlying IO is only seeked once, when the real boundary is
  # resolved, and only a chunk plus a small overlap is buffered, so arbitrarily
  # large entries stream without buffering them whole.
  class StreamingStoredReader < Decompressor # :nodoc:all
    LOCAL_HEADER_SIGNATURE = [LOCAL_ENTRY_SIGNATURE].pack('V').freeze
    CENTRAL_DIRECTORY_SIGNATURE = [CENTRAL_DIRECTORY_ENTRY_SIGNATURE].pack('V').freeze
    SIGNATURE_LENGTH = 4
    BOUNDARY_OVERLAP = DATA_DESCRIPTOR_WITH_SIGNATURE_LENGTH + SIGNATURE_LENGTH

    attr_reader :crc, :uncompressed_size, :descriptor, :boundary_signature

    def initialize(*)
      super
      @crc = 0
      @uncompressed_size = 0
      @descriptor = nil
      @boundary_signature = nil
      @hit_eof = false
      @buffer = +''.b
      # Absolute archive offset of the first byte in @buffer.
      @buffer_origin = input_stream.tell
    end

    def read(maxlen = nil)
      return (maxlen.nil? || maxlen.zero? ? '' : nil) if eof?

      limit = maxlen.nil? ? Decompressor::CHUNK_SIZE : [maxlen, Decompressor::CHUNK_SIZE].min
      output = +''.b
      # Always pull at least a full chunk plus the descriptor/signature overlap so
      # a boundary that follows a short data region is still in view.
      fill(Decompressor::CHUNK_SIZE + BOUNDARY_OVERLAP)

      # Signatures inside the payload have no valid descriptor in front of them;
      # absorb them as data and keep scanning until a real boundary is reached.
      while (boundary = find_boundary)
        descriptor = descriptor_before(boundary)
        if descriptor.nil?
          output << skip_boundary(boundary)
          fill(Decompressor::CHUNK_SIZE + BOUNDARY_OVERLAP)
        else
          return resolve(boundary, descriptor, output)
        end
      end

      if @hit_eof
        # No boundary signature before the data ran out: the entry is truncated.
        output << advance(@buffer.bytesize)
        return output.empty? ? nil : output
      end

      length = [limit - output.bytesize, @buffer.bytesize - BOUNDARY_OVERLAP].max
      output << advance(length)
      output.empty? ? nil : output
    end

    def eof?
      @hit_eof || !@descriptor.nil?
    end

    alias eof eof?

    private

    def fill(target)
      until @buffer.bytesize >= target
        chunk = input_stream.read(target - @buffer.bytesize).to_s
        break if chunk.empty?

        @buffer << chunk
      end
      @hit_eof = true if input_stream_eof?
    end

    def input_stream_eof?
      input_stream.respond_to?(:eof?) ? input_stream.eof? : false
    end

    def find_boundary
      candidates = []
      [LOCAL_HEADER_SIGNATURE, CENTRAL_DIRECTORY_SIGNATURE].each do |signature|
        offset = @buffer.index(signature)
        candidates << offset if offset
      end
      candidates.min
    end

    # Treats a payload signature as ordinary data by accounting for everything up
    # to and including it, then dropping it from the front of the buffer. The
    # skipped bytes are returned to the caller as entry data.
    def skip_boundary(boundary)
      length = boundary + SIGNATURE_LENGTH
      data = @buffer.byteslice(0, length).b
      @crc = Zlib.crc32(data, @crc)
      @uncompressed_size += length
      @buffer = @buffer.byteslice(length..).b
      @buffer_origin += length
      data.empty? ? nil : data
    end

    # Validates and finalizes at a genuine boundary. `prefix` holds any payload
    # data (including skipped signatures) already emitted during this read.
    def resolve(boundary, descriptor, prefix = +''.b)
      data_length = boundary - descriptor.size
      output = prefix.dup
      output << @buffer.byteslice(0, data_length).b unless data_length.zero?
      @crc = Zlib.crc32(@buffer.byteslice(0, data_length).b, @crc)
      @uncompressed_size += data_length
      @descriptor = descriptor
      @boundary_signature = @buffer.byteslice(boundary, SIGNATURE_LENGTH).unpack1('V')

      boundary_absolute = @buffer_origin + boundary
      input_stream.seek(boundary_absolute)
      @buffer = +''.b
      output.empty? ? nil : output
    end

    def descriptor_before(boundary)
      [
        DATA_DESCRIPTOR_WITH_SIGNATURE_LENGTH,
        DATA_DESCRIPTOR_LENGTH
      ].each do |length|
        start = boundary - length
        next if start.negative?

        descriptor = parse(start, length)
        next unless descriptor

        total_size = @uncompressed_size + start
        total_crc = Zlib.crc32(@buffer.byteslice(0, start), @crc)
        next unless descriptor.compressed_size == total_size
        next unless descriptor.uncompressed_size == total_size
        next unless descriptor.crc == total_crc

        return descriptor
      end
      nil
    end

    def parse(start, length)
      with_signature = length == DATA_DESCRIPTOR_WITH_SIGNATURE_LENGTH
      values = @buffer.byteslice(start, length).unpack(
        with_signature ? DataDescriptor::PACKED_WITH_SIGNATURE
                       : DataDescriptor::PACKED_WITHOUT_SIGNATURE
      )
      if with_signature
        return nil unless values.first == DataDescriptor::SIGNATURE

        crc, compressed_size, uncompressed_size = values[1, 3]
      else
        crc, compressed_size, uncompressed_size = values
      end

      DataDescriptor.new(crc, compressed_size, uncompressed_size, with_signature)
    end

    # Releases `length` buffered bytes as entry data, updating the running crc and
    # shifting the buffer and its recorded origin forward. Unlike a final
    # resolution this never seeks, so payload signatures are simply read past.
    def advance(length)
      length = [length, @buffer.bytesize].min
      output = @buffer.byteslice(0, length).b
      @crc = Zlib.crc32(output, @crc)
      @uncompressed_size += length
      @buffer = @buffer.byteslice(length..).b
      @buffer_origin += length
      output.empty? ? nil : output
    end
  end
end
