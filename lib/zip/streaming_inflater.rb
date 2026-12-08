# frozen_string_literal: true

module Zip
  # Reads a deflated entry whose compressed size is not given in its local
  # header (general purpose bit 3 is set). The underlying {StreamingBufferedIo}
  # keeps a bounded window of the compressed bytes around the end of the stream,
  # so any bytes pulled past the end marker can be pushed back and the trailing
  # data descriptor and the next entry stay aligned.
  #
  # A regular {Inflater} produces the entry's contents while the offsets of the
  # chunks fed to zlib are recorded. When the end marker is reached the final
  # chunk can have over-run into following bytes. #locate_stream_end replays the
  # buffered data through fresh inflaters and binary-searches the final chunk to
  # find the exact byte where the deflate stream finishes.
  class StreamingInflater < Inflater # :nodoc:all
    attr_reader :crc, :uncompressed_size

    def initialize(io, decompressed_size = nil)
      super
      @crc = 0
      @uncompressed_size = 0
      @fed_chunks = []
    end

    def read(maxlen = nil)
      chunk = super
      unless chunk.nil? || chunk.empty?
        @crc = ::Zlib.crc32(chunk, @crc)
        @uncompressed_size += chunk.bytesize
      end
      chunk
    end

    # Positions the underlying IO at the first byte after the deflate stream
    # (the start of the trailing data descriptor) and returns that offset.
    #
    # Must be called once this inflater has reached its end marker.
    def locate_stream_end
      final_start, final_size = @fed_chunks.last
      consumed = minimal_final_consumption(final_start, final_size)
      end_offset = final_start + consumed
      input_stream.seek(end_offset)
      end_offset
    end

    private

    # Feeds one chunk to the real inflater and records its absolute span so the
    # boundary can be resolved later.
    def produce_input
      retried = 0
      chunk_start = input_stream.tell
      begin
        data = @zlib_inflater.inflate(
          input_stream.read(Zip.inflater_chunk_size)
        )
      rescue Zlib::BufError
        raise if retried >= 5

        retried += 1
        retry
      end
      record_chunk(chunk_start, input_stream.tell)
      data
    rescue Zlib::Error => e
      raise ::Zip::DecompressionError, e
    end

    def record_chunk(start, finish)
      if @fed_chunks.any? && @fed_chunks.last[0] == start
        @fed_chunks.last[1] = finish - start
      else
        @fed_chunks << [start, finish - start]
      end
    end

    # Smallest number of bytes from the final chunk that a fresh inflater needs
    # (after replaying every earlier chunk) in order to reach its end marker.
    def minimal_final_consumption(final_start, final_size)
      lo = 0
      hi = final_size
      while lo < hi
        mid = (lo + hi) / 2
        if finishes_with?(final_start, mid)
          hi = mid
        else
          lo = mid + 1
        end
      end
      lo
    end

    def finishes_with?(final_start, prefix_length)
      position = input_stream.tell
      inflater = replay_inflater(final_start)
      input_stream.seek(final_start)
      inflater.inflate(input_stream.read(prefix_length).to_s)
      inflater.finished?
    rescue Zlib::Error
      false
    ensure
      silence_zstream_warning { inflater&.close }
      input_stream.seek(position)
    end

    # Builds a fresh inflater and feeds it every chunk before the final one,
    # reproducing the decompression state at the start of the final chunk.
    def replay_inflater(final_start)
      inflater = ::Zlib::Inflate.new(-Zlib::MAX_WBITS)
      @fed_chunks.each do |chunk_start, chunk_size|
        break if chunk_start >= final_start

        input_stream.seek(chunk_start)
        inflater.inflate(input_stream.read(chunk_size).to_s)
      end
      inflater
    end

    # A probe inflater is closed on purpose without reaching its end marker,
    # which zlib would otherwise warn about.
    def silence_zstream_warning
      verbose = $VERBOSE
      $VERBOSE = nil
      yield
    ensure
      $VERBOSE = verbose
    end
  end
end
