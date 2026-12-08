# frozen_string_literal: true

module Zip
  # Wraps a seekable archive IO while an entry whose size is not known in
  # advance (a "streaming" entry, identified by general purpose bit 3) is being
  # read.
  #
  # A decompressor only discovers where compressed data ends when it reaches
  # the end of its stream, and reading that final chunk can pull in bytes that
  # belong to the trailing data descriptor or the next entry. This class keeps
  # a bounded, sliding window of the bytes that have flowed through it so those
  # bytes can be examined again and pushed back.
  #
  # The window holds at most a fixed number of bytes behind the read position.
  # Older bytes are dropped as the stream advances, so memory use does not grow
  # with the size of the entry.
  class StreamingBufferedIo # :nodoc:all
    # Two decompressor chunks are retained so the boundary of a deflate stream
    # can always be resolved from the buffered data alone.
    WINDOW_SIZE = Decompressor::CHUNK_SIZE * 2

    def initialize(io)
      @io = io
      @window = +''.b
      @window_start = io.tell
      @position = @window_start
    end

    # The absolute offset of the next byte that will be returned by #read.
    def tell
      @position
    end

    # Moves the read position to an absolute offset inside the buffered window.
    def seek(offset)
      raise Error, 'Cannot seek outside the buffered window' unless buffered?(offset)

      @position = offset
      self
    end

    # Moves the wrapped archive IO to the wrapper's current read position and
    # returns that position. This is used once an entry has been resolved so the
    # next local header is read from the right place.
    def commit_position!
      @io.seek(@position)
      @position
    end

    def read(maxlen)
      data = +''.b

      # Serve any bytes still available from the current window position first.
      buffered = buffered_data(@position, maxlen)
      data << buffered
      @position += buffered.bytesize

      if data.bytesize < maxlen
        fresh = @io.read(maxlen - data.bytesize).to_s
        @window << fresh
        @position += fresh.bytesize
        data << fresh
      end

      slide_window
      data.empty? ? nil : data
    end

    private

    def buffered?(offset)
      offset >= @window_start && offset <= @window_start + @window.bytesize
    end

    def buffered_data(offset, maxlen)
      start = offset - @window_start
      return +''.b if start >= @window.bytesize

      @window.byteslice(start, maxlen)&.b || +''.b
    end

    # Trims the window to at most WINDOW_SIZE bytes behind the read position,
    # while always retaining the bytes from the current position onwards.
    def slide_window
      behind = @position - @window_start
      return unless behind > WINDOW_SIZE

      drop = behind - WINDOW_SIZE
      @window = @window.byteslice(drop..)
      @window_start += drop
    end
  end
end
