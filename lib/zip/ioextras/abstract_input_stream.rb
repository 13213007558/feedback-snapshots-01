# frozen_string_literal: true

require_relative 'fake_io'

module Zip
  module IOExtras # :nodoc:
    # Implements many of the convenience methods of IO
    # such as gets, getc, read, readline and readlines
    # depends on: input_finished?, produce_input and read
    module AbstractInputStream
      include Enumerable
      include FakeIO

      # Creates a new input stream wrapper.
      #
      # This method accepts the standard IO encoding options:
      # `external_encoding:`, `internal_encoding:` and `encoding:`.
      #
      # It also accepts `delivery_limit:`, an optional non-negative number of
      # uncompressed bytes that may be delivered to the caller. The count
      # covers only bytes actually returned by the reading methods, and is
      # kept for the lifetime of this stream.
      def initialize(delivery_limit: nil, **opts)
        super(**opts)
        @lineno        = 0
        @pos           = 0
        @output_buffer = +''.b
        @delivery_limit = validate_delivery_limit(delivery_limit)
        @bytes_delivered = 0
        @delivery_probe = false
      end

      # The optional maximum number of uncompressed bytes this stream may
      # deliver to the caller, or `nil` if unlimited.
      #
      # @return [Integer, nil]
      attr_reader :delivery_limit

      # The number of uncompressed bytes delivered to the caller so far.
      #
      # @return [Integer]
      attr_reader :bytes_delivered

      # Returns (or sets) the current line number in the decompressed
      # (possibly decrypted) data stream. See the Line Number documentation
      # for the IO class for more information.
      attr_accessor :lineno

      # Returns the current position (in bytes) in the decompressed (possibly
      # decrypted) data stream.
      attr_reader :pos

      # Reads bytes from the stream decompressed (possibly decrypted) data
      # stream. If `maxlen` is `nil`, reads all bytes; otherwise, reads up to
      # `maxlen` bytes. If `maxlen` is zero, returns an empty string.
      #
      # Returns a string (either a new string or the given `out_string`)
      # containing the bytes read. The string's encoding is the unchanged
      # encoding of `out_string`, if `out_string` is given; `ASCII-8BIT`,
      # otherwise.
      def read(maxlen = nil, out_string = nil) # rubocop:disable Metrics/PerceivedComplexity,Metrics/CyclomaticComplexity
        return '' if maxlen&.zero?

        check_delivery!
        return (maxlen.nil? ? '' : nil) if eof?

        maxlen = delivery_aware_length(maxlen)
        if maxlen&.zero?
          check_delivery!
          return nil
        end
        tbuf = if @output_buffer.bytesize > 0
                 if maxlen && maxlen <= @output_buffer.bytesize
                   @output_buffer.slice!(0, maxlen)
                 else
                   maxlen -= @output_buffer.bytesize if maxlen
                   rbuf = produce_input(maxlen)
                   out  = @output_buffer
                   out << rbuf if rbuf
                   @output_buffer = +''.b
                   out
                 end
               else
                 produce_input(maxlen)
               end

        if tbuf.nil? || tbuf.empty?
          return nil if maxlen&.positive?

          return ''
        end

        tbuf = deliver_chunk(tbuf)
        @pos += tbuf.bytesize

        if out_string.nil?
          tbuf.force_encoding(@internal_encoding || @external_encoding)
        else
          encoding = out_string.encoding
          out_string.replace(tbuf).force_encoding(encoding)
        end
      end

      # Reads and returns all remaining lines from the stream. See the Line IO
      # documentation in the IO class for more information.
      #
      # With no arguments given, returns lines as determined by line
      # separator `$/`, or `nil` if none.
      #
      # With only string argument `sep` given, returns lines as
      # determined by line separator `sep`, or `nil` if none. See the
      # Line Separator documentation in the IO class for more information.
      # The two special values for `sep` (`nil` and `""`) are honoured.
      #
      # With only integer argument `limit` given, limits the number of bytes
      # in each line; see the Line Limit documentation in the IO class for more
      # information.
      #
      # With arguments `sep` and `limit` given, combines the two behaviors.
      #
      # Optional keyword argument `chomp` specifies whether line separators
      # are to be omitted.
      def readlines(sep = $INPUT_RECORD_SEPARATOR, limit = nil, chomp: false)
        each(sep, limit, chomp: chomp).to_a
      end

      # Reads and returns a line from the stream. See the Line IO
      # documentation in the IO class for more information.
      #
      # With no arguments given, returns the next line as determined by line
      # separator `$/`, or `nil` if none.
      #
      # With only string argument `sep` given, returns the next line as
      # determined by line separator `sep`, or `nil` if none. See the
      # Line Separator documentation in the IO class for more information.
      # The two special values for `sep` (`nil` and `""`) are honoured.
      #
      # With only integer argument `limit` given, limits the number of bytes
      # in the line; see the Line Limit documentation in the IO class for more
      # information.
      #
      # With arguments `sep` and `limit` given, combines the two behaviors.
      #
      # Optional keyword argument `chomp` specifies whether line separators
      # are to be omitted.
      def gets(sep = $INPUT_RECORD_SEPARATOR, limit = nil, chomp: false) # rubocop:disable Metrics/AbcSize,Metrics/CyclomaticComplexity,Metrics/PerceivedComplexity
        check_delivery!

        if sep.nil?
          return nil if eof?

          @lineno = @lineno.next
          return read(limit)
        end

        if sep.respond_to?(:to_int)
          limit = sep.to_int
          sep   = $INPUT_RECORD_SEPARATOR
        elsif sep&.empty?
          sep = "#{$INPUT_RECORD_SEPARATOR}#{$INPUT_RECORD_SEPARATOR}"
        end

        encoding = @internal_encoding || @external_encoding

        buffer_index = 0
        while (sep_index = @output_buffer.index(sep, buffer_index)).nil?
          break if limit && @output_buffer.bytesize >= limit
          break if @delivery_limit && @output_buffer.bytesize > delivery_aware_length

          if input_finished?
            return nil if @output_buffer.empty?

            @lineno = @lineno.next
            data = @output_buffer.slice!(0..)
            data = deliver_chunk(data)
            @pos += data.bytesize
            return data.force_encoding(encoding)
          end

          buffer_index = [buffer_index, @output_buffer.bytesize - sep.bytesize].max
          chunk = if @delivery_limit
                    produce_input(delivery_aware_length)
                  else
                    produce_input
                  end
          break if chunk.nil? || chunk.empty?

          @output_buffer << chunk
        end

        limit ||= @output_buffer.bytesize
        cut_index = sep_index ? [sep_index + sep.bytesize, limit].min : limit
        @lineno = @lineno.next
        data = @output_buffer.slice!(0, cut_index)
        data = deliver_chunk(data)
        @pos += data.bytesize
        data&.chomp!(sep) if chomp
        data&.force_encoding(encoding)
      end

      def ungetc(byte) # :nodoc:
        @output_buffer = byte.chr + @output_buffer
      end

      def flush # :nodoc:
        @output_buffer.slice!(0..)
      end

      # Reads a line as with #gets, but raises `EOFError` if already at
      # end-of-stream.
      #
      # Optional keyword argument `chomp` specifies whether line separators
      # are to be omitted.
      def readline(sep = $INPUT_RECORD_SEPARATOR, limit = nil, chomp: false)
        check_delivery!
        raise EOFError if eof?

        gets(sep, limit, chomp: chomp)
      end

      # Calls the block with each remaining line read from the stream.
      # Does nothing if already at end-of-stream. See the Line IO
      # documentation in the IO class for more information.
      #
      # With no arguments given, reads lines as determined by line separator
      # `$/`. With only string argument `sep` given, reads lines as determined
      # by line separator `sep`. See the Line Separator documentation in the
      # IO class for more information. The two special values for `sep`
      # (`nil` and `""`) are honoured.
      #
      # With only integer argument `limit` given, limits the number of bytes
      # in each line; see the Line Limit documentation in the IO class for
      # more information.
      #
      # With arguments `sep` and `limit` given, combines the two behaviors.
      #
      # Optional keyword argument `chomp` specifies whether line separators
      # are to be omitted.
      #
      # Returns an `Enumerator` if no block is given.
      def each(sep = $INPUT_RECORD_SEPARATOR, limit = nil, chomp: false)
        return to_enum(:each, sep, limit, chomp: chomp) unless block_given?

        while (line = gets(sep, limit, chomp: chomp))
          yield line
        end
      end

      alias each_line each

      # Returns `true` if the stream is positioned at its end, `false`
      # otherwise. See Position documentation in the IO class for more
      # information.
      def eof?
        @output_buffer.empty? && input_finished?
      end

      # Alias for compatibility. Remove for version 4.
      alias eof eof? # :nodoc:

      private

      def validate_delivery_limit(delivery_limit)
        return if delivery_limit.nil?
        unless delivery_limit.kind_of?(Integer) && delivery_limit >= 0
          raise ArgumentError,
                'delivery_limit must be a non-negative Integer, ' \
                "got #{delivery_limit.inspect}"
        end

        delivery_limit
      end

      # The number of bytes a read may fetch from the stream. When a delivery
      # limit is set, the request is capped to what is left of the allowance,
      # plus a single probe byte. The probe byte tells a member that ends
      # exactly on the limit apart from one that has more data; it is never
      # returned to the caller.
      def delivery_aware_length(maxlen = nil)
        return maxlen if @delivery_limit.nil? || maxlen&.zero?

        remaining = @delivery_limit - @bytes_delivered
        cap = remaining <= 0 ? 1 : remaining + 1
        return cap if maxlen.nil?

        [maxlen, cap].min
      end

      def deliver_chunk(bytes)
        return bytes if @delivery_limit.nil?

        remaining = @delivery_limit - @bytes_delivered
        if remaining <= 0
          @delivery_probe = true unless bytes.empty?
          return ''.b
        end

        if bytes.bytesize > remaining
          bytes = bytes.byteslice(0, remaining)
          @delivery_probe = true
        end
        @bytes_delivered += bytes.bytesize
        bytes
      end

      # Before a delivery-limited read, stop once the allowance is spent and
      # either the last allowed read withheld data or the member still has
      # data. A member that ends exactly on the limit reaches its normal EOF.
      def check_delivery!
        return if @delivery_limit.nil?
        raise ::Zip::DeliveryLimitExceededError.new(@delivery_limit, @bytes_delivered) \
          if @delivery_probe

        return if @bytes_delivered < @delivery_limit
        return if eof?

        raise ::Zip::DeliveryLimitExceededError.new(@delivery_limit, @bytes_delivered)
      end
    end
  end
end
