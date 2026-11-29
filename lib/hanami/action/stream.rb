# frozen_string_literal: true

require "securerandom"

module Hanami
  class Action
    # A lazy response body, for streaming a response instead of buffering it.
    #
    # Call {Response#stream} to send a response in chunks. Hanami passes the stream to the web
    # server untouched, so the server writes each chunk as it arrives, and neither Hanami nor the
    # server holds the whole response in memory.
    #
    # {Response#stream} makes a stream for you. You can also assign a stream directly via
    # {Response#body=}.
    #
    # A stream takes either a block or an enumerable of chunks. A block receives a writer, which
    # sends a chunk with `#<<` or `#write`. Every chunk must be a `String`, because this is what
    # Rack sends to the client. Turn your own objects into strings before streaming them.
    #
    # An enumerable may hold a resource open, such as a file or a database cursor. If it responds to
    # `#close`, then the stream closes it once the response is sent.
    #
    # By default a streamed response has no `Content-Length` header, and the server sends it with
    # chunked transfer encoding. Give a `length:` if you know the size of the response in bytes.
    #
    # A bare `Stream` resolves inside named action classes, since Ruby looks for constants in the
    # ancestors of the enclosing class.
    #
    # @example Streaming from a block
    #   class Export < Hanami::Action
    #     def handle(request, response)
    #       response.format = :csv
    #       response.stream do |out|
    #         records.each_slice(500) do |batch|
    #           out << serialize(batch)
    #         end
    #       end
    #     end
    #   end
    #
    # @example Streaming from an enumerable
    #   response.stream(records.lazy.map { |record| serialize(record) })
    #
    # == Authorizing a stream chunk by chunk
    #
    # A stream is read after the action returns, so the headers reach the client before the first
    # chunk is built. An approval that was valid while the action ran cannot be assumed to hold for
    # every later chunk. Give the stream a {Grant} to check the approval before each chunk:
    #
    #   grant = Stream::Grant.new(id: "export-42") { ExportPolicy.download_allowed?(user) }
    #   response.stream(records.lazy.map { |record| serialize(record) }, grant: grant)
    #
    # When the grant stops authorizing the stream, the stream raises {StreamAbortedError} instead of
    # sending the next chunk. The error reports the reason and how many chunks the client received,
    # and the stream closes its source. The response has already begun, so it cannot become a 500;
    # a server that supports response trailers can forward {Stream#trailers} to explain the stop.
    #
    # To carry on after an abort, the business makes a fresh grant for the continuation and passes
    # it to {#continue}. The grant that stopped authorizing the first stream cannot be reused.
    #
    # @see Stream#continue
    # @see Stream::Grant
    #
    # @since 3.1.0
    # @api public
    class Stream
      # The response trailer fields that describe an aborted stream.
      #
      # A streamed response has already sent its headers when it aborts, so these are the only
      # fields that can carry the outcome to the client. A response declares them with a `Trailer`
      # header when it starts streaming with a grant.
      #
      # @since 3.1.0
      # @api public
      ABORT_TRAILERS = [
        "x-stream-aborted",
        "x-stream-abort-reason",
        "x-stream-chunks-sent"
      ].freeze

      # An approval to send the chunks of a stream, checked before each chunk.
      #
      # A grant holds the approval the business has given for a stream, in the form of a callable.
      # The stream calls it before each chunk is written, after the response headers have been
      # sent. The callable returns true while the stream may continue, or false when the approval
      # has been withdrawn.
      #
      # A grant is used by a single stream. Passing it to another stream, including a continuation,
      # raises {GrantReusedError}: an approval cannot be carried over to a later task. Create a new
      # grant for each stream.
      #
      # A grant can be created with an explicit id, so the business can look it up to withdraw it.
      #
      # @example
      #   grant = Stream::Grant.new(id: "export-42") { policy.download_allowed? }
      #   response.stream(chunks, grant: grant)
      #
      # @see Stream#continue
      #
      # @since 3.1.0
      # @api public
      class Grant
        # Returns the grant's identifier.
        #
        # @return [String]
        #
        # @since 3.1.0
        # @api public
        attr_reader :id

        # Returns the reason to report when this grant stops authorizing a stream.
        #
        # @return [String]
        #
        # @since 3.1.0
        # @api public
        attr_reader :abort_reason

        # Returns a new grant.
        #
        # @param id [String, nil] the identifier, generated when not given
        # @param abort_reason [String] the reason to report when the approval is withdrawn
        # @yieldreturn [Boolean] true while the approval holds
        #
        # @raise [ArgumentError] if no block is given
        #
        # @since 3.1.0
        # @api public
        def initialize(id: nil, abort_reason: "the approval was withdrawn", &approval)
          raise ArgumentError, "give #{self.class} a block that returns whether the approval holds" if approval.nil?

          @id = (id || SecureRandom.uuid).to_s
          @abort_reason = abort_reason.to_s
          @approval = approval
          @stream = nil
        end

        # Returns true while the grant authorizes the stream.
        #
        # @return [Boolean]
        #
        # @since 3.1.0
        # @api public
        def granted?
          !!@approval.call
        end

        # Returns true if the grant has been given to a stream.
        #
        # @return [Boolean]
        #
        # @since 3.1.0
        # @api public
        def used?
          !@stream.nil?
        end

        # @since 3.1.0
        # @api private
        def claim(stream)
          raise GrantReusedError.new(id) if used?

          @stream = stream
          self
        end
      end

      # Receives the chunks of a {Stream} block and gives them to the web server.
      #
      # @see Stream#each
      #
      # @since 3.1.0
      # @api private
      class Writer
        def initialize(callback, before_write: nil, after_write: nil)
          @callback = callback
          @before_write = before_write
          @after_write = after_write
        end

        # Sends a chunk to the client.
        #
        # Runs the stream's before-write check, so a withdrawn grant stops the stream before the
        # chunk is handed to the server. Runs the after-write callback once the server accepted the
        # chunk, so the stream counts only the chunks the client actually received.
        #
        # @param chunk [String] the chunk to send
        #
        # @return [self] to allow chaining
        #
        # @raise [Hanami::Action::StreamError] if the chunk is not a String
        def <<(chunk)
          unless chunk.is_a?(::String)
            raise StreamError, "Each stream chunk must be a String. Received `#{chunk.class}'."
          end

          @before_write&.call
          @callback.call(chunk)
          @after_write&.call
          self
        end

        alias_method :write, :<<
      end

      # Returns the length of the stream in bytes, or nil if the length is unknown.
      #
      # @return [Integer, nil]
      #
      # @since 3.1.0
      # @api public
      attr_reader :length

      # Returns a new stream.
      #
      # Give either an enumerable of chunks or a block, but not both.
      #
      # @param chunks [#each, nil] an enumerable of String chunks, closed by {#close} if it
      #   responds to `#close`
      # @param length [Integer, nil] the length of the stream in bytes, if known
      # @param grant [Grant, nil] the approval to check before each chunk
      # @yieldparam out [Writer] the stream writer, which sends a chunk with `#<<` or `#write`
      #
      # @raise [ArgumentError] if given both an enumerable and a block, or neither
      # @raise [ArgumentError] if given a length together with a grant
      # @raise [Hanami::Action::GrantReusedError] if the grant is already used by another stream
      #
      # @since 3.1.0
      # @api public
      def initialize(chunks = nil, length: nil, grant: nil, &producer)
        unless chunks.nil? ^ producer.nil?
          raise ArgumentError, "give #{self.class} either an enumerable of chunks or a block"
        end

        if grant && length
          raise ArgumentError, "a granted stream cannot promise a length, because the grant may abort it"
        end

        @chunks = chunks
        @producer = producer
        @length = length
        @closed = false
        @grant = grant&.claim(self)
        @chunks_sent = 0
        @abort_reason = nil
      end

      # Returns the grant checked before each chunk, or nil if the stream has none.
      #
      # @return [Grant, nil]
      #
      # @since 3.1.0
      # @api public
      attr_reader :grant

      # Returns the number of chunks written to the client so far.
      #
      # The count is available after the stream finishes, and also after it aborts: a stream that
      # stops early reports the chunks the client actually received.
      #
      # @return [Integer]
      #
      # @since 3.1.0
      # @api public
      attr_reader :chunks_sent

      # Returns the reason the stream stopped, or nil if it did not stop early.
      #
      # Set before {StreamAbortedError} is raised, so a server can report it after the error, and
      # so {#trailers} can carry it in a response trailer.
      #
      # @return [String, nil]
      #
      # @since 3.1.0
      # @api public
      attr_reader :abort_reason

      # Returns the headers to send as a response trailer, describing an aborted stream.
      #
      # A streamed response has already sent its headers by the time the stream aborts, so this is
      # the only way to tell the client why the response ended early. A server that supports
      # response trailers sends them after the last chunk; one that does not can still observe
      # {StreamAbortedError} and {#chunks_sent}.
      #
      # Returns an empty hash when the stream did not abort.
      #
      # @return [Hash{String => String}]
      #
      # @since 3.1.0
      # @api public
      def trailers
        return {} if @abort_reason.nil?

        {
          "x-stream-aborted" => "true",
          "x-stream-abort-reason" => @abort_reason,
          "x-stream-chunks-sent" => @chunks_sent.to_s
        }
      end

      # Yields each chunk of the stream.
      #
      # The web server calls this method. It runs after the action returns, so the status and the
      # headers of the response are already sent by the time the chunks are built.
      #
      # If the stream has a {Grant}, it is checked before every chunk. When it stops authorizing the
      # stream, the stream closes its source, records {#abort_reason}, and raises
      # {StreamAbortedError}.
      #
      # @yieldparam chunk [String]
      #
      # @return [Enumerator] if no block is given
      #
      # @raise [Hanami::Action::StreamError] if the stream is closed, or if a chunk is not a String
      # @raise [Hanami::Action::StreamAbortedError] if the grant stops authorizing the stream
      #
      # @since 3.1.0
      # @api public
      def each(&callback)
        return to_enum(:each) if callback.nil?

        if @closed
          raise StreamError, "This stream is closed. A response body can be sent only once."
        end

        begin
          if @producer
            writer = Writer.new(
              callback,
              before_write: -> { ensure_granted! },
              after_write: -> { @chunks_sent += 1 }
            )
            @producer.call(writer)
          else
            writer = Writer.new(callback, after_write: -> { @chunks_sent += 1 })
            if @grant
              each_chunk { |chunk| writer << chunk }
            else
              @chunks.each { |chunk| writer << chunk }
            end
          end
        rescue GrantRevoked
          abort!(@grant.abort_reason)
        rescue StandardError
          # Stop reading the source when its own code, or the server, raises partway through.
          close
          raise
        end

        self
      end

      # Closes the stream and its source, releasing whatever it holds open.
      #
      # The web server calls this method after it sends the last chunk. Hanami also calls it when it
      # replaces the body of the response before the server sees it, such as for a HEAD request or
      # when the action halts. A stream that aborts also closes its source before raising.
      #
      # @return [void]
      #
      # @since 3.1.0
      # @api public
      def close
        return if @closed

        @closed = true
        @chunks.close if @chunks.respond_to?(:close)
      end

      # Returns a new stream that carries on from this one, with a fresh grant.
      #
      # A grant cannot be carried over to a later task, so the continuation needs its own grant.
      # The business creates it after reviewing the aborted stream, and can hold it to stop the
      # continuation the same way.
      #
      # The continuation is a separate, independent stream: give it the source or producer for the
      # work that remains. The chunks already sent cannot be sent again, so the business decides
      # where the continuation resumes from; passing this stream's own source would send them
      # again.
      #
      # Raises when this stream did not abort: a stream that ran to completion has nothing to
      # continue. Raises {GrantReusedError} if the given grant was already used.
      #
      # @param grant [Grant] the fresh approval for the continuation
      # @param chunks [#each, nil] the enumerable for the remaining chunks
      # @param length [Integer, nil] the length of the remaining chunks in bytes, if known
      # @yieldparam out [Writer] the stream writer, which sends a chunk with `#<<` or `#write`
      #
      # @return [Stream]
      #
      # @raise [Hanami::Action::StreamError] if this stream did not abort
      # @raise [Hanami::Action::GrantReusedError] if the grant was already used
      # @raise [ArgumentError] if given both an enumerable and a block, or neither
      # @raise [ArgumentError] if given a length together with a grant
      #
      # @since 3.1.0
      # @api public
      def continue(grant:, chunks: nil, length: nil, &producer)
        unless aborted?
          raise StreamError, "This stream did not abort, so there is nothing to continue."
        end

        self.class.new(chunks, length:, grant:, &producer)
      end

      # Returns true if the stream stopped before sending all its chunks.
      #
      # @return [Boolean]
      #
      # @since 3.1.0
      # @api public
      def aborted?
        !@abort_reason.nil?
      end

      # Returns true if the stream is closed.
      #
      # @return [Boolean]
      #
      # @since 3.1.0
      # @api public
      def closed?
        @closed
      end

      # Returns false.
      #
      # A stream always counts as a body, even before anything reads it, so that
      # {Response#renderable?} and {Response#allow_redirect?} treat it as one.
      #
      # @return [false]
      #
      # @since 3.1.0
      # @api private
      def empty?
        false
      end

      private

      # Internal signal: the grant stopped authorizing the stream. Kept distinct from
      # {StreamAbortedError} so it is never confused with an error raised by stream code.
      #
      # @since 3.1.0
      # @api private
      class GrantRevoked < StandardError
      end

      # @since 3.1.0
      # @api private
      def ensure_granted!
        return if @grant.nil?

        raise GrantRevoked unless @grant.granted?
      end

      # Yields each chunk of an enumerable source, one at a time, stopping the source as soon as
      # the consumer stops asking for chunks.
      #
      # Checks the grant before pulling the next chunk, so a withdrawn approval does not read that
      # chunk from the source. Walks the source with an external enumerator, so calling `#each`
      # with a block on the source would let it produce the next value before the block runs.
      #
      # @since 3.1.0
      # @api private
      def each_chunk(&block)
        enumerator = @chunks.to_enum
        loop do
          ensure_granted!
          block.call(enumerator.next)
        end
      rescue ::StopIteration
        nil
      end

      # @since 3.1.0
      # @api private
      def abort!(reason)
        @abort_reason = reason
        close

        raise StreamAbortedError.new(
          reason: reason,
          chunks_sent: @chunks_sent,
          grant_id: @grant&.id
        )
      end
    end
  end
end
