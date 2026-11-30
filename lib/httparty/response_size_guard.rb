# frozen_string_literal: true

module HTTParty
  # Enforces a single delivery ceiling for the decompressed bytes handed to the
  # caller. The same guard is shared by the immediate (whole-body) and the
  # block/streaming consumption paths, so both honor one :+max_response_size+
  # option with identical semantics.
  #
  # Counting happens on the bytes as delivered. Net::HTTP transparently
  # decompresses gzip/deflate before yielding fragments, and HTTParty
  # decompresses the whole body on the immediate path, so the measured size is
  # always the post-decompression size rather than the on-the-wire size.
  #
  # When a fragment would cross the limit, {#record!} raises
  # {HTTParty::ResponseTooLarge} before that fragment is delivered, leaving the
  # response in a state the caller can still close.
  class ResponseSizeGuard
    # @return [Integer, nil] the configured ceiling in decompressed bytes
    attr_reader :limit

    # @return [Integer] decompressed bytes observed so far
    attr_reader :received

    # @param [Integer, nil] limit maximum number of decompressed bytes; nil
    #   disables enforcement
    def initialize(limit)
      @limit = limit
      @received = 0
    end

    # @return [Boolean] whether a limit is configured
    def enabled?
      !limit.nil?
    end

    # Accounts for +fragment+ and raises once the cumulative decompressed size
    # would exceed the limit. The offending fragment is never counted as
    # delivered: the check runs before it reaches the caller.
    #
    # @param [String, nil] fragment the next piece of the decompressed body
    # @param [Net::HTTPResponse] response the response being read, attached to
    #   the raised {HTTParty::ResponseTooLarge}
    # @return [Integer] the running total of delivered bytes
    def record!(fragment, response)
      return received if !enabled? || fragment.nil?

      if received + fragment.bytesize > limit
        raise HTTParty::ResponseTooLarge.new(response, limit, received + fragment.bytesize)
      end

      @received += fragment.bytesize
    end
  end
end
