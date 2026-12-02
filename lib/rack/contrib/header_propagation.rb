# frozen_string_literal: true

require 'rack'

module Rack
  # HeaderPropagation is the gateway-side contract for which final response
  # headers travel with a business representation.
  #
  # A Rack gateway usually composes three independently developed pieces:
  #
  #   * a cache that stores and replays representation copies,
  #   * a conditional-get middleware (such as Rack::LazyConditionalGet) that
  #     can answer a 304 straight from the environment and its own cache,
  #     without ever calling the application or the header configuration layer,
  #   * a response-header middleware (such as Rack::ResponseHeaders) that adds
  #     business version headers on the way out.
  #
  # Because a cache hit skips the whole inner stack and a short-circuited 304
  # is assembled from only a handful of headers, the headers that identify a
  # representation (its validators, its business version and any original
  # duplicate headers) can easily diverge between the full 200, the cached copy
  # and the revalidated 304.
  #
  # A HeaderPropagation::Policy declares the header names that belong to the
  # representation. The cache layer uses the same policy to decide which
  # headers are stored with a copy and which headers are projected onto a 304,
  # so every response for the same representation carries one consistent final
  # header set.
  #
  # The declaration is opt-in: routes that never configure a policy keep the
  # exact behaviour of the underlying middleware.
  module HeaderPropagation
    # Representation metadata that is meaningful on a 304 Not Modified.
    DEFAULT_HEADER_NAMES = %w[
      etag
      last-modified
      cache-control
      vary
    ].freeze

    # Entity framing headers that describe the response body and must never be
    # copied onto a 304 (Rack::Lint and the HTTP specification forbid
    # content-type/content-length on 304 responses).
    ENTITY_HEADER_NAMES = %w[
      content-type
      content-length
    ].freeze

    # The header hash implementation matching the Rack release in use.
    def self.headers_class
      Rack.release < '3' ? Rack::Utils::HeaderHash : Rack::Headers
    end

    # Declares the final headers that propagate with a business
    # representation. Matching is case-insensitive; header names are stored
    # lower-cased. Multi-valued headers (duplicate header lines) are preserved
    # as Arrays of String values.
    class Policy
      # @param header_names [Array<String>, String] header names that are part
      #   of the representation contract. A single comma separated string is
      #   accepted as well.
      def initialize(header_names = DEFAULT_HEADER_NAMES)
        names = Array(header_names).flat_map { |name| name.to_s.split(',') }
        @names = names.map { |name| name.strip.downcase }.reject(&:empty?).uniq.freeze
        @lookup = @names.each_with_object({}) { |name, hash| hash[name] = true }.freeze
      end

      # The declared header names in canonical lower-case form.
      attr_reader :names

      # Whether +header_name+ is declared to propagate with the representation.
      def propagates?(header_name)
        @lookup.key?(header_name.to_s.downcase)
      end
      alias include? propagates?

      # Select the declared headers from +headers+.
      #
      # Duplicate headers are kept as Array values (one entry per wire header
      # line) instead of being collapsed into a single value.
      def extract(headers)
        result = HeaderPropagation.headers_class.new
        each_declared(headers) do |name, value|
          result[name] = value.is_a?(Array) ? value.dup : value
        end
        result
      end

      # Overwrite the declared names in +target+ with the values found in
      # +source+.
      #
      # Declared names are replaced wholesale, so a superseded single value
      # (for example an old business version) cannot linger alongside the new
      # one. Array values are copied so duplicate headers keep every value
      # and the source headers cannot be mutated through the projection.
      # Returns a mutable header hash suitable for a Rack response tuple.
      def project!(target, source)
        result = HeaderPropagation.headers_class.new.merge(target)
        each_declared(source) do |name, value|
          result.delete(name)
          result[name] = value.is_a?(Array) ? value.dup : value
        end
        result
      end

      # The declared header subset adjusted for a 304 response: entity framing
      # headers are removed even if they were declared.
      def for_not_modified(headers)
        result = extract(headers)
        ENTITY_HEADER_NAMES.each { |name| result.delete(name) }
        result
      end

      # A plain Hash view of the declared headers, with duplicate values kept
      # as Arrays. Useful for diagnostics and assertions.
      def snapshot_view(headers)
        view = {}
        each_declared(headers) do |name, value|
          view[name] = value.is_a?(Array) ? value.dup : value
        end
        view
      end

      # Whether two response header hashes carry the same declared values.
      def same_propagated_headers?(left, right)
        snapshot_view(left) == snapshot_view(right)
      end

      private

      def each_declared(headers)
        headers.each do |key, value|
          next unless key.is_a?(String) && propagates?(key)

          yield key.downcase, value
        end
      end
    end

    # A stored copy of one business representation: the cache key together
    # with the complete final response headers and the materialised body
    # chunks. The policy's declared subset is the contract used to reconcile
    # 304 responses against this copy.
    class Snapshot
      attr_reader :key, :status, :headers, :body

      def initialize(key, status, headers, body)
        @key = key
        @status = status
        @headers = HeaderPropagation.headers_class.new.merge(headers)
        @headers.each do |name, value|
          @headers[name] = value.dup if value.is_a?(Array)
        end
        @body = materialize_body(body)
      end

      # A fresh Rack response tuple that replays the cached representation.
      # Header arrays and body chunks are copied so callers cannot mutate the
      # stored copy through the replayed response.
      def response_tuple
        replayed_headers = @headers.dup
        replayed_headers.each do |name, value|
          replayed_headers[name] = value.dup if value.is_a?(Array)
        end
        [@status, replayed_headers, @body.dup]
      end

      # The policy-declared headers of this copy.
      def propagated_headers(policy)
        policy.extract(@headers)
      end

      private

      def materialize_body(body)
        if body.is_a?(Array)
          body.dup
        elsif body.respond_to?(:each)
          body.each_with_object([]) { |chunk, chunks| chunks << chunk }
        else
          [body.to_s]
        end
      end
    end
  end
end
