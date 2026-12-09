# frozen_string_literal: true

require "zlib"
require "digest"

module Zlib
  # Explicit, auditable preview and full-verification contract for gzip
  # archives.
  #
  # The low-level Zlib::GzipReader returns decompressed prefix bytes as soon
  # as they are available, before the gzip footer (CRC32 + ISIZE) has been
  # reached.  That is the right behaviour for a fast "first page" preview,
  # but a preview must never be reported as a verified archive.  This module
  # makes the two commitments observable as distinct states:
  #
  #   * +:preview+  - only a bounded prefix was read; the footer was not
  #                   checked, so +verified?+ is false even if the prefix
  #                   decompressed cleanly.
  #   * +:empty+    - a structurally complete gzip member with zero
  #                   uncompressed bytes (a healthy empty archive); its
  #                   footer validated while reaching EOF.
  #   * +:verified+ - the whole archive (every concatenated gzip member) was
  #                   streamed through and every footer checksum/length
  #                   matched.
  #   * +:missing+  - the path does not exist (Errno::ENOENT).  This is a
  #                   different state from a healthy empty archive.
  #   * +:corrupt+  - the header, deflate bitstream or footer failed; the
  #                   result carries the original Zlib::Error and never sets
  #                   a success marker.
  #
  # Preview work is bounded by +limit+ decoded bytes and never scans the tail,
  # so its latency does not grow with the total archive size.  Full
  # verification streams fixed-size chunks and never accumulates the decoded
  # body, keeping extra resident memory bounded.
  module GzipArchive
    # Default number of decoded bytes returned by a preview (one UI page).
    DEFAULT_PREVIEW_LIMIT = 4096

    # Default chunk size for a streaming full verification.
    DEFAULT_CHUNK_SIZE = 64 * 1024

    # A single observable outcome of a preview or verification pass.
    class Result
      STATES = %i[missing empty preview verified corrupt].freeze

      attr_reader :state,
                  :path,
                  :preview,
                  :preview_limit,
                  :decoded_bytes,
                  :members,
                  :digest_hex,
                  :error

      def initialize(state, path: nil, preview: nil, preview_limit: nil,
                     decoded_bytes: 0, members: 0, digest_hex: nil, error: nil)
        unless STATES.include?(state)
          raise ArgumentError, "unknown GzipArchive state: #{state.inspect}"
        end

        @state = state
        @path = path
        @preview = preview
        @preview_limit = preview_limit
        @decoded_bytes = decoded_bytes
        @members = members
        @digest_hex = digest_hex
        @error = error
      end

      # True only when the complete archive (or the explicitly empty member)
      # passed its integrity checks.  A +:preview+ result is always false.
      def verified?
        state == :verified || state == :empty
      end

      # Alias used by callers that treat the result as a status object.
      def successful?
        verified?
      end

      alias ok? verified?

      def preview_only?
        state == :preview
      end

      alias preview? preview_only?

      def empty?
        state == :empty
      end

      def missing?
        state == :missing
      end

      def corrupt?
        state == :corrupt
      end

      def status
        state
      end

      def to_h
        {
          state: state,
          path: path,
          preview: preview,
          preview_limit: preview_limit,
          decoded_bytes: decoded_bytes,
          members: members,
          digest_hex: digest_hex,
          error_class: error&.class&.name,
          error_message: error&.message
        }
      end

      def inspect
        "#<#{self.class} state=#{state} path=#{path.inspect} " \
          "decoded_bytes=#{decoded_bytes} members=#{members}>"
      end
    end

    class << self
      # Reads at most +limit+ decoded bytes from +target+ and returns a
      # Result.  +target+ may be a path String or an IO-like object opened in
      # binary mode.
      #
      # This is the low-latency "first page" operation: it only touches the
      # compressed bytes needed to produce the prefix and never validates the
      # archive footer.  A non-empty prefix always yields state +:preview+
      # with +verified? == false+.  A healthy empty gzip member yields
      # +:empty+ (its footer is checked while reaching EOF).  A missing path
      # yields +:missing+; an unreadable/corrupt prefix yields +:corrupt+.
      def preview(target, limit: DEFAULT_PREVIEW_LIMIT)
        limit = normalize_limit(limit)
        path = nil

        if io_target?(target)
          preview_io(target, limit, nil)
        else
          path = path_from_target(target)
          File.open(path, "rb") do |io|
            preview_io(io, limit, path)
          end
        end
      rescue Errno::ENOENT => e
        Result.new(:missing, path: path, error: e)
      rescue Zlib::Error => e
        Result.new(:corrupt, path: path, error: e)
      end

      # Alias for callers that want the explicit status snapshot entry point.
      def check(target, limit: DEFAULT_PREVIEW_LIMIT)
        preview(target, limit: limit)
      end

      # Streams the entire archive at +chunk_size+ boundaries, validating
      # every concatenated gzip member footer.  The same reusable output
      # buffer is passed to GzipReader#read on every iteration, so the scan
      # does not allocate a fresh decoded chunk per read and its resident
      # memory stays bounded by the chunk size regardless of archive size.
      #
      # Yields each decoded chunk to the optional block so callers can process
      # data without retaining it.  The yielded String is the shared buffer and
      # is reused on the next iteration, so it is only valid for the duration
      # of the block call.
      #
      # Returns a +:verified+ Result with the total decoded byte count, member
      # count and optional digest.  Archive or path problems are captured and
      # returned as +:corrupt+ / +:missing+ Results rather than raised; use
      # #verify! when the exception should propagate.
      #
      # +digest+ may be +true+ (SHA-256), a Digest instance, or nil.
      def verify(path, chunk_size: DEFAULT_CHUNK_SIZE, digest: nil, &block)
        chunk_size = normalize_chunk_size(chunk_size)
        digester = normalize_digest(digest)
        total_bytes = 0
        member_count = 0
        output_buffer = String.new.force_encoding(Encoding::ASCII_8BIT)

        File.open(path, "rb") do |io|
          loop do
            reader = Zlib::GzipReader.new(io)
            member_count += 1
            unused = nil
            begin
              loop do
                chunk = reader.read(chunk_size, output_buffer)
                break if chunk.nil?

                total_bytes += chunk.bytesize
                digester.update(chunk) if digester
                block.call(chunk) if block
              end

              unless reader.verified?
                raise Zlib::GzipFile::Error,
                      "gzip member reached EOF without a verified footer"
              end
              unused = reader.unused
            ensure
              # finish (not close) so the underlying IO stays usable for
              # concatenated-member offset reconciliation.
              reader.finish rescue nil
            end

            position = io.pos
            if unused && !unused.empty?
              # The reader may have buffered bytes past this member's footer
              # (the next concatenated member or trailing data); rewind the
              # underlying IO to the first unconsumed byte.
              position -= unused.bytesize
              io.pos = position
            end
            break if position >= io.size
          end
        end

        Result.new(
          :verified,
          path: path,
          decoded_bytes: total_bytes,
          members: member_count,
          digest_hex: digester&.hexdigest
        )
      rescue Errno::ENOENT => e
        Result.new(:missing, path: path, decoded_bytes: total_bytes,
                   members: member_count, error: e)
      rescue Zlib::Error => e
        Result.new(:corrupt, path: path, decoded_bytes: total_bytes,
                   members: member_count, error: e)
      end

      # Like #verify but raises the captured error (Errno::ENOENT or a
      # Zlib::Error) instead of returning a failure Result.  Returns the
      # verified Result on success.
      def verify!(path, **options, &block)
        result = verify(path, **options, &block)
        if result.corrupt? || result.missing?
          raise result.error || Zlib::GzipFile::Error.new("archive verification failed")
        end
        result
      end

      private

      def preview_io(io, limit, path)
        if limit.zero?
          return Result.new(:preview, path: path, preview: "".b,
                            preview_limit: limit)
        end

        reader = Zlib::GzipReader.new(io)
        begin
          prefix = reader.read(limit)

          if prefix.nil?
            # A nil bounded read means EOF with no decoded bytes: the member
            # is empty and its footer was checked while reaching EOF.
            return Result.new(
              :empty,
              path: path,
              preview: "".b,
              preview_limit: limit,
              decoded_bytes: 0,
              members: 1
            )
          end

          prefix.force_encoding(Encoding::ASCII_8BIT)
          Result.new(
            :preview,
            path: path,
            preview: prefix,
            preview_limit: limit,
            decoded_bytes: prefix.bytesize,
            members: 1
          )
        ensure
          # Cleanup may run the lazy footer check if the bounded read happened
          # to drain a tiny member; that whole-archive verdict is intentionally
          # left to #verify and must not turn a prefix preview into a success
          # marker or discard the readable prefix.
          reader.close rescue Zlib::Error
        end
      end

      def io_target?(target)
        !target.is_a?(String) &&
          (target.respond_to?(:readpartial) || target.respond_to?(:read))
      end

      def path_from_target(target)
        return target if target.is_a?(String)
        return target.to_path if target.respond_to?(:to_path)
        raise ArgumentError,
              "GzipArchive.preview expects a path String or an IO-like object, got #{target.inspect}"
      end

      def normalize_limit(limit)
        value = limit.respond_to?(:to_int) ? limit.to_int : Integer(limit)
        if value.negative?
          raise ArgumentError, "preview limit must be >= 0, got #{limit.inspect}"
        end
        value
      end

      def normalize_chunk_size(chunk_size)
        value = Integer(chunk_size)
        if value <= 0
          raise ArgumentError, "chunk_size must be positive, got #{chunk_size.inspect}"
        end
        value
      end

      def normalize_digest(digest)
        case digest
        when nil
          nil
        when true
          require "digest/sha2"
          Digest::SHA256.new
        when Digest::Base
          digest
        else
          raise ArgumentError, "digest must be nil, true (SHA-256) or a Digest instance"
        end
      end
    end
  end

  # Convenience entry points so callers that already use Zlib::GzipReader can
  # reach the contract layer without a separate namespace lookup.
  class GzipReader
    def self.preview(path, **options)
      Zlib::GzipArchive.preview(path, **options)
    end

    def self.verify_archive(path, **options, &block)
      Zlib::GzipArchive.verify(path, **options, &block)
    end

    def self.verify_archive!(path, **options, &block)
      Zlib::GzipArchive.verify!(path, **options, &block)
    end
  end
end
