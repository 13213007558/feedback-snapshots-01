# frozen_string_literal: true

require "zlib"
require "stringio"
require "json"
require "base64"

module Zlib
  # Verification of an archive made of an *ordered list of independently
  # compressed segments*.
  #
  # Every segment is a standalone compressed stream (zlib/RFC 1950, gzip/RFC
  # 1952 or raw deflate).  A segment manifest entry may declare the number of
  # decoded bytes and/or the CRC-32 of the decoded content.  The verifier
  # decompresses each segment fully, records the real decoded length and
  # real CRC-32, and folds the per-segment CRCs in segment order with
  # {Zlib.crc32_combine} using the real lengths.  The resulting summary digest
  # therefore corresponds to the complete segment content, its real lengths
  # and the segment order.
  #
  # A segment whose declared length differs from the actual decoded length is
  # reported as an incomplete segment (`:length_mismatch`); a truncated
  # compressed stream is reported as `:truncated`; a length-matching but
  # different content is reported as `:crc_mismatch` (when a CRC is declared)
  # or simply yields a different combined digest.  Legal zero-byte segments
  # are fully supported: they decode to length 0 with CRC 0, occupy their
  # position in the order and do not change the combined digest.
  #
  # The scan is streaming with a bounded chunk size; decoded segment content is
  # never concatenated into one archive-wide string.
  module SegmentArchive
    VERSION = "1.0.0"

    # Default decompression/read chunk size (4 MiB).  This is large enough that
    # a typical segment is driven through the decoder in one call, keeping the
    # segmented scan within a few percent of a plain complete scan, while the
    # scan remains streaming: decoded content is folded into length/CRC and is
    # never accumulated across segments.  Callers may pass a smaller
    # `chunk_size` (down to 1) for fine-grained streaming; results are
    # identical.
    DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024

    # Reasons that mean a segment did not reach a verified complete state.
    INCOMPLETE_REASONS = %i[
      truncated
      length_mismatch
      missing_footer
      format_error
      decompress_error
      scan_error
      source_error
      missing_segment
      dictionary_required
    ].freeze

    # Raised for usage/setup problems outside a single segment scan.
    class Error < StandardError; end

    # Raised (and captured in {Result}) when one segment cannot be verified.
    class SegmentError < Error
      # @return [Integer, nil] zero-based position of the segment in the order.
      attr_reader :position
      # @return [String, nil] business identifier of the segment.
      attr_reader :id
      # @return [Symbol] machine-readable failure reason.
      attr_reader :reason
      attr_reader :declared_length
      attr_reader :actual_length
      attr_reader :declared_crc32
      attr_reader :actual_crc32

      def initialize(message = nil, position: nil, id: nil, reason: nil,
                     declared_length: nil, actual_length: nil,
                     declared_crc32: nil, actual_crc32: nil)
        super(message)
        @position = position
        @id = id
        @reason = reason
        @declared_length = declared_length
        @actual_length = actual_length
        @declared_crc32 = declared_crc32
        @actual_crc32 = actual_crc32
      end

      def to_h
        {
          position: position, id: id, reason: reason, message: message,
          declared_length: declared_length, actual_length: actual_length,
          declared_crc32: declared_crc32, actual_crc32: actual_crc32
        }
      end
    end

    # A segment that was opened on its own but could not be collected in full
    # (declared/actual length disagreement or a truncated stream).  This is the
    # "not fully collected" (`未收全`) signal for a single segment.
    class SegmentIncompleteError < SegmentError; end

    # Raised by {Summary#raise_if_invalid!} / {verify!} when one or more
    # segments failed.  The collected {Summary} is attached so callers keep
    # per-segment attribution.
    class ArchiveInvalid < Error
      # @return [Summary] the full verification summary.
      attr_reader :summary

      def initialize(summary)
        @summary = summary
        detail = summary.failures.map do |result|
          label = "##{result.position}"
          label += "(#{result.id})" if result.id
          "#{label}:#{result.reason}"
        end.join(", ")
        super("segment archive verification failed for #{summary.failures.size} " \
              "segment(s): #{detail}")
      end

      def failures
        @summary.failures
      end
    end

    # Outcome of verifying one segment.  Successful segments have
    # `status == :complete` and carry the real `length` and `crc32` of the
    # decoded content.  Failed segments carry `status == :failed`, a `reason`
    # and whatever decoded bytes/CRC were observed before the boundary.
    Result = Struct.new(
      :position, :id, :status, :reason, :length, :crc32,
      :declared_length, :declared_crc32, :format,
      :error_class, :error_message,
      keyword_init: true
    ) do
      def complete?
        status == :complete
      end

      def failed?
        status == :failed
      end

      # Legal empty segment: the compressed stream was complete and decoded to
      # zero business bytes.
      def empty?
        length == 0
      end

      # The segment content itself is readable but the collection did not match
      # its description / did not reach the verified end.
      def incomplete?
        failed? && SegmentArchive::INCOMPLETE_REASONS.include?(reason)
      end

      def length_mismatch?
        reason == :length_mismatch
      end

      def crc_mismatch?
        reason == :crc_mismatch
      end

      def truncated?
        reason == :truncated || reason == :missing_footer
      end

      def to_h
        {
          position: position,
          id: id,
          status: status,
          reason: reason,
          complete: complete?,
          failed: failed?,
          empty: empty?,
          incomplete: incomplete?,
          length: length,
          crc32: crc32,
          crc32_hex: Zlib::SegmentArchive.hex32(crc32),
          declared_length: declared_length,
          declared_crc32: declared_crc32,
          format: format,
          error_class: error_class,
          error_message: error_message
        }
      end
    end

    # Unified result for a whole ordered archive.  When {valid?} is true the
    # `crc32`/`digest`/`length` are the real combined values over every
    # segment in order.  When invalid, trusted digest fields are `nil`; use
    # {results} for precise attribution.
    Summary = Struct.new(
      :valid, :crc32, :length, :segment_count, :results,
      :combined_crc32, keyword_init: true
    ) do
      def valid?
        valid
      end

      def state
        valid ? :verified : :invalid
      end

      # Eight-hex-digit CRC-32 of the complete ordered segment content, or
      # `nil` when the archive is not fully verified.
      def digest
        valid && crc32 ? Zlib::SegmentArchive.hex32(crc32) : nil
      end

      def failures
        results.select(&:failed?)
      end

      def complete_results
        results.select(&:complete?)
      end

      # Returns self when valid; raises {ArchiveInvalid} otherwise.
      def raise_if_invalid!
        return self if valid

        raise ArchiveInvalid.new(self)
      end

      def to_h
        {
          valid: valid,
          state: state,
          crc32: crc32,
          digest: digest,
          length: length,
          segment_count: segment_count,
          combined_crc32: combined_crc32,
          results: results.map(&:to_h)
        }
      end

      def to_json(*args)
        JSON.generate(to_h, *args)
      end
    end

    module_function

    # Verify an ordered list of independent segments and build the unified
    # summary.  Segments are scanned independently; one bad segment never
    # prevents attribution of the others.
    #
    # @param segments [Array<String, IO, Hash>] ordered segment descriptors.
    #   A String is the compressed bytes; an IO is read as compressed bytes;
    #   a Hash may contain `:data`/`:compressed` (String), `:compressed_base64`,
    #   `:io`, `:path`/`:file`, plus `:id`, `:length`/`:declared_length`,
    #   `:crc32`/`:crc`/`:expected_crc32` and `:format` (`:auto`, `:zlib`,
    #   `:gzip`, `:raw`).
    # @param chunk_size [Integer] bounded read/decode chunk size.
    # @param format [Symbol] default stream format (`:auto` sniffs gzip/zlib).
    # @param strict [Boolean] raise {ArchiveInvalid} when any segment fails.
    # @return [Summary]
    def verify(segments, chunk_size: DEFAULT_CHUNK_SIZE, format: :auto, strict: false)
      unless segments.is_a?(Array)
        raise ArgumentError, "segments must be an Array of segment descriptors"
      end

      chunk_size = normalize_chunk_size(chunk_size)
      default_format = normalize_format(format)

      results = []
      combined_crc = 0
      total_length = 0

      segments.each_with_index do |descriptor, position|
        result = scan_descriptor(descriptor, position, chunk_size, default_format)
        results << result
        if result.complete?
          # The length MUST be the actual verified decoded length of this
          # segment -- never a manifest declaration that may disagree.
          combined_crc = Zlib.crc32_combine(combined_crc, result.crc32, result.length)
          total_length += result.length
        end
      end

      valid = results.all?(&:complete?)
      summary = Summary.new(
        valid: valid,
        crc32: valid ? combined_crc : nil,
        length: valid ? total_length : nil,
        segment_count: segments.size,
        results: results,
        combined_crc32: valid ? combined_crc : nil
      )
      summary.raise_if_invalid! if strict
      summary
    end

    # Alias for {verify}: verify a whole ordered segment archive.
    def verify_archive(segments, **options)
      verify(segments, **options)
    end

    # Verify exactly one segment (the "open a segment on its own" entry point).
    # Returns a {Result}; content/collection problems are reported on the
    # result rather than raised.
    def verify_segment(segment, position: 0, chunk_size: DEFAULT_CHUNK_SIZE, format: :auto)
      scan_descriptor(segment, position, normalize_chunk_size(chunk_size), normalize_format(format))
    end

    # Like {verify_segment} but raises {SegmentIncompleteError} (or
    # {SegmentError}) when the segment is not fully verified.
    def verify_segment!(segment, position: 0, chunk_size: DEFAULT_CHUNK_SIZE, format: :auto)
      result = verify_segment(segment, position: position,
                              chunk_size: chunk_size, format: format)
      return result if result.complete?

      attrs = {
        position: result.position, id: result.id, reason: result.reason,
        declared_length: result.declared_length, actual_length: result.length,
        declared_crc32: result.declared_crc32, actual_crc32: result.crc32
      }
      error_class = result.incomplete? ? SegmentIncompleteError : SegmentError
      raise error_class.new(result.error_message || "segment is not complete", **attrs)
    end

    # Verify a JSON manifest file.  The manifest is an object with an optional
    # `format`, `chunk_size` and an ordered `segments` array.  Each entry may
    # use `file`/`path` (relative to the manifest directory), `compressed_base64`,
    # `id`/`name`, `length`/`declared_length`, `crc32`/`crc` and `format`.
    # @return [Summary]
    def verify_manifest(manifest_path, chunk_size: nil, format: nil, strict: false)
      path = File.expand_path(manifest_path)
      manifest = JSON.parse(File.binread(path))
      unless manifest.is_a?(Hash) && manifest["segments"].is_a?(Array)
        raise Error, "manifest #{path} must be a JSON object with a \"segments\" array"
      end

      base_dir = File.dirname(path)
      manifest_format = format || manifest.fetch("format", "auto")
      manifest_chunk = chunk_size || manifest.fetch("chunk_size", DEFAULT_CHUNK_SIZE)

      segments = manifest["segments"].map do |entry|
        coerce_manifest_entry(entry, base_dir)
      end
      verify(segments, chunk_size: manifest_chunk, format: manifest_format, strict: strict)
    end

    # Parse a declared CRC-32 given as an Integer or as a decimal / `0x..` /
    # 8-hex-digit String.  Returns an Integer in [0, 2**32).
    def parse_crc32(value)
      return nil if value.nil?

      case value
      when Integer
        crc = value & 0xffff_ffff
        raise ArgumentError, "crc32 out of range: #{value}" unless value == crc || value < 0
        crc & 0xffff_ffff
      when String
        text = value.strip
        if text.start_with?("0x", "0X")
          text[2..].to_i(16) & 0xffff_ffff
        elsif text.match?(/\A[0-9a-fA-F]+\z/) && text.match?(/[a-fA-F]/)
          # Contains hex letters: unambiguously hexadecimal.
          text.to_i(16) & 0xffff_ffff
        elsif text.match?(/\A0[0-9a-fA-F]{7}\z/)
          # Canonical 8-digit CRC-32 hex with a leading zero (e.g. "09566200").
          text.to_i(16) & 0xffff_ffff
        elsif text.match?(/\A[0-9]+\z/)
          # Plain decimal declaration (JSON-style numeric string).
          text.to_i & 0xffff_ffff
        elsif text.match?(/\A[0-9a-fA-F]{1,8}\z/)
          text.to_i(16) & 0xffff_ffff
        else
          raise ArgumentError, "unparseable crc32: #{value.inspect}"
        end
      else
        raise ArgumentError, "unsupported crc32 declaration: #{value.inspect}"
      end
    end

    # Render a CRC-32 Integer as an eight-character lowercase hex string.
    def hex32(value)
      value ? value.to_i.to_s(16).rjust(8, "0") : "00000000"
    end

    # --- internal scanning helpers (also exposed as module functions) ---

    def normalize_chunk_size(chunk_size)
      size = chunk_size || DEFAULT_CHUNK_SIZE
      unless size.is_a?(Integer) && size.positive?
        raise ArgumentError, "chunk_size must be a positive Integer"
      end
      size
    end

    def normalize_format(format)
      fmt = (format || :auto).to_sym
      raise ArgumentError, "unknown format #{format.inspect}" unless %i[auto zlib gzip raw].include?(fmt)

      fmt
    end

    def fetch_key(hash, *keys)
      keys.each do |key|
        return hash[key] if hash.key?(key)
        string_key = key.to_s
        return hash[string_key] if hash.key?(string_key)
      end
      nil
    end

    # Turn a manifest JSON entry into a descriptor understood by {verify}.
    def coerce_manifest_entry(entry, base_dir)
      unless entry.is_a?(Hash)
        raise Error, "manifest segment entries must be objects, got #{entry.inspect}"
      end

      descriptor = {}
      descriptor[:id] = fetch_key(entry, "id", "name", "segment_id")

      file = fetch_key(entry, "file", "path", "filename")
      if file
        file_path = File.expand_path(file.to_s, base_dir)
        descriptor[:path] = file_path
      end

      encoded = fetch_key(entry, "compressed_base64", "data_base64", "base64")
      descriptor[:data] = Base64.decode64(encoded.to_s) if encoded

      raw_data = fetch_key(entry, "data", "compressed", "bytes")
      descriptor[:data] = raw_data.to_s.b if raw_data && descriptor[:data].nil?

      length = fetch_key(entry, "length", "declared_length", "expected_length", "size")
      descriptor[:declared_length] = length.to_i if length && !length.to_s.empty?

      crc = fetch_key(entry, "crc32", "crc", "expected_crc32", "crc32_hex")
      descriptor[:declared_crc32] = parse_crc32(crc) if crc

      fmt = fetch_key(entry, "format", "encoding_format")
      descriptor[:format] = fmt.to_sym if fmt
      descriptor
    end

    # Normalize any supported descriptor shape into a source IO plus metadata.
    def normalize_descriptor(descriptor, position)
      case descriptor
      when String
        return { source: StringIO.new(descriptor.b), owned: true, id: nil,
                 declared_length: nil, declared_crc32: nil, format: nil }
      when IO, StringIO
        return { source: descriptor, owned: false, id: nil,
                 declared_length: nil, declared_crc32: nil, format: nil }
      when Hash
        normalize_hash_descriptor(descriptor, position)
      when Pathname
        { source: File.open(descriptor.to_path, "rb"), owned: true, id: nil,
          declared_length: nil, declared_crc32: nil, format: nil }
      else
        raise SegmentError.new(
          "unsupported segment descriptor: #{descriptor.inspect}",
          position: position, reason: :source_error
        )
      end
    end

    def normalize_hash_descriptor(hash, position)
      id = fetch_key(hash, :id, :name, :segment_id)
      declared_length = fetch_key(hash, :length, :declared_length, :expected_length)
      declared_crc = fetch_key(hash, :crc32, :declared_crc32, :crc, :expected_crc32)
      fmt = fetch_key(hash, :format)

      data = fetch_key(hash, :data, :compressed, :bytes)
      encoded = fetch_key(hash, :compressed_base64, :data_base64)
      io = fetch_key(hash, :io, :source)
      path = fetch_key(hash, :path, :file, :filename)

      if encoded
        source = StringIO.new(Base64.decode64(encoded.to_s).b)
        owned = true
      elsif data
        source = StringIO.new(data.to_s.b)
        owned = true
      elsif io
        source = io
        owned = false
      elsif path
        source = File.open(path.to_s, "rb")
        owned = true
      else
        raise SegmentError.new(
          "segment ##{position} has no data/io/path source",
          position: position, id: id.to_s, reason: :source_error
        )
      end

      {
        source: source, owned: owned, id: id.nil? ? nil : id.to_s,
        declared_length: declared_length.nil? ? nil : Integer(declared_length),
        declared_crc32: declared_crc.nil? ? nil : parse_crc32(declared_crc),
        format: fmt.nil? ? nil : fmt.to_sym
      }
    rescue ArgumentError => e
      raise SegmentError.new(e.message, position: position, id: id.to_s,
                             reason: :source_error)
    end

    def scan_descriptor(descriptor, position, chunk_size, archive_format)
      meta =
        begin
          normalize_descriptor(descriptor, position)
        rescue SegmentError => e
          return failed_result(nil, position, e)
        rescue StandardError => e
          reason = e.is_a?(Errno::ENOENT) ? :missing_segment : :source_error
          error = SegmentError.new(e.message, position: position, reason: reason)
          return failed_result(nil, position, error)
        end

      used_format = nil
      length = 0
      crc = 0
      begin
        scanned = scan_stream(meta[:source], meta[:format] || archive_format, chunk_size)
        used_format = scanned[:format]
        length = scanned[:length]
        crc = scanned[:crc32]
      rescue SegmentError => e
        return failed_result(meta, position, e)
      rescue Zlib::Error => e
        error = SegmentError.new(e.message, position: position, id: meta[:id],
                                 reason: classify_zlib_error(e))
        return failed_result(meta, position, error)
      rescue SystemCallError => e
        reason = e.is_a?(Errno::ENOENT) ? :missing_segment : :source_error
        error = SegmentError.new(e.message, position: position, id: meta[:id], reason: reason)
        return failed_result(meta, position, error)
      rescue StandardError => e
        # Malformed byte streams must be attributed to this segment, never
        # crash the whole ordered batch verification.
        error = SegmentError.new("#{e.class}: #{e.message}", position: position,
                                 id: meta[:id], reason: :scan_error)
        return failed_result(meta, position, error)
      ensure
        if meta[:owned] && meta[:source] && !meta[:source].closed?
          meta[:source].close rescue nil
        end
      end

      if meta[:declared_length] && length != meta[:declared_length]
        error = SegmentError.new(
          "segment ##{position}#{meta[:id] ? " #{meta[:id]}" : ""}: manifest declares " \
          "#{meta[:declared_length]} decoded bytes but the stream produced #{length}",
          position: position, id: meta[:id], reason: :length_mismatch,
          declared_length: meta[:declared_length], actual_length: length,
          declared_crc32: meta[:declared_crc32], actual_crc32: crc
        )
        return failed_result(meta, position, error, observed_length: length, observed_crc: crc,
                             format: used_format)
      end

      if meta[:declared_crc32] && crc != meta[:declared_crc32]
        error = SegmentError.new(
          "segment ##{position}#{meta[:id] ? " #{meta[:id]}" : ""}: CRC32 mismatch " \
          "(declared #{format("%08x", meta[:declared_crc32])}, actual #{format("%08x", crc)})",
          position: position, id: meta[:id], reason: :crc_mismatch,
          declared_length: meta[:declared_length], actual_length: length,
          declared_crc32: meta[:declared_crc32], actual_crc32: crc
        )
        return failed_result(meta, position, error, observed_length: length, observed_crc: crc,
                             format: used_format)
      end

      Result.new(
        position: position,
        id: meta[:id],
        status: :complete,
        reason: nil,
        length: length,
        crc32: crc,
        declared_length: meta[:declared_length],
        declared_crc32: meta[:declared_crc32],
        format: used_format,
        error_class: nil,
        error_message: nil
      )
    end

    def failed_result(meta, position, error, observed_length: nil, observed_crc: nil, format: nil)
      Result.new(
        position: position,
        id: meta ? meta[:id] : error.id,
        status: :failed,
        reason: error.reason || :decompress_error,
        length: observed_length || error.actual_length || 0,
        crc32: observed_crc || error.actual_crc32 || 0,
        declared_length: meta ? meta[:declared_length] : error.declared_length,
        declared_crc32: meta ? meta[:declared_crc32] : error.declared_crc32,
        format: format,
        error_class: error.cause ? error.cause.class.name : "SegmentError",
        error_message: error.message
      )
    end

    # Sniff the two-byte header and restore it via ungetbyte so the decoder sees
    # the stream from its first byte.
    def peek_magic(io)
      prefix = io.read(2)
      return nil if prefix.nil? || prefix.bytesize < 2

      io.ungetbyte(prefix.getbyte(1))
      io.ungetbyte(prefix.getbyte(0))
      prefix
    end

    def resolve_format(requested, magic)
      return requested if requested != :auto

      if magic && magic.getbyte(0) == 0x1f && magic.getbyte(1) == 0x8b
        :gzip
      elsif magic && magic.getbyte(0) == 0x78 &&
            (magic.getbyte(0) * 256 + magic.getbyte(1)) % 31 == 0 &&
            (magic.getbyte(0) & 0x0f) == 8
        :zlib
      elsif magic.nil?
        raise SegmentError.new("empty compressed segment source", reason: :format_error)
      else
        raise SegmentError.new(
          "unrecognized compressed segment header #{magic.byteslice(0, 2).inspect}",
          reason: :format_error
        )
      end
    end

    def scan_stream(io, requested_format, chunk_size)
      magic = peek_magic(io)
      format = resolve_format(requested_format, magic)
      case format
      when :gzip then scan_gzip(io, chunk_size)
      when :raw then scan_inflate(io, chunk_size, -Zlib::MAX_WBITS, :raw)
      else scan_inflate(io, chunk_size, Zlib::MAX_WBITS, :zlib)
      end
    end

    # Streaming RFC 1950 zlib (or raw deflate) scan.  The Inflate stream is
    # driven through bounded chunks and `finish` gives the authoritative end
    # state including the zlib Adler-32 trailer check.
    def scan_inflate(io, chunk_size, window_bits, format_name)
      inflate = Zlib::Inflate.new(window_bits)
      length = 0
      crc = 0
      begin
        while (raw = io.read(chunk_size))
          next if raw.empty?

          output = inflate.inflate(raw)
          if output && !output.empty?
            length += output.bytesize
            crc = Zlib.crc32(output, crc)
          end
        end

        # The final inflate call reaches Z_STREAM_END (and verifies the zlib
        # Adler trailer) for a complete stream; only flush explicitly when the
        # end has not been reached yet (truncated/pending input).
        unless inflate.finished?
          tail = inflate.finish
          if tail && !tail.empty?
            length += tail.bytesize
            crc = Zlib.crc32(tail, crc)
          end
        end

        unless inflate.finished?
          raise SegmentError.new(
            "deflate stream reached end of input without a completed stream",
            reason: :truncated, actual_length: length, actual_crc32: crc
          )
        end

        { length: length, crc32: crc, format: format_name }
      rescue Zlib::Error => e
        raise SegmentError.new(
          e.message, reason: classify_zlib_error(e),
          actual_length: length, actual_crc32: crc
        )
      ensure
        inflate.close rescue nil
      end
    end

    # Streaming RFC 1952 gzip scan via GzipReader#readpartial.  A clean
    # `EOFError` is only raised after the gzip footer (CRC-32 and ISIZE) has
    # been verified by the extension; footer/truncation failures arrive as
    # Zlib::GzipFile::Error subclasses.
    def scan_gzip(io, chunk_size)
      reader = Zlib::GzipReader.new(io)
      length = 0
      crc = 0
      begin
        loop do
          chunk = reader.readpartial(chunk_size)
          next if chunk.nil? || chunk.empty?

          length += chunk.bytesize
          crc = Zlib.crc32(chunk, crc)
        end
      rescue EOFError
        # Clean member end with verified footer.
      rescue Zlib::GzipFile::NoFooter => e
        raise SegmentError.new(e.message, reason: :missing_footer,
                               actual_length: length, actual_crc32: crc)
      rescue Zlib::GzipFile::CRCError => e
        raise SegmentError.new(e.message, reason: :content_checksum,
                               actual_length: length, actual_crc32: crc)
      rescue Zlib::GzipFile::LengthError => e
        raise SegmentError.new(e.message, reason: :footer_length,
                               actual_length: length, actual_crc32: crc)
      rescue Zlib::GzipFile::Error => e
        reason = e.message.to_s =~ /unexpected end of file|end of file|not found/i ? :truncated : :decompress_error
        raise SegmentError.new(e.message, reason: reason,
                               actual_length: length, actual_crc32: crc)
      rescue Zlib::Error => e
        raise SegmentError.new(e.message, reason: classify_zlib_error(e),
                               actual_length: length, actual_crc32: crc)
      ensure
        reader.close rescue nil
      end

      { length: length, crc32: crc, format: :gzip }
    end

    def classify_zlib_error(error)
      case error
      when Zlib::BufError then :truncated
      when Zlib::DataError then :data_error
      when Zlib::NeedDict then :dictionary_required
      else :decompress_error
      end
    end
  end
end
