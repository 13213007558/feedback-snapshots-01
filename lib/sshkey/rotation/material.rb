# frozen_string_literal: true

require "digest"

class SSHKey
  module Rotation
    # A registration material could not be parsed into a valid SSH public key.
    # The registry treats this as an isolated intake failure: it never mutates
    # already approved key records.
    class MaterialParseError < SSHKey::Error
      attr_reader :format, :reason

      def initialize(message, format: :unknown, reason: nil)
        super(message)
        @format = format
        @reason = reason || message
      end
    end

    # A public key exported from submitted registration material.
    #
    # Identity is the SSH wire blob encoded by RFC 4251 (key type plus key
    # bytes) and its OpenSSH-style SHA-256 fingerprint. The raw submission text,
    # the serialization format and the free-text comment are provenance/
    # metadata only: two materials that export the same blob produce the same
    # {#key_id} even when their comments differ.
    class Material
      OPENSSH_LINE = :openssh_line
      RFC4716_PUBLIC = :rfc4716_public
      PRIVATE_KEY = :private_key

      FORMATS = [OPENSSH_LINE, RFC4716_PUBLIC, PRIVATE_KEY].freeze

      PRIVATE_KEY_MARKER = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/
      SSH2_BEGIN = "---- BEGIN SSH2 PUBLIC KEY ----"
      SSH2_END = "---- END SSH2 PUBLIC KEY ----"

      attr_reader :format, :source, :ssh_type, :blob, :canonical_public_key,
                  :comment, :bits, :fingerprint, :key_id, :signature

      def initialize(format:, ssh_type:, blob:, canonical_public_key:, comment:, bits:, source:)
        @format = format
        @ssh_type = ssh_type
        @blob = blob.b
        @canonical_public_key = canonical_public_key.to_s.strip
        @comment = comment.to_s.strip
        @bits = bits
        @source = source.to_s
        @fingerprint = SSHKey.sha256_fingerprint(@canonical_public_key)
        @key_id = "SHA256:#{@fingerprint}"
        # Public-material signature used to recognise exact resubmissions.
        @signature = Digest::SHA256.hexdigest([@format, @canonical_public_key, @comment].join("\0"))
      end

      # Canonical OpenSSH one-line representation including the comment.
      def public_line_with_comment
        [@canonical_public_key, @comment].reject(&:empty?).join(" ")
      end

      # Public-only serialisation for records and reports. Never includes the
      # raw submission bytes (in particular never private key material).
      def to_public_h
        {
          format: @format.to_s,
          source: @source,
          ssh_type: @ssh_type,
          bits: @bits,
          key_id: @key_id,
          fingerprint_sha256: @fingerprint,
          canonical_public_key: @canonical_public_key,
          comment: @comment
        }
      end

      class << self
        # Parse +text+ and export the underlying public key identity.
        #
        # @param text [String] registration material in any supported form
        # @param source [String, nil] human-readable provenance label
        # @return [Material]
        # @raise [MaterialParseError] when no valid public key can be exported
        def parse(text, source: nil)
          if text.nil? || text.to_s.strip.empty?
            raise MaterialParseError.new("registration material is empty", format: :empty)
          end

          raw = text.to_s
          case detect_format(raw)
          when OPENSSH_LINE then parse_openssh_line(raw, source)
          when RFC4716_PUBLIC then parse_rfc4716(raw, source)
          when PRIVATE_KEY then parse_private_key(raw, source)
          else
            raise MaterialParseError.new(
              "unrecognized registration material: expected an OpenSSH public key line, " \
              "an RFC 4716 SSH2 public key block or an SSH private key"
            )
          end
        end

        # Detect the material family without fully parsing it.
        def detect_format(text)
          return PRIVATE_KEY if text.match?(PRIVATE_KEY_MARKER)
          return RFC4716_PUBLIC if text.include?(SSH2_BEGIN)
          return OPENSSH_LINE if text.match?(/\b(?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+)\b/)

          :unknown
        end

        private

        def parse_openssh_line(raw, source)
          # Mirror SSHKey's authorized_keys tolerant comment handling.
          cleaned = raw.gsub(/^#.*$/, "").strip
          if cleaned.match?(/\n(?!$)/)
            raise MaterialParseError.new(
              "newlines are not permitted between key data", format: OPENSSH_LINE
            )
          end

          ssh_type, encoded, comment = split_ssh_line(cleaned, OPENSSH_LINE)
          canonical = "#{ssh_type} #{encoded}"
          validate_public_key!(canonical, OPENSSH_LINE)
          bits = SSHKey.ssh_public_key_bits(canonical)
          blob = encoded.unpack1("m")

          new(
            format: OPENSSH_LINE, ssh_type: ssh_type, blob: blob,
            canonical_public_key: canonical, comment: comment, bits: bits, source: source
          )
        rescue MaterialParseError
          raise
        rescue SSHKey::Error => e
          raise MaterialParseError.new(
            "invalid OpenSSH public key material: #{e.message}",
            format: OPENSSH_LINE, reason: e.message
          )
        end

        def parse_rfc4716(raw, source)
          unless raw.include?(SSH2_BEGIN)
            raise MaterialParseError.new("missing RFC 4716 begin marker", format: RFC4716_PUBLIC)
          end
          unless raw.include?(SSH2_END)
            raise MaterialParseError.new("missing RFC 4716 end marker", format: RFC4716_PUBLIC)
          end

          body = raw.split(SSH2_BEGIN, 2).last.split(SSH2_END, 2).first
          # Unfold RFC 4716 header continuation lines ("...\\" + newline).
          folded = body.gsub(/\\\r?\n/, "")

          headers = {}
          base64_lines = []
          folded.each_line do |line|
            stripped = line.strip
            next if stripped.empty?

            if (match = stripped.match(/\A([A-Za-z0-9-]+):\s*(.*)\z/))
              headers[match[1].downcase] = match[2].strip
            else
              base64_lines << stripped.gsub(/\s+/, "")
            end
          end

          encoded_body = base64_lines.join
          comment = headers["comment"].to_s

          begin
            blob = encoded_body.unpack1("m")
            raise "decoded body is too short" if blob.bytesize < 4

            type_length = blob.unpack1("N")
            ssh_type = blob.byteslice(4, type_length)
            raise "unknown key type #{ssh_type.inspect}" unless SSHKey::SSH_TYPES.key?(ssh_type)
          rescue StandardError => e
            raise MaterialParseError.new(
              "invalid RFC 4716 key body: #{e.message}",
              format: RFC4716_PUBLIC, reason: e.message
            )
          end

          # Re-encode the decoded blob canonically so identity is independent
          # of the original line wrapping and base64 padding.
          canonical = "#{ssh_type} #{[blob].pack("m0")}"
          validate_public_key!(canonical, RFC4716_PUBLIC)
          bits = SSHKey.ssh_public_key_bits(canonical)

          new(
            format: RFC4716_PUBLIC, ssh_type: ssh_type, blob: blob,
            canonical_public_key: canonical, comment: comment, bits: bits, source: source
          )
        rescue MaterialParseError
          raise
        rescue SSHKey::Error => e
          raise MaterialParseError.new(
            "invalid RFC 4716 public key material: #{e.message}",
            format: RFC4716_PUBLIC, reason: e.message
          )
        end

        def parse_private_key(raw, source)
          # SSHKey reads OpenSSH and PEM private representations and derives
          # the public key; the private text is only used transiently here and
          # is never retained on the Material or in any report.
          key = SSHKey.new(raw)
          ssh_type, encoded, line_comment = split_ssh_line(key.ssh_public_key, PRIVATE_KEY)
          canonical = "#{ssh_type} #{encoded}"
          validate_public_key!(canonical, PRIVATE_KEY)
          blob = encoded.unpack1("m")
          comment = line_comment.empty? ? key.comment.to_s : line_comment

          new(
            format: PRIVATE_KEY, ssh_type: ssh_type, blob: blob,
            canonical_public_key: canonical, comment: comment, bits: key.bits, source: source
          )
        rescue MaterialParseError
          raise
        rescue SSHKey::Error => e
          raise MaterialParseError.new(
            "could not export public key from private material: #{e.message}",
            format: PRIVATE_KEY, reason: e.message
          )
        end

        # Split an OpenSSH one-line key into [type, base64-blob, comment].
        # Leading options/directives (e.g. "from=\"...\"") are skipped because
        # they are not part of the key identity.
        def split_ssh_line(line, format)
          tokens = line.to_s.strip.split(" ")
          type_index = tokens.index { |token| SSHKey::SSH_TYPES.key?(token) }
          if type_index.nil?
            raise MaterialParseError.new(
              "cannot determine SSH key type from material", format: format
            )
          end

          ssh_type = tokens[type_index]
          encoded = tokens[type_index + 1]
          if encoded.nil? || encoded.empty?
            raise MaterialParseError.new(
              "missing key blob for #{ssh_type}", format: format
            )
          end

          comment = tokens[(type_index + 2)..]&.join(" ") || ""
          [ssh_type, encoded, comment]
        end

        def validate_public_key!(canonical_line, format)
          return if SSHKey.valid_ssh_public_key?(canonical_line)

          reason =
            begin
              SSHKey.ssh_public_key_bits(canonical_line)
              "structural validation failed"
            rescue SSHKey::Error => e
              e.message
            end

          raise MaterialParseError.new(
            "invalid SSH public key: #{reason}", format: format, reason: reason
          )
        end
      end
    end
  end
end
