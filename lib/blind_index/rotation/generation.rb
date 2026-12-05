require "openssl"

module BlindIndex
  module Rotation
    # One key generation for a FieldRef.
    #
    # The raw key material lives only in memory. Reports and logs carry
    # +key_ref+ (a short SHA-256 fingerprint plus the generation id), which
    # lets operators cross-check that a batch used the approved key without
    # ever exposing the key itself.
    class Generation
      attr_reader :id, :key, :key_ref, :index_options, :created_at

      def initialize(id:, key: nil, master_key: nil, field: nil, key_ref: nil,
                     algorithm: :pbkdf2_sha256, created_at: nil, **index_options)
        @id = id.to_i
        raise ArgumentError, "Generation id must be a positive integer" if @id <= 0

        @key = resolve_key(key, master_key, field)
        @index_options = {algorithm: algorithm}.merge(index_options)
        @created_at = created_at || Time.now.utc

        fingerprint = OpenSSL::Digest::SHA256.digest(@key).unpack1("H*")
        @key_ref = key_ref || "g#{@id}:#{fingerprint[0, 12]}"
      end

      def algorithm
        @index_options[:algorithm]
      end

      def safe_summary
        {generation: id, key_ref: key_ref, algorithm: algorithm.to_s}
      end

      private

      def resolve_key(key, master_key, field)
        material =
          if key
            key.respond_to?(:call) ? key.call : key
          elsif master_key || BlindIndex.master_key
            raise ArgumentError, "Generation requires a FieldRef to derive from master key" unless field
            BlindIndex.index_key(
              table: field.table,
              bidx_attribute: field.generation_bidx_attribute(@id),
              master_key: master_key || BlindIndex.master_key,
              encode: false
            )
          else
            raise BlindIndex::Error, "Missing key for rotation generation #{@id}"
          end

        BlindIndex.decode_key(material.to_s, name: "Rotation key")
      end
    end
  end
end
