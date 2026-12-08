# frozen_string_literal: true

module Zip
  # Parses the trailing data descriptor that follows an entry's compressed data
  # when general purpose bit 3 is set. A descriptor may either begin with the
  # optional signature (0x08074b50) or consist only of the crc and the two
  # sizes.
  class DataDescriptor # :nodoc:all
    SIGNATURE = 0x08074b50
    PACKED_WITH_SIGNATURE = 'VVVV'
    PACKED_WITHOUT_SIGNATURE = 'VVV'

    attr_reader :crc, :compressed_size, :uncompressed_size, :has_signature

    def initialize(crc, compressed_size, uncompressed_size, has_signature)
      @crc = crc
      @compressed_size = compressed_size
      @uncompressed_size = uncompressed_size
      @has_signature = has_signature
    end

    def size
      has_signature ? DATA_DESCRIPTOR_WITH_SIGNATURE_LENGTH : DATA_DESCRIPTOR_LENGTH
    end
  end
end
