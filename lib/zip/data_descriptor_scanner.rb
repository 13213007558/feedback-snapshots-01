# frozen_string_literal: true

module Zip
  # Locates the trailing data descriptor of a streaming entry by scanning the
  # bytes following the compressed data and validating candidates against what
  # is already known about the entry.
  #
  # Validation is what makes scanning safe: a candidate is only accepted when
  # its crc and sizes match the data that was actually read, so an arbitrary
  # byte pattern inside compressed or stored payload data cannot be mistaken
  # for a descriptor or for the start of the next entry.
  class DataDescriptorScanner # :nodoc:all
    # @param io the buffered, seekable IO positioned at the first byte after
    #   the compressed data.
    # @param expected_crc crc computed over the uncompressed entry data.
    # @param expected_size uncompressed size of the entry data.
    # @param compressed_size number of compressed bytes consumed, when known
    #   (deflate). nil for stored entries, where compressed and stored sizes are
    #   equal.
    def self.scan(io, expected_crc, expected_size, compressed_size)
      position = io.tell
      descriptor = try_at(io, position, true) || try_at(io, position, false)
      raise Error, 'Could not locate the data descriptor for a streaming entry' if descriptor.nil?

      validate(descriptor, expected_crc, expected_size, compressed_size)
      io.seek(position + descriptor.size)
      descriptor
    end

    def self.try_at(io, position, with_signature)
      length = with_signature ? DATA_DESCRIPTOR_WITH_SIGNATURE_LENGTH : DATA_DESCRIPTOR_LENGTH
      io.seek(position)
      bytes = io.read(length)
      return nil if bytes.nil? || bytes.bytesize < length

      values = bytes.unpack(with_signature ? DataDescriptor::PACKED_WITH_SIGNATURE
                                           : DataDescriptor::PACKED_WITHOUT_SIGNATURE)
      if with_signature
        return nil unless values.first == DataDescriptor::SIGNATURE

        crc, compressed, uncompressed = values[1, 3]
      else
        crc, compressed, uncompressed = values
      end

      DataDescriptor.new(crc, compressed, uncompressed, with_signature)
    end

    def self.validate(descriptor, expected_crc, expected_size, compressed_size)
      if descriptor.uncompressed_size != expected_size ||
         descriptor.crc != expected_crc ||
         (compressed_size && descriptor.compressed_size != compressed_size)
        raise Error, 'Data descriptor does not match the streaming entry data'
      end
    end
  end
end
