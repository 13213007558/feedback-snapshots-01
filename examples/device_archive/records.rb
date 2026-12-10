# frozen_string_literal: true

require 'bindata'

module DeviceArchive
  # Wire format shared by both device generations.
  #
  # Every archive frame is a fixed-size header followed by exactly
  # +payload_length+ bytes.  Bounding the payload to its declared length is
  # what stops a malformed record from reaching into the next frame: a parser
  # that read "until it found a value" could silently swallow the following
  # record's bytes and register the neighbour's value as its own.
  class FrameHeader < BinData::Record
    endian :little

    uint8  :version
    uint32 :device_id
    uint16 :payload_length
  end

  # Payload layout shared by the two generations.
  #
  # The business field is a length-prefixed string.  The prefix makes all
  # three situations observable without ambiguity:
  #
  # * +value_length == 0+ and no value bytes  -> an empty value (valid on the
  #   legacy generation, which permits blank business fields).
  # * +value_length > 0+ with all bytes present -> a real value.
  # * fewer value bytes than +value_length+    -> a truncated value.
  class ArchivePayload < BinData::Record
    endian :little

    uint16 :value_length
    string :business_value, read_length: :value_length
  end

  LEGACY_VERSION = 1
  MODERN_VERSION = 2
  SUPPORTED_VERSIONS = [LEGACY_VERSION, MODERN_VERSION].freeze

  HEADER_SIZE = FrameHeader.new.num_bytes
end
