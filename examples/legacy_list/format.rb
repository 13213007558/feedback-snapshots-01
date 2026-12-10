# frozen_string_literal: true

require 'bindata'

module LegacyList
  # Wire format of the legacy table records.
  #
  # A record is framed so that the bytes belonging to one list are known
  # before any member is decoded:
  #
  #   uint16be :frame_length      # number of payload bytes that follow
  #   payload (frame_length bytes):
  #     uint8  :record_id
  #     member*
  #     uint8  :end_marker        # 0x00, the convention that ends the list
  #
  # A member is one of:
  #
  #   uint8  0x00                                  end marker
  #   uint8  0x01, uint32be :text_length, bytes    text member
  #
  # +text_length+ may legitimately be zero.  Such a member is an empty item,
  # not an end marker; the two are distinguished by the tag byte, never by
  # the absence of payload.  The frame length is what keeps a member whose
  # declared text length was not fully received from consuming the following
  # record's bytes.
  class FrameHeader < BinData::Record
    endian :big
    uint16 :frame_length
  end

  TAG_END  = 0x00
  TAG_TEXT = 0x01

  class TextEntry < BinData::Record
    endian :big
    uint8  :tag, asserted_value: TAG_TEXT
    uint32 :text_length, value: -> { text.length }
    string :text, read_length: :text_length
  end

  FRAME_HEADER_SIZE = 2
  RECORD_ID_SIZE = 1

  module Wire
    module_function

    def frame_header(payload_length)
      header = FrameHeader.new
      header.frame_length = payload_length
      header.to_binary_s
    end

    def text_entry(text)
      TextEntry.new(text: text).to_binary_s
    end

    def end_marker
      [TAG_END].pack('C')
    end

    # Builds one framed record.  +entry_bytes+ is the concatenation of member
    # encodings; the end marker is appended unless +terminated+ is false (used
    # to synthesise malformed samples).
    def frame(record_id, entry_bytes, terminated: true)
      payload = [record_id].pack('C') + entry_bytes.b
      payload << end_marker if terminated
      frame_header(payload.bytesize) + payload
    end
  end
end
