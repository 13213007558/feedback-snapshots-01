# frozen_string_literal: true

require_relative 'format'

module LegacyList
  # One accepted member of a list.
  #
  # +text+ is an empty binary string for a legitimate empty item.  Empty
  # members are kept in +members+ in their original positions; they are not
  # mistaken for the end marker, which is never represented as a member.
  Member = Struct.new(:text, :empty, :bytes) do
    def to_h
      { text: text.dup, empty: empty, bytes: bytes }
    end
  end

  # Result of reading one framed list.
  #
  # +status+ is one of:
  #
  #   :complete         end marker reached; the list is whole
  #   :preview          caller asked for only the first N members
  #   :truncated_member a member declares more text than its frame carries
  #   :unterminated     frame ended on a member boundary without an end marker
  #   :bad_member       unknown member tag
  #   :incomplete_frame the transport stopped before the declared frame ended
  #
  # +members+ always contains the members that were fully confirmed, in the
  # order they appeared.  An incomplete member is described by +error+ and is
  # never appended.  +complete_list?+ is true only for :complete.
  class ListResult
    attr_reader :record_id, :members, :status, :error, :frame

    def initialize(record_id:, members:, status:, error: nil, frame: nil)
      @record_id = record_id
      @members = members.freeze
      @status = status
      @error = error
      @frame = frame
    end

    def complete_list?
      status == :complete
    end

    def texts
      members.map(&:text)
    end

    def status_detail
      case status
      when :complete        then 'list ended with its end marker'
      when :preview         then "showing first #{members.size} member(s)"
      when :truncated_member then error.is_a?(Hash) ? error[:message] : error
      when :unterminated    then 'frame ended without an end marker'
      when :bad_member      then error
      when :incomplete_frame then error
      end
    end

    def to_h
      {
        record_id: record_id,
        status: status,
        complete_list: complete_list?,
        members: members.map(&:to_h),
        detail: status_detail
      }
    end
  end

  # Parses the payload of one frame.  The payload is already bounded by the
  # frame length, so nothing here can observe the following record.
  module Parser
    module_function

    def parse(payload)
      walk(payload, nil).first
    end

    # Reads at most +max_members+ members.  A preview never claims that the
    # list ended; it stops at the requested boundary and reports :preview.
    def preview(payload, max_members)
      walk(payload, max_members).first
    end

    def walk(payload, max_members)
      payload = payload.b
      if payload.empty?
        return [ListResult.new(record_id: nil, members: [], status: :incomplete_frame,
                               error: 'frame payload is empty'), 0]
      end

      record_id = payload.getbyte(0)
      pos = 1
      members = []

      loop do
        if max_members && members.size >= max_members
          return [build_result(record_id, members, :preview, nil, payload, pos), pos]
        end

        if pos >= payload.bytesize
          return [build_result(record_id, members, :unterminated,
                               'frame ended on a member boundary before the end marker',
                               payload, pos), pos]
        end

        tag = payload.getbyte(pos)
        if tag == TAG_END
          return [build_result(record_id, members, :complete, nil, payload, pos + 1), pos + 1]
        elsif tag != TAG_TEXT
          return [build_result(record_id, members, :bad_member,
                               format('unknown member tag 0x%02x at frame offset %d', tag, pos),
                               payload, pos), pos]
        end

        member_start = pos
        pos += 1

        if payload.bytesize - pos < 4
          return [build_result(record_id, members, :truncated_member,
                               'member length is incomplete', payload, pos,
                               declared: nil, available: payload.bytesize - pos), pos]
        end

        declared = payload.byteslice(pos, 4).unpack1('N')
        pos += 4
        available = payload.bytesize - pos

        if declared > available
          return [build_result(record_id, members, :truncated_member,
                               "member declares #{declared} text byte(s) but frame has #{available}",
                               payload, pos, declared: declared, available: available), pos]
        end

        member_bytes = payload.byteslice(member_start, 5 + declared)

        # Decode the member with the declared BinData format.  The bounds check
        # above guarantees this read cannot reach outside the frame.
        begin
          entry = TextEntry.new.read(member_bytes)
        rescue BinData::ValidityError => e
          return [build_result(record_id, members, :bad_member, e.message,
                               payload, pos), pos]
        end

        members << Member.new(entry.text.dup, declared.zero?, member_bytes.bytesize)
        pos += declared
      end
    end

    def build_result(record_id, members, status, error, payload, consumed,
                     declared: nil, available: nil)
      detail = error
      if declared && available
        detail = { declared: declared, available: available, message: error }
      end

      ListResult.new(record_id: record_id, members: members.dup, status: status,
                     error: detail, frame: { payload_bytes: payload.bytesize,
                                             consumed_bytes: consumed })
    end
  end

  # Reassembles framed lists from chunks of any size.
  #
  # Only bytes inside the current frame are handed to the parser, so a member
  # whose text was not fully received can never borrow the next record's tag
  # as its end marker.  The retained tail is bounded by one frame length.
  class FrameStream
    def initialize
      @buffer = String.new(encoding: Encoding::BINARY)
      @pos = 0
    end

    def push(chunk)
      @buffer << chunk.to_s.b
      loop do
        remaining = @buffer.bytesize - @pos
        break if remaining < FRAME_HEADER_SIZE

        length = @buffer.byteslice(@pos, FRAME_HEADER_SIZE).unpack1('n')
        break if remaining < FRAME_HEADER_SIZE + length

        yield @buffer.byteslice(@pos + FRAME_HEADER_SIZE, length)
        @pos += FRAME_HEADER_SIZE + length
      end

      compact!
    end

    # Reports a frame that never fully arrived, preserving the members that
    # were confirmed before the cut.
    def finish
      remaining = @buffer.bytesize - @pos
      return nil if remaining.zero?

      if remaining < FRAME_HEADER_SIZE
        return ListResult.new(record_id: nil, members: [], status: :incomplete_frame,
                              error: "frame header is incomplete (#{remaining} of #{FRAME_HEADER_SIZE} bytes)",
                              frame: { payload_bytes: 0, consumed_bytes: 0 })
      end

      declared_length = @buffer.byteslice(@pos, FRAME_HEADER_SIZE).unpack1('n')
      available = remaining - FRAME_HEADER_SIZE
      payload = @buffer.byteslice(@pos + FRAME_HEADER_SIZE, available)
      partial = Parser.parse(payload)

      ListResult.new(record_id: partial.record_id, members: partial.members,
                     status: :incomplete_frame,
                     error: "frame declares #{declared_length} payload byte(s) but only #{available} arrived",
                     frame: { payload_bytes: available, consumed_bytes: available })
    end

    # Bytes currently retained for the frame in progress.  Bounded by one
    # frame length once complete frames have been compacted away.
    def buffered_bytes
      @buffer.bytesize - @pos
    end

    private

    def compact!
      return if @pos.zero?

      @buffer = @buffer.byteslice(@pos, @buffer.bytesize - @pos) ||
                String.new(encoding: Encoding::BINARY)
      @pos = 0
    end
  end

  # Reads complete framed lists from a byte stream supplied in chunks.
  #
  #   reader = Reader.new
  #   reader.push(chunk) { |result| ... }   # one result per complete frame
  #   reader.finish                          # last, possibly cut, frame
  class Reader
    def initialize
      @stream = FrameStream.new
      @results = []
    end

    def results
      @results.dup
    end

    def push(chunk, &block)
      outcomes = []
      @stream.push(chunk) do |payload|
        result = Parser.parse(payload)
        @results << result
        outcomes << result
        block.call(result) if block
      end
      outcomes
    end

    def finish
      result = @stream.finish
      if result
        @results << result
      end
      result
    end
  end
end
