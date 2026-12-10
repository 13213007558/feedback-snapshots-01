#!/usr/bin/env ruby
# Self-contained: does not use test_helper because SimpleCov may be absent.

require 'minitest/autorun'
require 'stringio'

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift File.expand_path("../examples", __dir__)

require 'legacy_list/format'
require 'legacy_list/corpus'
require 'legacy_list/reader'

module LegacyList
  class LegacyListTest < Minitest::Test
    def read_all(stream, chunk_size: nil)
      reader = Reader.new
      if chunk_size
        offset = 0
        while offset < stream.bytesize
          reader.push(stream.byteslice(offset, chunk_size))
          offset += chunk_size
        end
      else
        reader.push(stream)
      end
      reader.finish
      reader.results
    end

    def test_empty_member_is_a_member_not_an_end
      result = read_all(Corpus.healthy_record(1)).first

      assert_equal :complete, result.status
      assert result.complete_list?
      assert_equal ['rec-1-a', '', 'rec-1-b'], result.texts
      assert_equal 3, result.members.size
      assert result.members[1].empty
      assert_equal '', result.members[1].text
    end

    def test_empty_only_list_is_complete
      result = read_all(Corpus.empty_only_record(2)).first

      assert_equal :complete, result.status
      assert_equal 1, result.members.size
      assert result.members[0].empty
    end

    def test_truncated_last_member_is_distinct_from_end
      result = read_all(Corpus.short_last_member(3)).first

      assert_equal :truncated_member, result.status
      refute result.complete_list?
      assert_equal ['first'], result.texts
      assert_equal 0xffff_ffff, result.error[:declared]
      assert_equal 5, result.error[:available]
    end

    def test_unterminated_frame_is_distinct_from_truncated_member
      result = read_all(Corpus.unterminated_record(4)).first

      assert_equal :unterminated, result.status
      refute result.complete_list?
      assert_equal ['last'], result.texts
    end

    def test_preview_stops_without_claiming_completion
      payload = [5].pack('C') +
                Wire.text_entry('a') + Wire.text_entry('') + Wire.text_entry('c') +
                Wire.end_marker
      result = Parser.preview(payload, 2)

      assert_equal :preview, result.status
      refute result.complete_list?
      assert_equal ['a', ''], result.texts
      assert result.members[1].empty
    end

    def test_bad_record_does_not_consume_the_successor
      stream = Corpus.short_last_member(6) + Corpus.successor_record(7)
      bad, good = read_all(stream)

      assert_equal :truncated_member, bad.status
      assert_equal :complete, good.status
      assert_equal 7, good.record_id
      assert_equal %w[next tag], good.texts
    end

    def test_cut_frame_preserves_confirmed_members
      stream = Corpus.healthy_record(8)
      reader = Reader.new
      reader.push(stream.byteslice(0, stream.bytesize - 3))

      result = reader.finish

      assert_equal :incomplete_frame, result.status
      assert_equal 8, result.record_id
      assert_equal ['rec-8-a', ''], result.texts
    end

    def test_chunk_boundaries_do_not_change_outcomes
      stream = Corpus.healthy_record(10) +
               Corpus.empty_only_record(11) +
               Corpus.short_last_member(12) +
               Corpus.successor_record(13)

      reference = read_all(stream).map { |r| [r.record_id, r.status, r.texts] }

      (1..stream.bytesize / 2).each do |size|
        got = read_all(stream, chunk_size: size).map { |r| [r.record_id, r.status, r.texts] }
        assert_equal reference, got, "chunk_size=#{size}"
      end
    end

    def test_unknown_tag_is_reported_without_losing_earlier_members
      entries = Wire.text_entry('kept') + [0x7f].pack('C')
      timestamp = Wire.text_entry('never')
      result = read_all(Wire.frame(30, entries + timestamp)).first

      assert_equal :bad_member, result.status
      assert_equal ['kept'], result.texts
      assert_match(/unknown member tag 0x7f/, result.error)
    end

    def test_member_cut_mid_length_is_truncated
      payload = [31].pack('C') + Wire.text_entry('ok') + [TAG_TEXT, 0x00].pack('CC')
      result = Parser.parse(payload)

      assert_equal :truncated_member, result.status
      assert_equal ['ok'], result.texts
      assert_includes result.error, 'length is incomplete'
    end

    def test_unarrived_frame_is_bounded_and_kept_for_finish
      stream = Wire.frame_header(65_535) + "\x07partial"
      reader = Reader.new
      reader.push(stream)

      assert_empty reader.results

      result = reader.finish
      assert_equal :incomplete_frame, result.status
      assert_equal 7, result.record_id
      assert_equal 8, result.frame[:payload_bytes]

      buffered = reader.instance_variable_get(:@stream).buffered_bytes
      assert_operator buffered, :<=, 65_535 + FRAME_HEADER_SIZE
    end

    def test_header_only_cut_reports_incomplete_header
      reader = Reader.new
      reader.push("\x00")

      result = reader.finish

      assert_equal :incomplete_frame, result.status
      assert_nil result.record_id
    end

    def test_declared_length_does_not_allocate
      before = GC.stat(:total_allocated_objects)
      result = read_all(Corpus.short_last_member(20, 0xffff_ffff, 'tiny')).first
      after = GC.stat(:total_allocated_objects)

      assert_equal :truncated_member, result.status
      assert_operator after - before, :<, 10_000
      assert_operator result.frame[:consumed_bytes], :<=, 64
    end
  end
end
