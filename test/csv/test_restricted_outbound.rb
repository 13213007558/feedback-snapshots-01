# -*- coding: utf-8 -*-
# frozen_string_literal: true

require_relative "helper"
require "json"
require "tmpdir"
require "fileutils"

class TestCSVRestrictedOutbound < Test::Unit::TestCase
  include CSVHelper

  FIXTURE_CSV = <<~CSV.freeze
    ticket_id,channel,customer_note,internal_note,agent,follow_up_at
    T-1001,web,"客户反馈：按钮无响应。
    原话：""点了三次都没反应""。",内部受限备注：VIP 客户手机号 138-0000-1234,A-1024,2026-12-04 10:30
    T-1002,phone,"电话备注第一行
    第二行含逗号, 与引号""。",内部受限备注：后续跟进策略保密,B-2048,
    T-1003,chat,普通单行备注,,C-4096,
    T-1004,sms,"带空字段的备注：,,
    结尾行",secret-four,D-8192,2026-12-05 09:00
  CSV

  APPROVED = %w[ticket_id channel customer_note follow_up_at].freeze
  ALL_HEADERS = %w[ticket_id channel customer_note internal_note agent follow_up_at].freeze

  # IO that feeds the source in fixed-size segments, so quoted multi-physical
  # line fields are reassembled across chunk boundaries by the parser.
  class SegmentedInput
    def initialize(data, segment_size)
      @data = data.b
      @segment_size = segment_size
      @position = 0
      @segments = 0
    end

    def gets(_separator = nil, _limit = nil)
      return nil if @position >= @data.bytesize

      chunk = @data.byteslice(@position, @segment_size)
      @position += chunk.bytesize
      @segments += 1
      chunk
    end

    def eof?
      @position >= @data.bytesize
    end

    attr_reader :segments
  end

  # Partner destination that accepts the first +fail_on_write+ writes whole
  # and aborts on that write after persisting only a prefix of the line.
  class FlakyPartnerTarget
    class DeliveryAborted < StandardError; end

    attr_reader :calls, :accepted_prefix_bytes, :path

    def initialize(path, fail_on_write:)
      @path = path
      @file = File.open(path, "wb")
      @fail_on_write = fail_on_write
      @calls = 0
      @accepted_prefix_bytes = 0
    end

    def write(line)
      @calls += 1
      if @calls == @fail_on_write
        cut = [line.bytesize - 25, 1].max
        prefix = line.byteslice(0, cut)
        @file.write(prefix)
        @accepted_prefix_bytes = prefix.bytesize
        raise DeliveryAborted, "partner destination reset during write ##{@calls}"
      end

      @file.write(line)
      line.bytesize
    end

    def flush
      @file.flush
    end

    def close
      @file.close unless @file.closed?
    end
  end

  def setup
    @tmpdir = Dir.mktmpdir("csv-restricted-")
  end

  def teardown
    FileUtils.remove_entry(@tmpdir) if @tmpdir && Dir.exist?(@tmpdir)
  end

  def fixture_rows
    CSV.parse(FIXTURE_CSV, headers: true)
  end

  def test_publishes_only_approved_columns_from_parsed_header
    output = File.join(@tmpdir, "partner.csv")
    report = CSV.publish_restricted(StringIO.new(FIXTURE_CSV),
                                    output,
                                    columns: APPROVED)

    assert_predicate report, :completed?
    assert_equal [0, 1, 2, 3], report.published_indices
    assert_equal APPROVED, report.output_header
    assert_equal APPROVED, CSV.read(output, headers: true).headers
    assert_equal APPROVED, report.to_h[:approved_columns]
  end

  def test_written_file_readback_preserves_multiline_quotes_and_empty_values
    output = File.join(@tmpdir, "partner.csv")
    CSV.publish_restricted(StringIO.new(FIXTURE_CSV), output, columns: APPROVED)

    source = fixture_rows
    readback = CSV.read(output, headers: true)

    assert_equal source.size, readback.size
    source.each_with_index do |source_row, index|
      APPROVED.each do |column|
        assert_equal source_row[column],
                     readback[index][column],
                     "approved field #{column} of record #{index} must round-trip"
      end
    end

    first_note = readback[0]["customer_note"]
    assert_includes first_note, "\n"
    assert_includes first_note, '"'
    assert_equal "客户反馈：按钮无响应。\n原话：\"点了三次都没反应\"。", first_note

    # Empty unquoted source fields parse as nil and stay nil after readback;
    # the empty follow_up_at of records 2 and 3 must not become a fabricated value.
    assert_nil readback[1]["follow_up_at"]
    assert_nil readback[2]["follow_up_at"]

    # Record 4 carries an empty field inside a quoted note plus a multiline tail.
    assert_equal "带空字段的备注：,,\n结尾行", readback[3]["customer_note"]
  end

  def test_restricted_columns_never_reach_the_output_file
    output = File.join(@tmpdir, "partner.csv")
    CSV.publish_restricted(StringIO.new(FIXTURE_CSV), output, columns: APPROVED)

    raw = File.binread(output).force_encoding(Encoding::UTF_8)
    refute_includes raw, "internal_note"
    refute_includes raw, "agent"
    refute_includes raw, "138-0000-1234"
    refute_includes raw, "VIP"
    refute_includes raw, "保密"

    readback = CSV.read(output, headers: true)
    assert_equal APPROVED, readback.headers
    readback.each { |row| assert_nil(row["internal_note"]) }
  end

  def test_index_columns_support_negative_indices_and_order
    output = File.join(@tmpdir, "indexed.csv")
    report = CSV.publish_restricted(StringIO.new(FIXTURE_CSV),
                                    output,
                                    columns: [0, -2, 2])

    assert_equal [0, 4, 2], report.approved_indices
    table = CSV.read(output, headers: false)
    assert_equal ["ticket_id", "agent", "customer_note"], table.first
    assert_equal "T-1001", table[1][0]
    assert_equal "A-1024", table[1][1]
    assert_includes table[1][2], "\n"
  end

  def test_missing_header_column_raises_before_any_record_is_written
    output = File.join(@tmpdir, "missing.csv")
    error = assert_raise(CSV::RestrictedColumnError) do
      CSV.publish_restricted(StringIO.new(FIXTURE_CSV),
                             output,
                             columns: %w[ticket_id does_not_exist])
    end
    assert_match(/does_not_exist/, error.message)
    assert_false File.exist?(output)
  end

  def test_out_of_range_index_raises_restricted_column_error
    output = File.join(@tmpdir, "bad-index.csv")
    assert_raise(CSV::RestrictedColumnError) do
      CSV.publish_restricted(StringIO.new(FIXTURE_CSV), output, columns: [99])
    end
    assert_false File.exist?(output)
  end

  def test_headerless_source_requires_index_columns
    headerless = FIXTURE_CSV.lines.drop(1).join
    output = File.join(@tmpdir, "headerless.csv")

    assert_raise(CSV::RestrictedColumnError) do
      CSV.publish_restricted(StringIO.new(headerless), output,
                             columns: ["ticket_id"], headers: false)
    end

    report = CSV.publish_restricted(StringIO.new(headerless), output,
                                     columns: [0, 2], headers: false)
    assert_predicate report, :completed?
    rows = CSV.read(output, headers: false)
    assert_equal 4, rows.size
    assert_equal "T-1001", rows[0][0]
    assert_includes rows[0][1], "\n"
  end

  def test_segmented_input_reassembles_multiline_records_across_chunks
    segment_sizes = [1, 2, 3, 7, 13, 64]
    source_bytes = FIXTURE_CSV.encode("UTF-8").b

    segment_sizes.each do |segment_size|
      output = File.join(@tmpdir, "segment-#{segment_size}.csv")
      segmented = SegmentedInput.new(source_bytes, segment_size)
      report = CSV.publish_restricted(segmented, output, columns: APPROVED)

      assert_predicate report, :completed?,
                       "segment size #{segment_size} should complete"
      assert_equal 4, report.published_indices.size
      assert_operator segmented.segments, :>, 1

      readback = CSV.read(output, headers: true)
      source = fixture_rows
      source.each_with_index do |source_row, index|
        APPROVED.each do |column|
          assert_equal source_row[column],
                       readback[index][column],
                       "segment size #{segment_size}: #{column} record #{index}"
        end
      end
    end
  end

  def test_abort_at_second_record_distinguishes_published_partial_pending
    output = File.join(@tmpdir, "aborted.csv")
    target = FlakyPartnerTarget.new(output, fail_on_write: 3) # header, record 1, record 2

    report = CSV.publish_restricted(StringIO.new(FIXTURE_CSV),
                                    target,
                                    columns: APPROVED)
    target.close

    refute_predicate report, :completed?
    assert_predicate report, :stopped?
    assert_equal [0], report.published_indices
    assert_equal 1, report.partial_index
    assert_equal 2, report.next_index

    classification = report.classification(4)
    assert_equal({ published: [0], partial: [1], pending: [2, 3] },
                 classification)

    partial_entry = report.entries[1]
    assert_predicate partial_entry, :partial?
    assert_kind_of FlakyPartnerTarget::DeliveryAborted, partial_entry.error
    # Only the two reached logical records have ledger entries.
    assert_equal 2, report.entries.size

    # The first record is a complete, readable CSV record on disk.
    raw = File.binread(output)
    first_record_line = CSV.generate_line(APPROVED.map { |c| fixture_rows[0][c] })
    assert_includes raw, first_record_line.b

    # The second record only has a prefix: its complete encoded line and the
    # later records are absent.
    second_line = CSV.generate_line(APPROVED.map { |c| fixture_rows[1][c] })
    refute_includes raw, second_line.b
    assert_includes raw, second_line.byteslice(0, target.accepted_prefix_bytes).b
    refute_includes raw, "T-1003"
    refute_includes raw, "T-1004"

    # The partial artifact is not a valid finished CSV document.
    assert_raise(CSV::MalformedCSVError) { CSV.read(output, headers: true) }

    # Records 3 and 4 remain intact in the source fixture (never consumed).
    remaining = CSV.read(StringIO.new(FIXTURE_CSV), headers: true)[2..]
    assert_equal %w[T-1003 T-1004], remaining.map { |row| row["ticket_id"] }

    # The ledger snapshot is JSON serializable and carries the three buckets.
    json = JSON.generate(report.to_h)
    parsed_json = JSON.parse(json)
    assert_equal [0], parsed_json["classification"]["published"]
    assert_equal [1], parsed_json["classification"]["partial"]
    assert_equal 2, parsed_json["next_index"]
    assert parsed_json["delivery_error"]["class"].end_with?("FlakyPartnerTarget::DeliveryAborted")
  end

  def test_raise_on_delivery_error_attaches_report_to_interruption
    output = File.join(@tmpdir, "aborted-raise.csv")
    target = FlakyPartnerTarget.new(output, fail_on_write: 3)

    interruption = assert_raise(CSV::DeliveryInterrupted) do
      CSV.publish_restricted(StringIO.new(FIXTURE_CSV),
                             target,
                             columns: APPROVED,
                             raise_on_delivery_error: true)
    end
    target.close

    report = interruption.report
    assert_equal [0], report.published_indices
    assert_equal 1, report.partial_index
    assert_kind_of FlakyPartnerTarget::DeliveryAborted, interruption.delivery_error
  end

  def test_flush_per_record_can_be_disabled
    output = File.join(@tmpdir, "no-flush.csv")
    report = CSV.publish_restricted(StringIO.new(FIXTURE_CSV),
                                    output,
                                    columns: %w[ticket_id],
                                    flush_after_record: false)
    assert_predicate report, :completed?
    assert_equal 4, CSV.read(output, headers: true).size
  end

  def test_internal_full_export_still_returns_all_original_fields
    internal_output = File.join(@tmpdir, "internal.csv")
    table = CSV.read(StringIO.new(FIXTURE_CSV), headers: true)
    File.write(internal_output, table.to_csv)

    internal = CSV.read(internal_output, headers: true)
    assert_equal ALL_HEADERS, internal.headers
    ALL_HEADERS.each do |column|
      assert_equal fixture_rows[0][column], internal[0][column],
                   "internal export must retain #{column}"
    end
    assert_includes internal[1]["internal_note"], "保密"
    assert_includes internal[0]["customer_note"], "\n"

    # The restricted outbound path is additive: the ordinary CSV pipeline is
    # untouched and still exposes every original field.
    assert_equal ALL_HEADERS, CSV.parse_line(FIXTURE_CSV).map(&:to_s)
  end
end
