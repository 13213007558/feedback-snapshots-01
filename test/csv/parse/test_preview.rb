# -*- coding: utf-8 -*-
# frozen_string_literal: true

require "tmpdir"

require_relative "../helper"

class TestCSVParsePreview < Test::Unit::TestCase
  # IO that hands out data in fixed-size segments and counts real gets calls.
  class SegmentedInput
    attr_reader :calls

    def initialize(data, segment_size)
      @data = data.b
      @segment_size = segment_size
      @position = 0
      @calls = 0
    end

    def gets(separator = nil, limit = nil)
      @calls += 1
      return nil if @position >= @data.bytesize

      size = [@segment_size, @data.bytesize - @position].min
      size = [size, limit].min if limit
      chunk = @data.byteslice(@position, size)
      @position += size
      chunk
    end

    def eof?
      @position >= @data.bytesize
    end
  end

  FIXTURE = "id,name\n1,alpha\n2,\"two\nlines\"\n3,gamma\n".freeze

  def test_preview_delivers_logical_records
    with_source(FIXTURE) do |source|
      result = CSV.preview(source)
      assert_equal([
                     ["id", "name"],
                     ["1", "alpha"],
                     ["2", "two\nlines"],
                     ["3", "gamma"],
                   ],
                   result.to_a)
      assert_equal(true, result.complete?)
      assert_equal(FIXTURE.bytesize, result.read_bytes)
    end
  end

  def test_preview_budget_stops_between_records
    with_source(FIXTURE) do |source|
      error = assert_raise(CSV::PreviewLimitError) do
        CSV.preview(source, max_read_bytes: 20)
      end
      assert_equal([["id", "name"], ["1", "alpha"]], error.result.to_a)
      assert_equal(20, error.result.read_bytes)
      assert_equal(false, error.result.complete?)
      assert_equal(true, error.result.limited_out?)
    end
  end

  def test_preview_never_delivers_open_multiline_record
    with_source(FIXTURE) do |source|
      error = assert_raise(CSV::PreviewLimitError) do
        CSV.preview(source, max_read_bytes: 30)
      end
      assert_equal([["id", "name"], ["1", "alpha"]], error.result.to_a)
      assert_equal(false, error.result.complete?)
    end
  end

  def test_preview_field_error_is_not_a_preview_limit
    error = assert_raise(CSV::MalformedCSVError) do
      CSV.preview(FIXTURE, max_field_size: 8)
    end
    assert_equal("Field size exceeded: 9 > 8 in line 3.", error.message)
    assert_false(error.is_a?(CSV::PreviewLimitError))
  end

  def test_preview_field_quota_after_multiline_record_is_complete
    # The field quota fires on the multi-line record once it is complete.
    assert_raise(CSV::MalformedCSVError) do
      CSV.preview(FIXTURE, max_field_size: 8)
    end
    assert_raise(CSV::MalformedCSVError) do
      CSV.preview(StringIO.new(FIXTURE), max_field_size: 8)
    end

    # A generous field quota does not hide the read quota.
    assert_preview_limit(FIXTURE,
                         expected_rows: [["id", "name"], ["1", "alpha"]],
                         max_read_bytes: 20,
                         max_field_size: 100)
    assert_preview_limit(StringIO.new(FIXTURE),
                         expected_rows: [["id", "name"], ["1", "alpha"]],
                         max_read_bytes: 20,
                         max_field_size: 100)
  end

  def test_preview_uses_same_criterion_for_file_and_chunks
    expected = [["id", "name"], ["1", "alpha"]]

    with_source(FIXTURE) do |source|
      error = assert_raise(CSV::PreviewLimitError) do
        CSV.preview(source, max_read_bytes: 20)
      end
      assert_equal(expected, error.result.to_a)
      assert_equal(20, error.result.read_bytes)
    end

    Dir.mktmpdir do |dir|
      path = File.join(dir, "preview.csv")
      File.write(path, FIXTURE)
      File.open(path) do |file|
        error = assert_raise(CSV::PreviewLimitError) do
          CSV.preview(file, max_read_bytes: 20)
        end
        assert_equal(expected, error.result.to_a)
        assert_equal(20, error.result.read_bytes)
      end
    end

    segmented = SegmentedInput.new(FIXTURE, 7)
    error = assert_raise(CSV::PreviewLimitError) do
      CSV.preview(segmented, max_read_bytes: 20)
    end
    assert_equal(expected, error.result.to_a)
    # The real get calls must add up to more than the delivered record bytes.
    assert_operator(segmented.calls, :>, error.result.rows.size)
    assert_equal(20, error.result.read_bytes)
  end

  def test_preview_second_call_has_fresh_budget
    first = nil
    begin
      CSV.preview(FIXTURE, max_read_bytes: 20)
    rescue CSV::PreviewLimitError => error
      first = error.result
    end
    assert_not_nil(first)
    assert_equal(20, first.read_bytes)

    begin
      CSV.preview(FIXTURE, max_read_bytes: 20)
    rescue CSV::PreviewLimitError => error
      assert_equal(20, error.result.read_bytes)
      assert_equal([["id", "name"], ["1", "alpha"]], error.result.to_a)
    end

    full = CSV.preview("a,b\nc,d\n", max_read_bytes: 8)
    assert_equal([["a", "b"], ["c", "d"]], full.to_a)
    assert_equal(true, full.complete?)
  end

  def test_preview_string_without_newline_is_content
    result = CSV.preview("a,b")
    assert_equal([["a", "b"]], result.to_a)
    assert_equal(true, result.complete?)
  end

  def test_preview_path_is_opened_and_closed
    Dir.mktmpdir do |dir|
      path = File.join(dir, "single.csv")
      File.write(path, "a,b")
      result = CSV.preview(path)
      assert_equal([["a", "b"]], result.to_a)
    end
  end

  def test_budgeted_csv_rewind_resets_allowance
    csv = CSV.new(StringIO.new(FIXTURE), max_read_bytes: 20, row_sep: "\n")
    assert_equal(["id", "name"], csv.shift)
    assert_equal(["1", "alpha"], csv.shift)
    csv.rewind
    assert_equal(["id", "name"], csv.shift)
    assert_equal(["1", "alpha"], csv.shift)
  end

  def test_preview_unknown_option_rejected
    assert_raise(ArgumentError) do
      CSV.preview(FIXTURE, max_read_bytes: -1)
    end
  end

  private

  def assert_preview_limit(source, expected_rows:, **options)
    error = assert_raise(CSV::PreviewLimitError) do
      CSV.preview(source, **options)
    end
    assert_equal(expected_rows, error.result.to_a)
    assert_equal(options[:max_read_bytes], error.result.read_bytes)
  end

  def with_source(data)
    yield data
    yield StringIO.new(data).tap(&:rewind)
  end
end
