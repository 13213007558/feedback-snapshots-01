# frozen_string_literal: false

require_relative "../helper"

class TestCSVWriteReceipt < Test::Unit::TestCase
  extend DifferentOFS

  # An in-memory output that can never be rewound or read back by position.
  # A finite +capacity+ makes it accept only the leading bytes of a chunk and
  # then fail, which models a stream that received part of a record.
  class NonRewindableMemoryOutput
    def initialize(capacity = nil)
      @buffer = +"".b
      @capacity = capacity
    end

    def <<(chunk)
      chunk = chunk.to_s
      if @capacity
        available = @capacity - @buffer.bytesize
        if chunk.bytesize > available
          @buffer << chunk.byteslice(0, available) if available > 0
          raise IOError, "output capacity reached"
        end
      end
      @buffer << chunk
      self
    end

    def written
      @buffer.dup
    end
  end

  # How many complete data records a streaming receiver can confirm from the
  # raw bytes: only records terminated by a row separator count, so a dangling
  # trailing fragment is excluded. Newlines embedded in quoted fields are
  # ignored. The header line is structural, not a data record.
  def count_terminated_data_records(csv_text, has_header:)
    terminated = 0
    inside_quotes = false
    index = 0
    bytes = csv_text.b
    separator = "\n".b
    quote = '"'.b
    while index < bytes.bytesize
      if inside_quotes
        if bytes.byteslice(index, quote.bytesize) == quote
          if bytes.byteslice(index + quote.bytesize, quote.bytesize) == quote
            index += quote.bytesize * 2 # escaped quote
          else
            inside_quotes = false
            index += quote.bytesize
          end
        else
          index += 1
        end
      elsif bytes.byteslice(index, quote.bytesize) == quote
        inside_quotes = true
        index += quote.bytesize
      elsif bytes.byteslice(index, separator.bytesize) == separator
        terminated += 1
        index += separator.bytesize
      else
        index += 1
      end
    end
    has_header ? terminated - 1 : terminated
  end

  def test_receipt_is_opt_in
    csv = CSV.new(NonRewindableMemoryOutput.new)
    assert_nil(csv.receipt)
  end

  def test_receipt_tracks_configured_headers_and_complete_records
    output = NonRewindableMemoryOutput.new
    csv = CSV.new(output,
                  headers: %w[id note],
                  write_headers: true,
                  receipt: true)

    multiline = "first line\nsecond line"
    csv << [1, multiline]

    receipt = csv.receipt
    assert_equal(%w[id note], receipt.columns)
    assert_equal(1, receipt.complete_records)
    assert_equal(true, receipt.last_write_complete)

    # The complete, quoted multi-line field round-trips from the raw bytes.
    parsed = CSV.parse(output.written, headers: true)
    assert_equal(multiline, parsed.first["note"])
  end

  def test_partial_record_is_not_counted_and_receipt_is_stable
    output = NonRewindableMemoryOutput.new
    csv = CSV.new(output,
                  headers: %w[id note],
                  write_headers: true,
                  receipt: true)
    csv << [1, "first line\nsecond line"]

    # The next record only fits partially, so the write fails mid-record.
    # In receipt mode the failure is reported on the receipt instead of
    # aborting the call with an exception.
    output.instance_variable_set(:@capacity, output.written.bytesize + 3)
    csv << [2, "abcdefghijklmnop"]

    raw = output.written
    receipt = csv.receipt

    assert_equal(%w[id note], receipt.columns)
    assert_equal(1, receipt.complete_records)
    assert_equal(false, receipt.last_write_complete)

    # A dangling fragment without a row separator is not a confirmable record.
    assert_equal(1, count_terminated_data_records(raw, has_header: true))
    refute(raw.end_with?("\n"))

    # Re-fetching the receipt after the error must not change any count, and
    # data prepared but not fully written must never enter the totals.
    assert_equal(receipt, csv.receipt)
    before_retry = output.written
    csv << [3, "never delivered"]
    assert_equal(before_retry, output.written)
    refute(output.written.include?("never delivered"))
    assert_equal(1, csv.receipt.complete_records)
    assert_equal(false, csv.receipt.last_write_complete)
  end

  def test_first_input_row_becomes_columns_not_a_record
    output = NonRewindableMemoryOutput.new
    csv = CSV.new(output, headers: true, receipt: true)

    csv << %w[h1 h2 h3]
    csv << [10, 20, 30]

    receipt = csv.receipt
    assert_equal(%w[h1 h2 h3], receipt.columns)
    assert_equal(1, receipt.complete_records)
    assert_equal(true, receipt.last_write_complete)

    raw = output.written
    assert_equal(1, count_terminated_data_records(raw, has_header: true))
    assert_equal(%w[h1 h2 h3], CSV.parse_line(raw.each_line.first))
  end

  def test_failed_header_write_is_not_reported_as_deliverable
    output = NonRewindableMemoryOutput.new(0)
    csv = CSV.new(output,
                  headers: %w[a b c],
                  write_headers: true,
                  receipt: true)

    receipt = csv.receipt
    assert_nil(receipt.columns)
    assert_equal(0, receipt.complete_records)
    assert_equal(false, receipt.last_write_complete)
    assert_equal("", output.written)

    # Nothing the writer prepared is treated as written, even on re-fetch.
    assert_equal(receipt, csv.receipt)
  end

  def test_receipt_does_not_store_field_values
    output = NonRewindableMemoryOutput.new
    csv = CSV.new(output, headers: %w[secret], write_headers: true, receipt: true)
    csv << ["top-secret-value"]

    receipt = csv.receipt
    refute_includes(receipt.inspect, "top-secret-value")
    refute_includes(Marshal.dump(receipt), "top-secret-value")
    assert_includes(output.written, "top-secret-value")
  end

  def test_receipt_is_frozen_snapshot
    output = NonRewindableMemoryOutput.new
    csv = CSV.new(output, headers: %w[a b], write_headers: true, receipt: true)
    csv << [1, 2]

    receipt = csv.receipt
    assert_true(receipt.frozen?)
    assert_true(receipt.columns.frozen?)
    assert_true(receipt.columns.all?(&:frozen?))
    assert_raise(FrozenError) { receipt.complete_records = 9 }
  end

  def test_writer_without_receipt_still_raises_on_failure
    output = NonRewindableMemoryOutput.new(0)
    assert_raise(IOError) do
      CSV.new(output, headers: %w[a b], write_headers: true)
    end
  end
end
