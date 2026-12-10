#!/usr/bin/env ruby
# frozen_string_literal: true

# Regression coverage for variable-width signed bitfields (question 77730 / B023):
#   * every legal +/- boundary is restored exactly for fixed and dynamic widths;
#   * a genuine truncation raises and never yields a business value;
#   * bit position stays correct across byte boundaries and adjacent fields;
#   * independent records sharing one BinData::IO::Read do not inherit bit state;
#   * a failed read leaves no stale bit accumulator.
#
# Self-contained so it runs with only minitest + the bundled gem environment
# (the repository's test_helper additionally requires SimpleCov).

require 'minitest/autorun'
require 'stringio'

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'bindata'

class BitSignedRecoveryTest < Minitest::Test
  WIDTHS = [2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 15, 16, 20, 24, 31, 32, 33, 40, 48, 63, 64].freeze

  def min_value(width)
    -(1 << (width - 1))
  end

  def max_value(width)
    (1 << (width - 1)) - 1
  end

  def write_raw_bits(raw, width, endian)
    sink = StringIO.new
    io = BinData::IO::Write.new(sink)
    io.writebits(raw, width, endian)
    io.flush
    sink.string.b
  end

  def boundary_bytes(width, endian, boundary)
    raw = boundary == :min ? (1 << (width - 1)) : max_value(width)
    write_raw_bits(raw, width, endian)
  end

  def fixed_class(width, endian)
    name = endian == :big ? "Sbit#{width}" : "Sbit#{width}le"
    BinData.const_get(name)
  end

  def dynamic_class(endian)
    endian == :big ? BinData::Sbit : BinData::SbitLe
  end

  def record_class(width, endian)
    type = endian == :big ? :sbit : :sbit_le
    Class.new(BinData::Record) do
      send(type, :reading, nbits: width)
    end
  end

  def test_exact_signed_boundaries_through_every_entry_point
    WIDTHS.each do |width|
      [:big, :little].each do |endian|
        [[:min, min_value(width)], [:max, max_value(width)]].each do |kind, expected|
          bytes = boundary_bytes(width, endian, kind)

          assert_equal expected, fixed_class(width, endian).read(bytes).to_i,
                       "fixed #{endian} Sbit#{width} #{kind}"
          assert_equal expected, dynamic_class(endian).read(bytes, nbits: width).to_i,
                       "dynamic #{endian} nbits=#{width} #{kind}"

          obj = fixed_class(width, endian).new
          obj.read(bytes)
          assert_equal expected, obj.to_i, "instance #{endian} Sbit#{width} #{kind}"

          record = record_class(width, endian).read(bytes)
          assert_equal expected, record.reading, "record DSL #{endian} nbits=#{width} #{kind}"

          assigned = fixed_class(width, endian).new
          assigned.assign(expected)
          assert_equal expected, assigned.to_i, "assign #{endian} Sbit#{width} #{kind}"
          assert_equal bytes, assigned.to_binary_s, "round trip #{endian} Sbit#{width} #{kind}"
        end
      end
    end
  end

  def test_truncated_bit_values_raise_and_deliver_no_value
    [2, 4, 7, 8, 12, 13, 16, 24, 32].each do |width|
      [:big, :little].each do |endian|
        full = boundary_bytes(width, endian, :min)
        (0...full.bytesize).each do |length|
          prefix = full.byteslice(0, length)
          klass = fixed_class(width, endian)

          obj = klass.new
          assert_raises(IOError, "#{endian} Sbit#{width} prefix=#{length}") do
            obj.read(prefix)
          end
          assert obj.clear?, "#{endian} Sbit#{width} prefix=#{length} retained a value after failure"

          assert_raises(IOError, "#{endian} dynamic Sbit nbits=#{width} prefix=#{length}") do
            dynamic_class(endian).read(prefix, nbits: width)
          end
        end
      end
    end
  end

  def test_failed_bit_read_clears_accumulator_on_shared_reader
    reader = BinData::IO::Read.new("\x80".b)
    assert_raises(EOFError) { reader.readbits(12, :big) }
    assert_equal 0, reader.instance_variable_get(:@rnbits)
    assert_equal 0, reader.instance_variable_get(:@rval)
  end

  def test_shared_reader_between_independent_records_matches_fresh_reads
    specs = []
    [4, 8, 12, 13, 16, 24].each do |width|
      [:big, :little].each do |endian|
        [min_value(width), -1, 0, 1, max_value(width), min_value(width) + 1, -(1 << (width - 2))]
          .each { |value| specs << [width, endian, value] }
      end
    end

    blob = String.new(encoding: Encoding::BINARY)
    sizes = []
    specs.each do |width, endian, value|
      record = record_class(width, endian).new(reading: value)
      bytes = record.to_binary_s
      expected_size = (width + 7) / 8
      assert_equal expected_size, bytes.bytesize, "padded record size w=#{width} #{endian}"
      sizes << bytes.bytesize
      blob << bytes
    end

    fresh_results = specs.each_with_index.map do |(width, endian, value), index|
      offset = sizes[0...index].sum
      slice = blob.byteslice(offset, sizes[index])
      record_class(width, endian).read(slice).reading
    end
    specs.each_with_index { |spec, i| assert_equal spec[2], fresh_results[i], "fresh slice #{i}" }

    reader = BinData::IO::Read.new(blob)
    position = 0
    specs.each_with_index do |(width, endian, value), index|
      record = record_class(width, endian).read(reader)
      assert_equal value, record.reading,
                   "shared reader record #{index} w=#{width} #{endian} (want #{value})"
      position += sizes[index]
      assert_equal position, reader.instance_variable_get(:@io).offset,
                   "byte position after record #{index}"
    end
  end

  def test_cross_byte_bitfield_adjacent_to_successor_byte_field
    record_class = Class.new(BinData::Record) do
      endian :big
      bit4 :kind
      sbit12 :reading
      uint8 :report
    end

    bytes = [0b1111_1000, 0b0000_0000, 0x5A].pack('C3')
    record = record_class.read(bytes)

    assert_equal 0xF, record.kind
    assert_equal(-2048, record.reading)
    assert_equal 0x5A, record.report
    assert_equal 2, record.report.rel_offset
    assert_equal bytes, record.to_binary_s
  end

  def test_cross_byte_little_endian_layout_round_trips
    record_class = Class.new(BinData::Record) do
      endian :little
      bit4le :kind
      sbit12le :reading
      uint8le :report
    end

    original = record_class.new(kind: 0xC, reading: -2048, report: 0xA5)
    bytes = original.to_binary_s
    record = record_class.read(bytes)

    assert_equal 0xC, record.kind
    assert_equal(-2048, record.reading)
    assert_equal 0xA5, record.report
    assert_equal bytes, record.to_binary_s
  end

  def test_independent_sample_after_failure_reads_without_old_state
    width = 12
    good = boundary_bytes(width, :big, :min)
    truncated = good.byteslice(0, 1)

    record = record_class(width, :big).new
    assert_raises(IOError) { record.read(truncated) }
    record.read(good)
    assert_equal min_value(width), record.reading

    assert_raises(IOError) { record_class(width, :big).read(truncated) }
    assert_equal min_value(width), record_class(width, :big).read(good).reading
  end

  def test_chunked_underlying_io_gives_same_result
    data = [0xF8, 0x00, 0x5A].pack('C3')
    record_class = Class.new(BinData::Record) do
      endian :big
      bit4 :kind
      sbit12 :reading
      uint8 :report
    end

    [1, 2, 3, 5].each do |chunk_size|
      record = record_class.read(ChunkedIO.new(data, chunk_size))
      assert_equal [0xF, -2048, 0x5A], [record.kind, record.reading, record.report],
                   "chunk size #{chunk_size}"
    end
  end

  class ChunkedIO
    def initialize(data, chunk_size)
      @data = data.dup.force_encoding(Encoding::BINARY)
      @pos = 0
      @chunk_size = chunk_size
    end

    def read(length = nil)
      return nil if @pos >= @data.bytesize

      if length.nil?
        rest = @data.byteslice(@pos..)
        @pos = @data.bytesize
        return rest
      end

      output = String.new(encoding: Encoding::BINARY)
      while output.bytesize < length && @pos < @data.bytesize
        take = [length - output.bytesize, @chunk_size].min
        output << @data.byteslice(@pos, take)
        @pos += take
      end
      output
    end

    def pos
      @pos
    end

    def seek(offset, whence = IO::SEEK_SET)
      @pos = offset if whence == IO::SEEK_SET
    end
  end
end
