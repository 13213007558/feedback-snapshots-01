#!/usr/bin/env ruby
# Self-contained: does not use test_helper because SimpleCov may be absent.

require 'minitest/autorun'
require 'stringio'

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require 'bindata'

describe BinData::Array, "read status" do
  def array_with(condition)
    BinData::Array.new(type: :int16be, read_until: condition)
  end

  it "reports :complete when the sentinel is reached" do
    obj = array_with(-> { element == 5 })
    obj.read "\x00\x01\x00\x05\x00\x06"

    _(obj.read_status).must_equal :complete
    _(obj.complete_list?).must_equal true
    _(obj.snapshot).must_equal [1, 5]
  end

  it "reports :eof for a clean end of stream" do
    obj = BinData::Array.new(type: :int16be, read_until: :eof)
    obj.read "\x00\x01\x00\x02"

    _(obj.read_status).must_equal :eof
    _(obj.complete_list?).must_equal true
    _(obj.snapshot).must_equal [1, 2]
  end

  it "reports :truncated when the trailing element is cut short" do
    obj = BinData::Array.new(type: :int16be, read_until: :eof)
    obj.read "\x00\x01\x00\x02\x03"

    _(obj.read_status).must_equal :truncated
    _(obj.complete_list?).must_equal false
    _(obj.snapshot).must_equal [1, 2]
  end

  it "reports :truncated when the sentinel is never reached" do
    obj = array_with(-> { element == 5 })

    _ { obj.read "\x00\x01\x00\x02" }.must_raise EOFError

    _(obj.read_status).must_equal :truncated
    _(obj.complete_list?).must_equal false
    _(obj.snapshot).must_equal [1, 2]
  end

  it "reports :complete for a fully read :initial_length array" do
    obj = BinData::Array.new(type: :int8, initial_length: 2)

    _(obj.read_status).must_be_nil

    obj.read "\x01\x02"
    _(obj.read_status).must_equal :complete
    _(obj.complete_list?).must_equal true
  end

  it "reports :truncated for a short :initial_length array" do
    obj = BinData::Array.new(type: :int16be, initial_length: 2)

    _ { obj.read "\x00\x01\x02" }.must_raise IOError

    _(obj.read_status).must_be_nil
    _(obj.complete_list?).must_equal false
  end

  it "resets the status on each read" do
    obj = BinData::Array.new(type: :int16be, read_until: :eof)
    obj.read "\x00\x01\x00\x02\x03"
    _(obj.read_status).must_equal :truncated

    obj.read "\x00\x01\x00\x02"
    _(obj.read_status).must_equal :eof
  end

  it "distinguishes an empty list from a truncated one" do
    obj = BinData::Array.new(type: :int16be, read_until: :eof)
    obj.read ""

    _(obj.read_status).must_equal :eof
    _(obj.complete_list?).must_equal true
    _(obj.snapshot).must_equal []
  end
end
