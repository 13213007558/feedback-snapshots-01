#!/usr/bin/env ruby
# Self-contained: does not use test_helper because SimpleCov may be absent.

require 'minitest/autorun'
require 'stringio'

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift File.expand_path("../examples", __dir__)

require 'bindata'
require 'device_archive/records'
require 'device_archive/ingestor'

module DeviceArchive
  module FrameBuilder
    module_function

    def payload(value)
      bin = String.new(encoding: Encoding::BINARY)
      bin << [value.bytesize].pack("v")
      bin << value.b
      bin
    end

    def frame(version, device_id, body)
      hdr = FrameHeader.new
      hdr.version = version
      hdr.device_id = device_id
      hdr.payload_length = body.bytesize
      hdr.to_binary_s + body.b
    end

    def record(version, device_id, value)
      frame(version, device_id, payload(value))
    end

    # A frame whose payload claims a value longer than the bytes it carries.
    def truncated_record(version, device_id, declared_len, available = "")
      body = [declared_len].pack("v") + available.b
      frame(version, device_id, body)
    end

    # A raw header followed by fewer payload bytes than the header declares.
    def cut_frame(version, device_id, declared_len)
      hdr = FrameHeader.new
      hdr.version = version
      hdr.device_id = device_id
      hdr.payload_length = declared_len
      hdr.to_binary_s
    end
  end

  class DeviceArchiveTest < Minitest::Test
    include FrameBuilder

    def setup
      @ingestor = Ingestor.new
    end

    def ingest_bytes(io_or_string)
      @ingestor.process(io_or_string)
    end

    def test_header_is_fixed_seven_bytes
      assert_equal 7, HEADER_SIZE
      assert_equal 7, FrameHeader.new.num_bytes
    end

    def test_record_round_trips_through_bindata
      bytes = record(MODERN_VERSION, 42, "alpha")
      header = FrameHeader.read(bytes)
      body = ArchivePayload.read(bytes.byteslice(HEADER_SIZE, header.payload_length))

      assert_equal MODERN_VERSION, header.version
      assert_equal 42, header.device_id
      assert_equal "alpha", body.business_value
      assert_equal 5, body.value_length
    end

    def test_legacy_empty_value_is_distinct_and_indexed
      outcomes = ingest_bytes(record(LEGACY_VERSION, 1, ""))

      assert_equal :empty, outcomes.first.status
      assert_includes @ingestor.index, 1
      assert_equal "", @ingestor.index[1]
      assert_empty @ingestor.alarms
    end

    def test_modern_real_value_is_indexed
      outcomes = ingest_bytes(record(MODERN_VERSION, 2, "real"))

      assert_equal :value, outcomes.first.status
      assert_equal "real", @ingestor.index[2]
      assert_empty @ingestor.alarms
    end

    def test_modern_missing_field_alarm_does_not_steal_next_value
      stream = record(MODERN_VERSION, 10, "") +        # missing required field
               record(MODERN_VERSION, 11, "mine")      # healthy neighbour

      outcomes = ingest_bytes(stream)

      assert_equal [:missing, :value], outcomes.map(&:status)

      missing = outcomes.first
      assert_nil missing.value
      refute_includes @ingestor.index, 10
      assert_equal "mine", @ingestor.index[11]

      alarm = @ingestor.alarms.first
      assert_equal :missing, alarm[:status]
      assert_equal 10, alarm[:device_id]
    end

    def test_truncated_payload_does_not_borrow_next_record_bytes
      stream = truncated_record(MODERN_VERSION, 20, 9, "ab") + # says 9, has 2
               record(MODERN_VERSION, 21, "next")

      outcomes = ingest_bytes(stream)

      assert_equal [:truncated, :value], outcomes.map(&:status)
      refute_includes @ingestor.index, 20
      assert_equal "next", @ingestor.index[21]
      assert_equal :truncated, @ingestor.alarms.first[:status]
    end

    def test_frame_cut_before_payload_end_is_truncated
      # The stream physically ends with the 4 declared payload bytes missing.
      stream = cut_frame(MODERN_VERSION, 30, 4)

      assert_equal [], ingest_bytes(stream)
      tail = @ingestor.finish

      assert_equal [:truncated], tail.map(&:status)
      assert_equal 30, tail.first.device_id
      refute_includes @ingestor.index, 30
    end

    def test_cut_frame_buffers_until_its_bytes_arrive
      # A retained partial frame is completed deterministically by the next
      # chunk: its classification must not depend on where the split fell.
      full = record(MODERN_VERSION, 32, "abc")

      one_shot = Ingestor.new.process(full)
      split = Ingestor.new
      split.process(full.byteslice(0, HEADER_SIZE))
      outcomes = split.process(full.byteslice(HEADER_SIZE, full.bytesize - HEADER_SIZE))

      assert_equal one_shot.map(&:status), outcomes.map(&:status)
      assert_equal "abc", split.index[32]
    end

    def test_unknown_version_is_rejected
      outcomes = ingest_bytes(frame(9, 40, payload("x")))

      assert_equal :bad_version, outcomes.first.status
      refute_includes @ingestor.index, 40
      assert_equal :bad_version, @ingestor.alarms.first[:status]
    end

    def test_bad_record_does_not_modify_published_index
      ingest_bytes(record(LEGACY_VERSION, 50, "kept"))
      snapshot = @ingestor.index
      refute_nil snapshot[50]

      ingest_bytes(record(MODERN_VERSION, 50, ""))   # bad update for same id
      ingest_bytes(truncated_record(MODERN_VERSION, 50, 3, "z"))

      assert_equal "kept", @ingestor.index[50]
      assert_equal "kept", snapshot[50]
    end

    def test_three_value_shapes_are_each_distinguishable
      stream = record(LEGACY_VERSION, 1, "") +
               record(MODERN_VERSION, 2, "data") +
               truncated_record(MODERN_VERSION, 3, 4, "xy")

      statuses = ingest_bytes(stream).map(&:status)
      assert_equal [:empty, :value, :truncated], statuses
    end

    def test_chunk_boundaries_do_not_change_classification
      stream = record(LEGACY_VERSION, 1, "") +
               record(MODERN_VERSION, 2, "alpha") +
               truncated_record(MODERN_VERSION, 3, 6, "ab") +
               record(LEGACY_VERSION, 4, "beta")

      reference = Ingestor.new.process(stream).map(&:status)

      (1...stream.bytesize).each do |cut|
        ingestor = Ingestor.new
        got = []
        got.concat(ingestor.process(stream.byteslice(0, cut)))
        got.concat(ingestor.process(stream.byteslice(cut, stream.bytesize - cut)))
        got.concat(ingestor.finish)

        assert_equal reference, got.map(&:status), "differed at cut=#{cut}"
        assert_equal({ 1 => "", 2 => "alpha", 4 => "beta" }, ingestor.index)
      end
    end

    def test_many_random_chunkings_are_deterministic
      stream = Array.new(20) { |i| record(MODERN_VERSION, i, "v#{i}") }.join
      reference = Ingestor.new.process(stream).map(&:status)

      rng = Random.new(1234)
      50.times do
        ingestor = Ingestor.new
        got = []
        offset = 0
        while offset < stream.bytesize
          step = rng.rand(1..9)
          got.concat(ingestor.process(stream.byteslice(offset, step)))
          offset += step
        end
        got.concat(ingestor.finish)

        assert_equal reference, got.map(&:status)
        assert_equal 20, ingestor.index.size
      end
    end

    def test_thousand_healthy_records_under_three_seconds
      stream = Array.new(1000) { |i| record(MODERN_VERSION, 10_000 + i, "id#{i}") }.join
      ingestor = Ingestor.new

      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      outcomes = ingestor.process(stream)
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - elapsed

      assert_equal 1000, outcomes.size
      assert_equal 1000, ingestor.index.size
      assert_equal "id999", ingestor.index[10_999]
      assert(elapsed < 3.0, "took #{elapsed}s")
    end
  end
end
