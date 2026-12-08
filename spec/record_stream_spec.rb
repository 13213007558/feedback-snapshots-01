# frozen_string_literal: true

require "msgpack/record_stream"
require_relative "support/record_stream_fakes"
require "open3"

RSpec.describe MessagePack::RecordStream do
  RS = MessagePack::RecordStream
  Fakes = RecordStreamFakes

  def roundtrip_objects(records, io)
    writer = RS::Writer.new(io, write_chunk_size: 4096)
    receipts = records.map { |record| writer.write_record(record) }
    [writer, receipts]
  end

  def deep_equal?(actual, expected)
    if actual.is_a?(Hash) && expected.is_a?(Hash)
      actual.keys.size == expected.keys.size &&
        expected.all? { |key, value| deep_equal?(actual[key], value) }
    elsif actual.is_a?(Array) && expected.is_a?(Array)
      actual.size == expected.size && actual.each_with_index.all? { |item, i| deep_equal?(item, expected[i]) }
    elsif actual.is_a?(String) && expected.is_a?(String)
      actual.b == expected.b
    else
      actual == expected
    end
  end

  describe "framed round trip and positions" do
    it "delivers mixed records through the real unpacker with exact byte positions" do
      io = StringIO.new(String.new.b)
      records = [
        { "seq" => 1, "body" => "hello" },
        { "seq" => 2, "items" => [1, 2, { "nested" => true }] },
        { "seq" => 3, "data" => ("Z" * 50_000).b },
      ]
      writer, receipts = roundtrip_objects(records, io)

      reader = RS::Reader.new(StringIO.new(io.string))
      delivered = reader.to_a

      expect(delivered.size).to eq(3)
      delivered.each_with_index do |record, index|
        receipt = receipts[index]
        expect(record.sequence).to eq(index + 1)
        expect(deep_equal?(record.object, records[index])).to be(true)
        expect(record.offset).to eq(receipt.start_offset)
        expect(record.end_offset).to eq(receipt.end_offset)
        expect(record.payload_bytes).to eq(receipt.payload_bytes)
        expect(record.crc_valid).to be(true)
      end
      expect(reader.consumed_offset).to eq(writer.committed_offset)
      expect(writer.last_complete_offset).to eq(writer.committed_offset)
    end

    it "raises TruncatedFrameError with exact offsets on a partial tail" do
      io = StringIO.new(String.new.b)
      writer = RS::Writer.new(io)
      writer.write_record({ "seq" => 1, "body" => "complete" })
      boundary = writer.committed_offset
      io.write([RS::MAGIC, RS::VERSION, 0, 2, 1_000_000].pack("a4CCQ>Q>"))
      io.write(("Q" * 123).b)

      reader = RS::Reader.new(StringIO.new(io.string))
      first = reader.next_record
      expect(first.sequence).to eq(1)
      expect { reader.next_record }.to raise_error(RS::TruncatedFrameError) do |error|
        expect(error.frame_offset).to eq(boundary)
        expect(error.sequence).to eq(2)
        expect(error.phase).to eq(:payload)
        expect(error.available_bytes).to eq(123)
      end
    end

    it "raises TruncatedFrameError for a partial header tail" do
      partial = (RS::MAGIC + [RS::VERSION, RS::FLAGS].pack("CC") + "abc").b
      expect { RS::Reader.new(StringIO.new(partial)).next_record }.to raise_error(RS::TruncatedFrameError) do |error|
        expect(error.phase).to eq(:header)
        expect(error.available_bytes).to eq(9)
      end
      expect(RS::Reader.new(StringIO.new("".b)).next_record).to be_nil
    end

    it "raises BadMagicError for a corrupted header" do
      io = StringIO.new(("NOPE" + "\x01\x00" + [1, 10].pack("QQ>")).b)
      expect { RS::Reader.new(io).next_record }.to raise_error(RS::BadMagicError)
    end

    it "raises ChecksumError when a payload byte is flipped" do
      io = StringIO.new(String.new.b)
      writer = RS::Writer.new(io)
      writer.write_record({ "seq" => 1, "data" => "abcdefgh" })
      bytes = io.string.dup
      bytes[30] = (bytes[30].ord ^ 0xff).chr
      expect { RS::Reader.new(StringIO.new(bytes)).to_a }.to raise_error(RS::ChecksumError)
    end
  end

  describe "finite-capacity IO double" do
    it "handles object-internal short writes for a large record" do
      io = Fakes::CapacityIO.new(chunk_cap: 37)
      writer = RS::Writer.new(io, write_chunk_size: 4096)
      records = [
        { "seq" => 1, "body" => "small" },
        { "seq" => 2, "data" => Fakes.deterministic_payload(300_000, 0x41) },
        { "seq" => 3, "items" => [1, 2, 3] },
      ]
      receipts = records.map { |record| writer.write_record(record) }

      expect(io.write_sizes.max).to be <= 37
      expect(io.write_calls).to be > 1000
      expect(io.accepted_bytes).to eq(writer.committed_offset)

      delivered = RS::Reader.new(io.reader_source).to_a
      expect(delivered.map(&:sequence)).to eq([1, 2, 3])
      delivered.each_with_index do |record, index|
        expect(deep_equal?(record.object, records[index])).to be(true)
        expect(record.offset).to eq(receipts[index].start_offset)
        expect(record.end_offset).to eq(receipts[index].end_offset)
      end
    end

    it "reconciles positions after a delayed late peer consumption" do
      io = Fakes::CapacityIO.new(chunk_cap: 4096, write_delay: 0.0005)
      writer = RS::Writer.new(io, write_chunk_size: 8192)
      records = (1..6).map { |i| { "seq" => i, "data" => Fakes.deterministic_payload(40_000 + i * 1000, 0x50) } }
      receipts = records.map { |record| writer.write_record(record) }

      source = Fakes::LaggingByteSource.new(io.received, chunk_size: 1024, delay: 0.001)
      probe = Fakes::ReaderProbe.new(source).start.join(30)

      expect(probe.error).to be_nil
      expect(source.reads).to be > 100
      delivered = probe.records_snapshot
      expect(delivered.size).to eq(6)
      delivered.each_with_index do |record, index|
        expect(deep_equal?(record.object, records[index])).to be(true)
        expect(record.end_offset).to eq(receipts[index].end_offset)
      end
      expect(probe.reader.consumed_offset).to eq(writer.committed_offset)
    end

    it "fences on permanent write failure, reports the tail, and recovers by resending" do
      io = Fakes::CapacityIO.new(chunk_cap: 4096, fail_after_bytes: 100_000)
      session = RS::Session.new(io, write_chunk_size: 16_384)
      prefix = [
        { "seq" => 1, "body" => "one" },
        { "seq" => 2, "body" => ("x" * 20_000).b },
        { "seq" => 3, "body" => "three" },
        { "seq" => 4, "items" => [1, 2, 3] },
      ]
      prefix_receipts = prefix.map { |record| session.write_record(record) }
      boundary = session.committed_offset
      failed = { "seq" => 5, "data" => Fakes.deterministic_payload(800_000, 0x45) }

      error = nil
      expect { session.write_record(failed) }.to raise_error(RS::WriteError) { |e| error = e }
      expect(error.failure.sequence).to eq(5)
      expect(error.failure.cause).to be_a(Errno::EIO)
      expect(error.cause).to be_a(Errno::EIO)
      expect(session.broken?).to be(true)
      expect(error.failure.frame_start_offset).to eq(boundary)
      expect(io.received.bytesize).to eq(boundary + error.failure.frame_bytes_accepted)
      expect(error.failure.frame_bytes_accepted).to be > 0

      calls = io.write_calls
      bytes = io.received.bytesize
      expect { session.write_record({ "seq" => 6, "body" => "blocked" }) }.to raise_error(RS::BrokenStreamError)
      expect(io.write_calls).to eq(calls)
      expect(io.received.bytesize).to eq(bytes)

      probe = Fakes::ReaderProbe.new(io.reader_source).start.join(30)
      expect(probe.error).to be_a(RS::TruncatedFrameError)
      trunc = probe.error
      expect(trunc.frame_offset).to eq(boundary)
      expect(trunc.sequence).to eq(5)
      expect(trunc.phase).to eq(:payload)
      expect(probe.records_snapshot.size).to eq(4)
      probe.records_snapshot.each_with_index do |record, index|
        expect(deep_equal?(record.object, prefix[index])).to be(true)
        expect(record.end_offset).to eq(prefix_receipts[index].end_offset)
      end
      expect(probe.reader.consumed_offset).to eq(boundary + RS::HEADER_SIZE)

      retry_io = Fakes::CapacityIO.new(chunk_cap: 2048)
      session.reconnect(retry_io)
      expect(session.writer.next_sequence).to eq(5)
      suffix = [failed, { "seq" => 6, "body" => "retry-six" }, { "seq" => 7, "body" => "retry-seven" }]
      suffix_receipts = suffix.map { |record| session.write_record(record) }

      retried = RS::Reader.new(retry_io.reader_source).to_a
      expect(retried.map(&:sequence)).to eq([5, 6, 7])
      retried.each_with_index do |record, index|
        expect(deep_equal?(record.object, suffix[index])).to be(true)
        expect(record.offset).to eq(suffix_receipts[index].start_offset)
        expect(record.end_offset).to eq(suffix_receipts[index].end_offset)
      end

      reconstructed = probe.records_snapshot.map(&:object) + retried.map(&:object)
      expected_all = prefix + suffix
      expect(reconstructed.size).to eq(7)
      expect(reconstructed.each_with_index.all? { |obj, i| deep_equal?(obj, expected_all[i]) }).to be(true)
    end
  end

  describe "real IO.pipe" do
    it "streams many records through short writes and a slow peer with exact positions" do
      read_end, write_end = IO.pipe
      write_io = Fakes::ShortWriteWriteWrapper.new(write_end, max_write: 2048)
      read_io = Fakes::SlowReadWrapper.new(read_end, chunk_size: 8192, delay: 0.001)
      probe = Fakes::ReaderProbe.new(read_io).start

      records = (1..24).map do |i|
        if (i % 6).zero?
          { "seq" => i, "data" => Fakes.deterministic_payload(120_000, 0x60) }
        elsif (i % 2).zero?
          { "seq" => i, "blob" => Fakes.deterministic_payload(8_192, 0x70) }
        else
          { "seq" => i, "body" => "record-#{i}" }
        end
      end
      writer = RS::Writer.new(write_io, write_chunk_size: 32_768)
      receipts = records.map { |record| writer.write_record(record) }
      write_io.close
      probe.join(60)

      expect(probe.error).to be_nil
      delivered = probe.records_snapshot
      expect(delivered.size).to eq(records.size)
      expect(write_io.calls).to be > 50
      expect(write_io.accepted_bytes).to eq(writer.committed_offset)
      expect(read_io.reads).to be > 40
      delivered.each_with_index do |record, index|
        expect(record.sequence).to eq(records[index]["seq"])
        expect(deep_equal?(record.object, records[index])).to be(true)
        expect(record.offset).to eq(receipts[index].start_offset)
        expect(record.end_offset).to eq(receipts[index].end_offset)
      end
      expect(probe.reader.consumed_offset).to eq(writer.committed_offset)
    end

    it "reports an incomplete tail at EOF without losing prior objects" do
      read_end, write_end = IO.pipe
      probe = Fakes::ReaderProbe.new(read_end).start
      writer = RS::Writer.new(write_end, write_chunk_size: 4096)
      good1 = { "seq" => 1, "body" => "before-tail" }
      good2 = { "seq" => 2, "data" => Fakes.deterministic_payload(65_536, 0x43) }
      writer.write_record(good1)
      writer.write_record(good2)
      boundary = writer.committed_offset

      write_end.write([RS::MAGIC, RS::VERSION, 0, 3, 1_000_000].pack("a4CCQ>Q>"))
      write_end.write(("T" * 1000).b)
      write_end.close
      probe.join(30)

      expect(probe.error).to be_a(RS::TruncatedFrameError)
      expect(probe.error.frame_offset).to eq(boundary)
      expect(probe.error.sequence).to eq(3)
      expect(probe.error.available_bytes).to eq(1000)
      expect(probe.records_snapshot.size).to eq(2)
      expect(deep_equal?(probe.records_snapshot[0].object, good1)).to be(true)
      expect(deep_equal?(probe.records_snapshot[1].object, good2)).to be(true)
    end

    it "handles real EPIPE as a permanent failure and resumes on a fresh pipe" do
      read_end, write_end = IO.pipe
      status = Queue.new
      Thread.new do
        reader = RS::Reader.new(read_end)
        collected = 3.times.map { reader.next_record }
        read_end.close
        status << collected
      end

      session = RS::Session.new(write_end, write_chunk_size: 16_384)
      prefix = [
        { "seq" => 1, "body" => ("one-" * 20).b },
        { "seq" => 2, "body" => ("two-" * 20).b },
        { "seq" => 3, "body" => ("three-" * 20).b },
      ]
      prefix.each { |record| session.write_record(record) }
      prefix_delivered = status.pop(timeout: 30)
      expect(prefix_delivered.size).to eq(3)

      big = { "seq" => 4, "data" => Fakes.deterministic_payload(2 * 1024 * 1024, 0x44) }
      error = nil
      expect { session.write_record(big) }.to raise_error(RS::WriteError) { |e| error = e }
      expect(error.failure.cause).to be_a(Errno::EPIPE)
      expect(session.broken?).to be(true)
      write_end.close rescue nil

      retry_read, retry_write = IO.pipe
      probe = Fakes::ReaderProbe.new(retry_read).start
      session.reconnect(retry_write)
      suffix = [big, { "seq" => 5, "body" => "five" }, { "seq" => 6, "body" => "six" }]
      suffix.each { |record| session.write_record(record) }
      retry_write.close
      probe.join(30)

      expect(probe.error).to be_nil
      retried = probe.records_snapshot
      expect(retried.map(&:sequence)).to eq([4, 5, 6])
      expect(deep_equal?(retried[0].object, big)).to be(true)
      combined = prefix_delivered.map(&:object) + retried.map(&:object)
      expected_all = prefix + suffix
      expect(combined.size).to eq(6)
      expect(combined.each_with_index.all? { |obj, i| deep_equal?(obj, expected_all[i]) }).to be(true)
    end
  end

  describe "32 MiB memory budget" do
    it "keeps peak extra RSS below 12 MiB while streaming 32 MiB" do
      driver = File.expand_path("../scripts/measure_memory_rss.py", __dir__)
      next unless File.executable?(driver) || File.exist?(driver)
      output, status = Open3.capture2("python3", driver)
      json_line = output.lines.find { |line| line.start_with?("MEMORY_RSS_JSON ") }
      skip "memory RSS driver unavailable" unless json_line
      extra = json_line[/\"extra_peak_bytes\":\s*(\d+)/, 1].to_i
      ok = json_line[/\"ok\":\s*(true|false)/, 1]
      expect(status.success?).to be(true)
      expect(output).to include("payload_bytes=33554432")
      expect(ok).to eq("true")
      expect(extra).to be < 12 * 1024 * 1024
    rescue Errno::ENOENT
      skip "python3 not available for RSS measurement"
    end
  end
end
