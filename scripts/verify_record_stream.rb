#!/usr/bin/env ruby
# Acceptance runner for the MessagePack short-write / complete-object-boundary
# task (SS-261208-B09).
#
# Run with the prepared environment:
#   bash .feedback/ruby-env.sh scripts/verify_record_stream.rb
#
# It exercises, with the REAL msgpack unpacker as oracle:
#   1. reproduction of the raw-stream incident (first object OK, tail never
#      re-aligns, EOFError on the truncated tail);
#   2. a finite-capacity IO double: object-internal short writes, delayed
#      peer return/confirmation, permanent write failure + fence + explicit
#      truncated-tail error + reconnect/resend recovery;
#   3. a real IO.pipe: short-write wrapper + slow peer, explicit truncated
#      tail at EOF, real EPIPE permanent failure + fresh-pipe retry;
#   4. a 32 MiB end-to-end streaming transfer whose measured peak extra RSS
#      is below 12 MiB (scripts/measure_memory_rss.py).

ROOT = File.expand_path("..", __dir__)
$LOAD_PATH.unshift(File.join(ROOT, "lib"))

require "msgpack/record_stream"
require_relative "../spec/support/record_stream_fakes"

RS = MessagePack::RecordStream
Fakes = RecordStreamFakes

class Reporter
  def initialize
    @checks = 0
    @passes = 0
    @failures = []
  end

  def check(condition, name, detail = nil)
    @checks += 1
    if condition
      @passes += 1
      puts "  [PASS] #{name}"
    else
      @failures << [name, detail]
      puts "  [FAIL] #{name}#{detail ? " -- #{detail}" : ""}"
    end
    condition
  end

  def raises(klass, name)
    @checks += 1
    begin
      yield
    rescue StandardError => e
      if e.is_a?(klass)
        @passes += 1
        puts "  [PASS] #{name} (#{e.class})"
        return e
      end
      @failures << [name, "expected #{klass}, got #{e.class}: #{e.message}"]
      puts "  [FAIL] #{name} -- expected #{klass}, got #{e.class}: #{e.message[0, 180]}"
      return e
    end
    @failures << [name, "no exception raised"]
    puts "  [FAIL] #{name} -- no exception raised"
    nil
  end

  def section(title)
    puts "\n=== #{title} ==="
  end

  def summary
    puts "\n==== VERIFY SUMMARY: #{@passes}/#{@checks} checks passed, #{@failures.size} failed ===="
    @failures.each { |name, detail| puts "  FAILED: #{name}#{detail ? " :: #{detail}" : ""}" }
    @failures.empty?
  end
end

rep = Reporter.new

def binbytes(value)
  value.is_a?(String) ? value.b : value
end

def objects_equal?(actual, expected)
  if actual.is_a?(Hash) && expected.is_a?(Hash)
    return false unless actual.keys.size == expected.keys.size
    expected.each do |key, value|
      return false unless objects_equal?(actual[key], value)
    end
    true
  elsif actual.is_a?(Array) && expected.is_a?(Array)
    return false unless actual.size == expected.size
    actual.each_with_index { |item, index| return false unless objects_equal?(item, expected[index]) }
    true
  elsif actual.is_a?(String) && expected.is_a?(String)
    actual.b == expected.b
  else
    actual == expected
  end
end

# ---------------------------------------------------------------------------
rep.section("0. Environment: real MessagePack codec")
baseline = { "id" => 1, "fields" => [1, 2, 3], "body" => "abc" }
roundtrip = MessagePack.unpack(MessagePack.pack(baseline))
rep.check(objects_equal?(roundtrip, baseline), "real MessagePack pack/unpack roundtrip works", roundtrip.inspect[0, 120])
rep.check(RS::MAGIC.bytesize == 4 && RS::HEADER_SIZE == 22 && RS::CRC_SIZE == 4,
          "frame constants are fixed-width (header=22, crc=4)")

rep.section("0b. Framed reader tail variants")
partial_header_bytes = (RS::MAGIC + [RS::VERSION, RS::FLAGS].pack("CC") + "abc").b # 9 of 22 header bytes
header_error = rep.raises(RS::TruncatedFrameError, "partial frame header is a typed TruncatedFrameError") do
  RS::Reader.new(StringIO.new(partial_header_bytes)).next_record
end
rep.check(header_error&.phase == :header && header_error.available_bytes == 9,
          "header truncation reports phase=:header and the arrived length",
          "phase=#{header_error&.phase} available=#{header_error&.available_bytes}")
rep.check(RS::Reader.new(StringIO.new(String.new.b)).next_record.nil?,
          "empty source is a clean EOF at the boundary (nil)")

# ---------------------------------------------------------------------------
rep.section("1. Incident reproduction on a RAW MessagePack byte stream")
# The exact failure mode from the report: object 1 is complete and correct;
# a large object is truncated mid-encoding-delivery; the caller keeps appending
# the next object on the same logical stream.  A bare real Unpacker can never
# reach the appended object.
raw_record1 = MessagePack.pack({ "seq" => 1, "kind" => "small", "ok" => true })
raw_big = { "seq" => 2, "kind" => "large", "data" => ("B" * 200_000).b }
raw_record2_full = MessagePack.pack(raw_big)
raw_record2_prefix = raw_record2_full.byteslice(0, 50_000) # truncated inside object 2
raw_record3 = MessagePack.pack({ "seq" => 3, "kind" => "next", "data" => "after-break" })
naive_stream = raw_record1 + raw_record2_prefix + raw_record3

raw_unpacker = MessagePack::Unpacker.new
raw_unpacker.feed(naive_stream)
first_object = raw_unpacker.unpack
consumed_after_first = naive_stream.bytesize - raw_unpacker.buffer.size
rep.check(objects_equal?(first_object, { "seq" => 1, "kind" => "small", "ok" => true }),
          "raw stream: real unpacker delivers the first small object correctly", first_object.inspect)
rep.check(consumed_after_first == raw_record1.bytesize,
          "raw stream: unpacker consumed exactly the first object's byte range",
          "consumed=#{consumed_after_first} expected=#{raw_record1.bytesize}")

raw_tail_error = rep.raises(EOFError, "raw stream: truncated tail raises EOFError from the real unpacker") do
  raw_unpacker.unpack
end
rep.check(raw_tail_error&.message.to_s.include?("end of buffer"),
          "raw stream: error is the codec's incomplete-buffer error", raw_tail_error&.message)

# Drain any further objects the naive continuation might theoretically yield.
later_objects = []
later_error = nil
begin
  loop { later_objects << raw_unpacker.unpack }
rescue StandardError => e
  later_error = e
end
rep.check(later_objects.none? { |obj| obj.is_a?(Hash) && obj["seq"] == 3 },
          "raw stream: the later normal object is unreachable behind the half-object")
rep.check(later_error.is_a?(EOFError), "raw stream: alignment never recovers without a boundary", later_error.class)

# ---------------------------------------------------------------------------
rep.section("2. Finite-capacity standard IO double")

# -- 2a. Object-internal short writes ---------------------------------------
rep.section("2a. CapacityIO double: object-internal short writes")
io_short = Fakes::CapacityIO.new(chunk_cap: 37)
writer_short = RS::Writer.new(io_short, write_chunk_size: 4096)
short_records = [
  { "seq" => 1, "kind" => "small", "body" => "hello" },
  { "seq" => 2, "kind" => "large", "data" => Fakes.deterministic_payload(300_000, 0x41) },
  { "seq" => 3, "kind" => "medium", "items" => [1, 2, 3, 4, 5] },
]
short_receipts = short_records.map { |record| writer_short.write_record(record) }

rep.check(io_short.write_sizes.max <= 37, "double honored the 37-byte per-write capacity",
          "max observed write=#{io_short.write_sizes.max}")
rep.check(io_short.write_calls > 1000, "a large object is delivered in many short writes",
          "write_calls=#{io_short.write_calls}")
rep.check(io_short.accepted_bytes == writer_short.committed_offset,
          "all accepted bytes equal the committed frame total",
          "accepted=#{io_short.accepted_bytes} committed=#{writer_short.committed_offset}")
short_receipts.each_with_index do |receipt, index|
  if index.zero?
    rep.check(receipt.start_offset == 0, "first receipt starts at offset 0")
  else
    rep.check(receipt.start_offset == short_receipts[index - 1].end_offset,
              "receipt seq=#{receipt.sequence} starts exactly where the previous frame ended")
  end
end

short_reader = RS::Reader.new(io_short.reader_source)
short_parsed = short_reader.to_a
rep.check(short_parsed.size == short_records.size, "real unpacker delivers all #{short_records.size} objects",
          "delivered=#{short_parsed.size}")
short_parsed.each_with_index do |record, index|
  receipt = short_receipts[index]
  rep.check(record.sequence == index + 1, "short-write object #{index + 1} has correct sequence")
  rep.check(objects_equal?(record.object, short_records[index]),
            "short-write object #{index + 1} content matches via real unpacker",
            record.object.inspect[0, 100])
  rep.check(record.offset == receipt.start_offset && record.end_offset == receipt.end_offset,
            "consumed byte position matches receipt for seq=#{receipt.sequence}",
            "reader=#{record.offset}..#{record.end_offset} receipt=#{receipt.start_offset}..#{receipt.end_offset}")
  rep.check(record.payload_bytes == receipt.payload_bytes && record.crc_valid,
            "payload length and CRC valid for seq=#{receipt.sequence}")
end
rep.check(short_reader.consumed_offset == writer_short.committed_offset,
          "reader consumed offset equals writer committed offset",
          "reader=#{short_reader.consumed_offset} writer=#{writer_short.committed_offset}")
rep.check(io_short.received.bytesize == writer_short.committed_offset,
          "double captured exactly the committed stream bytes")

# -- 2b. Delayed peer return / late consumption ------------------------------
rep.section("2b. CapacityIO double: successful writes, peer confirms late")
io_late = Fakes::CapacityIO.new(chunk_cap: 4096, write_delay: 0.0005)
writer_late = RS::Writer.new(io_late, write_chunk_size: 8192)
late_records = (1..6).map do |i|
  { "seq" => i, "round" => i, "data" => Fakes.deterministic_payload(40_000 + i * 1000, 0x50 + (i % 20)) }
end
late_receipts = late_records.map { |record| writer_late.write_record(record) }
rep.check(writer_late.open? && writer_late.records_written == 6,
          "writer stays healthy after slow accepted writes")

lagging_source = Fakes::LaggingByteSource.new(io_late.received, chunk_size: 1024, delay: 0.001)
late_probe = Fakes::ReaderProbe.new(lagging_source).start.join(30)
rep.check(late_probe.error.nil?, "late peer: reader finishes without error", late_probe.error&.message)
late_parsed = late_probe.records_snapshot
rep.check(late_parsed.size == 6, "late peer: all 6 objects eventually delivered by real unpacker",
          "delivered=#{late_parsed.size}")
rep.check(lagging_source.reads > 100, "peer consumed the stream in many delayed small reads",
          "source reads=#{lagging_source.reads}")
late_parsed.each_with_index do |record, index|
  receipt = late_receipts[index]
  rep.check(objects_equal?(record.object, late_records[index]),
            "late peer object #{index + 1} content matches")
  rep.check(record.offset == receipt.start_offset && record.end_offset == receipt.end_offset,
            "late peer consumed position reconciles with writer receipt seq=#{receipt.sequence}")
end
rep.check(late_probe.reader.consumed_offset == writer_late.committed_offset,
          "late peer: final consumed position equals last complete object boundary")

# -- 2c. Permanent write failure, fence, explicit tail, retry ----------------
rep.section("2c. CapacityIO double: permanent write error, fence and resend")
fail_io = Fakes::CapacityIO.new(chunk_cap: 4096, fail_after_bytes: 100_000)
session = RS::Session.new(fail_io, write_chunk_size: 16_384)
prefix_records = [
  { "seq" => 1, "body" => "one" },
  { "seq" => 2, "body" => ("x" * 20_000).b },
  { "seq" => 3, "body" => "three" },
  { "seq" => 4, "items" => [1, 2, 3] },
]
prefix_receipts = prefix_records.map { |record| session.write_record(record) }
committed_before_failure = session.committed_offset

failed_record = { "seq" => 5, "kind" => "large-on-failure", "data" => Fakes.deterministic_payload(800_000, 0x45) }
write_error = rep.raises(RS::WriteError, "permanent failure inside the large frame raises RecordStream::WriteError") do
  session.write_record(failed_record)
end
failure = write_error&.failure
rep.check(failure&.sequence == 5, "failure context names the in-flight sequence 5", failure&.sequence.to_s)
rep.check(failure&.cause.is_a?(Errno::EIO), "wrapped cause is the injected permanent IO error",
          failure&.cause&.class.to_s)
rep.check(write_error.cause.is_a?(Errno::EIO), "WriteError preserves the original exception as #cause")
rep.check(session.broken? && session.failure.equal?(failure), "session is fenced and exposes the FailureInfo")
rep.check(failure.frame_start_offset == committed_before_failure,
          "failed frame starts at the last committed boundary",
          "frame_start=#{failure.frame_start_offset} committed=#{committed_before_failure}")
rep.check(fail_io.received.bytesize == committed_before_failure + failure.frame_bytes_accepted,
          "accepted prefix = committed boundary + partial failed frame",
          "received=#{fail_io.received.bytesize} committed+partial=#{committed_before_failure + failure.frame_bytes_accepted}")
rep.check(failure.frame_bytes_accepted > 0, "the failed frame left a non-empty partial tail",
          "partial=#{failure.frame_bytes_accepted}")

calls_at_failure = fail_io.write_calls
bytes_at_failure = fail_io.received.bytesize
rep.raises(RS::BrokenStreamError, "further writes on the broken writer raise BrokenStreamError") do
  session.write_record({ "seq" => 6, "body" => "must not reach the broken stream" })
end
rep.check(fail_io.write_calls == calls_at_failure, "fenced write never touches the destination IO")
rep.check(fail_io.received.bytesize == bytes_at_failure, "fenced write appends no bytes to the broken stream")

tail_probe = Fakes::ReaderProbe.new(fail_io.reader_source).start.join(30)
rep.check(tail_probe.error.is_a?(RS::TruncatedFrameError),
          "captured bad tail raises TruncatedFrameError from the framed reader",
          tail_probe.error.class.to_s)
trunc = tail_probe.error
rep.check(tail_probe.records_snapshot.size == 4,
          "exactly the 4 complete objects before the failed frame are delivered",
          "delivered=#{tail_probe.records_snapshot.size}")
tail_probe.records_snapshot.each_with_index do |record, index|
  rep.check(objects_equal?(record.object, prefix_records[index]),
            "pre-failure complete object #{index + 1} is unaffected")
  receipt = prefix_receipts[index]
  rep.check(record.offset == receipt.start_offset && record.end_offset == receipt.end_offset,
            "pre-failure object position matches its receipt seq=#{record.sequence}")
end
rep.check(tail_probe.reader.consumed_offset == committed_before_failure + RS::HEADER_SIZE,
          "reader consumed the complete bad-frame header; offset stops after it (payload tail unconsumed)",
          "consumed=#{tail_probe.reader.consumed_offset} boundary=#{committed_before_failure}")
rep.check(trunc&.frame_offset == committed_before_failure,
          "truncation error reports the failed frame's start offset",
          "frame_offset=#{trunc&.frame_offset} expected=#{committed_before_failure}")
rep.check(trunc&.sequence == 5 && trunc.phase == :payload,
          "truncation error identifies seq=5 payload phase",
          "seq=#{trunc&.sequence} phase=#{trunc&.phase}")
rep.check(trunc&.available_bytes&.positive? && trunc.available_bytes < failed_record["data"].bytesize,
          "truncation error reports the partial tail length",
          "available=#{trunc&.available_bytes} declared_payload=#{failed_record["data"].bytesize}")
puts "     truncation detail: #{trunc.message[0, 160]}"

# Recovery: fresh destination, same sequence, resend the missing frame, continue.
retry_io = Fakes::CapacityIO.new(chunk_cap: 2048)
session.reconnect(retry_io)
rep.check(session.writer.next_sequence == 5, "reconnect resumes numbering at the failed sequence 5",
          "next=#{session.writer.next_sequence}")
suffix_records = [
  failed_record,
  { "seq" => 6, "body" => "after-retry-one" },
  { "seq" => 7, "body" => "after-retry-two" },
]
suffix_receipts = suffix_records.map { |record| session.write_record(record) }
retry_reader = RS::Reader.new(retry_io.reader_source)
retry_parsed = retry_reader.to_a
rep.check(retry_parsed.map(&:sequence) == [5, 6, 7], "fresh stream delivers retried seq 5..7 in order",
          retry_parsed.map(&:sequence).inspect)
retry_parsed.each_with_index do |record, index|
  receipt = suffix_receipts[index]
  rep.check(objects_equal?(record.object, suffix_records[index]),
            "retried object seq=#{record.sequence} content matches exactly")
  rep.check(record.offset == receipt.start_offset && record.end_offset == receipt.end_offset,
            "retry stream positions match receipts for seq=#{record.sequence}")
end
rep.check(retry_reader.consumed_offset == retry_io.received.bytesize &&
          retry_reader.consumed_offset == session.committed_offset,
          "retry stream consumed offset equals its committed total")

reconstructed = tail_probe.records_snapshot.map(&:object) + retry_parsed.map(&:object)
expected_all = prefix_records + suffix_records
rep.check(reconstructed.size == expected_all.size &&
          reconstructed.each_with_index.all? { |obj, i| objects_equal?(obj, expected_all[i]) },
          "failure + retry reconstructs the full logical record sequence exactly once (1..7)")

# ---------------------------------------------------------------------------
rep.section("3. Real pipe (IO.pipe)")

# -- 3a. Real pipe with short-write wrapper and a slow (late) peer ----------
rep.section("3a. real pipe: short writes inside objects + delayed slow peer")
pipe_read, pipe_write = IO.pipe
pipe_writer_io = Fakes::ShortWriteWriteWrapper.new(pipe_write, max_write: 2048)
pipe_reader_io = Fakes::SlowReadWrapper.new(pipe_read, chunk_size: 8192, delay: 0.001)
pipe_probe = Fakes::ReaderProbe.new(pipe_reader_io).start

pipe_records = (1..36).map do |i|
  if (i % 9).zero?
    { "seq" => i, "kind" => "large", "data" => Fakes.deterministic_payload(200_000, 0x60 + (i % 10)) }
  elsif (i % 3).zero?
    { "seq" => i, "kind" => "medium", "blob" => Fakes.deterministic_payload(8_192, 0x70) }
  else
    { "seq" => i, "kind" => "small", "body" => "record-#{i}" }
  end
end
pipe_writer = RS::Writer.new(pipe_writer_io, write_chunk_size: 32_768)
pipe_receipts = pipe_records.map { |record| pipe_writer.write_record(record) }
pipe_writer_io.close

pipe_probe.join(60)
rep.check(pipe_probe.error.nil?, "real pipe: reader thread completes without error", pipe_probe.error&.message)
pipe_parsed = pipe_probe.records_snapshot
rep.check(pipe_parsed.size == pipe_records.size, "real pipe: all #{pipe_records.size} records delivered by real unpacker",
          "delivered=#{pipe_parsed.size}")
rep.check(pipe_writer_io.calls > 100, "real pipe write end experienced many forced short writes",
          "wrapper calls=#{pipe_writer_io.calls}")
rep.check(pipe_writer_io.accepted_bytes == pipe_writer.committed_offset,
          "short-write wrapper accepted exactly the committed bytes")
rep.check(pipe_reader_io.reads > 80, "slow pipe peer read in many delayed chunks",
          "reader reads=#{pipe_reader_io.reads}")
pipe_parsed.each_with_index do |record, index|
  receipt = pipe_receipts[index]
  rep.check(record.sequence == pipe_records[index]["seq"], "pipe record #{index + 1} sequence")
  rep.check(objects_equal?(record.object, pipe_records[index]),
            "pipe record seq=#{record.sequence} content matches via real unpacker",
            record.object.inspect[0, 80])
  rep.check(record.offset == receipt.start_offset && record.end_offset == receipt.end_offset,
            "pipe consumed position matches writer receipt seq=#{record.sequence}",
            "#{record.offset}..#{record.end_offset} vs #{receipt.start_offset}..#{receipt.end_offset}")
end
rep.check(pipe_probe.reader.consumed_offset == pipe_writer.committed_offset,
          "real pipe: reader consumed offset equals writer committed offset")

# -- 3b. Real pipe with an incomplete tail ----------------------------------
rep.section("3b. real pipe: incomplete tail is reported and prior objects survive")
tail_read, tail_write = IO.pipe
tail_pipe_probe = Fakes::ReaderProbe.new(tail_read).start
tail_pipe_writer = RS::Writer.new(tail_write, write_chunk_size: 4096)
tail_good_one = { "seq" => 1, "body" => "complete-before-tail" }
tail_good_two = { "seq" => 2, "data" => Fakes.deterministic_payload(65_536, 0x43) }
tail_receipt_one = tail_pipe_writer.write_record(tail_good_one)
tail_receipt_two = tail_pipe_writer.write_record(tail_good_two)
tail_boundary = tail_pipe_writer.committed_offset

partial_header = [RS::MAGIC, RS::VERSION, 0, 3, 1_000_000].pack("a4CCQ>Q>")
tail_write.write(partial_header)
tail_write.write(("T" * 1000).b)
tail_write.close
tail_pipe_probe.join(30)

rep.check(tail_pipe_probe.error.is_a?(RS::TruncatedFrameError),
          "real pipe: incomplete tail raises TruncatedFrameError",
          tail_pipe_probe.error.class.to_s)
pipe_trunc = tail_pipe_probe.error
rep.check(tail_pipe_probe.records_snapshot.size == 2,
          "real pipe: both complete objects before the tail are delivered",
          "delivered=#{tail_pipe_probe.records_snapshot.size}")
rep.check(objects_equal?(tail_pipe_probe.records_snapshot[0].object, tail_good_one) &&
          objects_equal?(tail_pipe_probe.records_snapshot[1].object, tail_good_two),
          "real pipe: prior complete objects are correct")
rep.check(pipe_trunc&.frame_offset == tail_boundary && pipe_trunc.sequence == 3 &&
          pipe_trunc.phase == :payload && pipe_trunc.available_bytes == 1000,
          "real pipe: truncation position/seq/phase/partial length are exact",
          "offset=#{pipe_trunc&.frame_offset} seq=#{pipe_trunc&.sequence} phase=#{pipe_trunc&.phase} avail=#{pipe_trunc&.available_bytes}")
rep.check(tail_pipe_probe.reader.consumed_offset == tail_boundary + RS::HEADER_SIZE,
          "real pipe: consumed offset includes the partial frame's complete header and stops before its payload tail",
          "consumed=#{tail_pipe_probe.reader.consumed_offset} boundary=#{tail_boundary}")
puts "     pipe truncation detail: #{pipe_trunc.message[0, 160]}"

# -- 3c. Real pipe permanent failure (peer closes read end -> EPIPE) --------
rep.section("3c. real pipe: permanent EPIPE write failure + fresh-pipe retry")
epipe_read, epipe_write = IO.pipe
epipe_status = Queue.new
epipe_reader_thread = Thread.new do
  epipe_reader = RS::Reader.new(epipe_read)
  collected = []
  begin
    3.times { collected << epipe_reader.next_record }
    epipe_read.close
    epipe_status << [:closed, collected, epipe_reader.consumed_offset]
  rescue StandardError => e
    epipe_status << [:error, e]
  end
end

epipe_session = RS::Session.new(epipe_write, write_chunk_size: 16_384)
epipe_prefix = [
  { "seq" => 1, "body" => ("epipe-one-" * 20).b },
  { "seq" => 2, "body" => ("epipe-two-" * 20).b },
  { "seq" => 3, "body" => ("epipe-three-" * 20).b },
]
epipe_prefix.each { |record| epipe_session.write_record(record) }

status = epipe_status.pop(timeout: 30)
rep.check(status && status[0] == :closed,
          "EPIPE setup: peer unpacked 3 records and closed the read end",
          status.inspect[0, 120])
epipe_prefix_records = status[1] if status&.first == :closed
rep.check(epipe_prefix_records&.size == 3, "EPIPE setup: reader handed back 3 delivered records")

epipe_big = { "seq" => 4, "kind" => "big-object-at-broken-peer", "data" => Fakes.deterministic_payload(4 * 1024 * 1024, 0x44) }
epipe_error = rep.raises(RS::WriteError, "real pipe: writing the large object to a closed peer raises WriteError") do
  epipe_session.write_record(epipe_big)
end
rep.check(epipe_error&.failure&.cause.is_a?(Errno::EPIPE),
          "real pipe: root cause is Errno::EPIPE (permanent write failure)",
          epipe_error&.failure&.cause&.class.to_s)
rep.check(epipe_session.broken?, "real pipe: session is fenced after EPIPE")
epipe_write.close rescue nil
epipe_reader_thread.join(5)

# Retry over a brand-new pipe with a live peer.
retry_read, retry_write = IO.pipe
epipe_retry_probe = Fakes::ReaderProbe.new(retry_read).start
epipe_session.reconnect(retry_write)
epipe_suffix = [
  epipe_big,
  { "seq" => 5, "body" => "epipe-retry-five" },
  { "seq" => 6, "body" => "epipe-retry-six" },
]
epipe_suffix_receipts = epipe_suffix.map { |record| epipe_session.write_record(record) }
retry_write.close
epipe_retry_probe.join(30)
rep.check(epipe_retry_probe.error.nil?, "EPIPE retry: fresh pipe reader finishes cleanly",
          epipe_retry_probe.error&.message)
epipe_retry_parsed = epipe_retry_probe.records_snapshot
rep.check(epipe_retry_parsed.map(&:sequence) == [4, 5, 6],
          "EPIPE retry: fresh pipe delivers seq 4..6 including the 4 MiB object",
          epipe_retry_parsed.map(&:sequence).inspect)
epipe_suffix.each_with_index do |record, index|
  parsed_record = epipe_retry_parsed[index]
  receipt = epipe_suffix_receipts[index]
  rep.check(objects_equal?(parsed_record&.object, record),
            "EPIPE retry: retried record seq=#{record["seq"]} content matches")
  rep.check(parsed_record && parsed_record.offset == receipt.start_offset &&
            parsed_record.end_offset == receipt.end_offset,
            "EPIPE retry: positions match receipts seq=#{record["seq"]}")
end
epipe_reconstructed = (epipe_prefix_records || []).map(&:object) + epipe_retry_parsed.map(&:object)
epipe_expected = epipe_prefix + epipe_suffix
rep.check(epipe_reconstructed.size == epipe_expected.size &&
          epipe_reconstructed.each_with_index.all? { |obj, i| objects_equal?(obj, epipe_expected[i]) },
          "real pipe: EPIPE failure + retry reconstructs all 6 records exactly once")

# ---------------------------------------------------------------------------
rep.section("4. 32 MiB streaming memory budget (peak extra RSS < 12 MiB)")
require "open3"
driver = File.join(__dir__, "measure_memory_rss.py")
memory_output, memory_status = Open3.capture2("python3", driver)
json_line = memory_output.lines.find { |line| line.start_with?("MEMORY_RSS_JSON ") }
if json_line
  json_blob = json_line.sub("MEMORY_RSS_JSON ", "").strip
  extra_bytes = json_blob[/\"extra_peak_bytes\":\s*(\d+)/, 1].to_i
  baseline_bytes = json_blob[/\"baseline_rss_bytes\":\s*(\d+)/, 1].to_i
  peak_bytes = json_blob[/\"transfer_peak_rss_bytes\":\s*(\d+)/, 1].to_i
  ok_flag = json_blob[/\"ok\":\s*(true|false)/, 1]
  moved_ok = memory_output.include?("payload_bytes=33554432") && memory_output.include?("checksum=0x82000000")
  puts format("     RSS baseline=%.2f MiB peak=%.2f MiB extra=%.2f MiB (limit 12 MiB)",
              baseline_bytes / 1048576.0, peak_bytes / 1048576.0, extra_bytes / 1048576.0)
  rep.check(memory_status.success?, "memory driver exited successfully")
  rep.check(moved_ok, "32 MiB transfer self-checks byte count and checksum")
  rep.check(ok_flag == "true" && extra_bytes < 12 * 1024 * 1024,
            "peak extra memory for 32 MiB streaming transfer is below 12 MiB",
            "extra=#{format('%.2f', extra_bytes / 1048576.0)} MiB")
else
  rep.check(false, "memory driver emitted MEMORY_RSS_JSON", memory_output[-500..])
end

success = rep.summary
puts success ? "\nACCEPTANCE RESULT: PASS" : "\nACCEPTANCE RESULT: FAIL"
exit(success ? 0 : 1)
