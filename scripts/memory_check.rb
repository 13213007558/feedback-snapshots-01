#!/usr/bin/env ruby
# Streams exactly 32 MiB of MessagePack records through a real OS pipe using
# MessagePack::RecordStream, with a consumer that unpacks every record via the
# real MessagePack::Unpacker and discards it immediately.  Designed so the
# peak extra memory stays bounded by the chunk buffers (no whole-stream or
# whole-batch accumulation).
#
# Usage: ruby -I lib scripts/memory_check.rb [baseline|transfer]

require "stringio"
require "thread"
require "msgpack/record_stream"

MIB = 1024 * 1024
TOTAL_BYTES = (ENV["MC_TOTAL_MIB"] || "32").to_i * MIB
RECORD_PAYLOAD = (ENV["MC_PAYLOAD_KIB"] || "4").to_i * 1024 # modest records keep transient buffers bounded
RECORD_COUNT = TOTAL_BYTES / RECORD_PAYLOAD
WRITE_CHUNK = (ENV["MC_WRITE_CHUNK_KIB"] || "64").to_i * 1024
GC_EVERY = (ENV["MC_GC_EVERY"] || "0").to_i # optional explicit GC cadence

mode = ARGV[0] || "transfer"

if mode == "baseline"
  # Mirror the objects the transfer process loads/constructs, minus the data
  # path, so the RSS delta measured by scripts/measure_memory_rss.py is the
  # memory attributable to moving 32 MiB.
  baseline_io = StringIO.new(String.new.b)
  MessagePack::RecordStream::Writer.new(baseline_io, write_chunk_size: WRITE_CHUNK)
  MessagePack::RecordStream::Reader.new(StringIO.new(String.new.b))
  GC.start
  puts "MEMORY_CHECK mode=baseline records=0 payload_bytes=0"
  exit 0
end

raise "bad mode #{mode}" unless mode == "transfer"

read_end, write_end = IO.pipe

reader = MessagePack::RecordStream::Reader.new(read_end)
received_payload = 0
checksum = 0
expected_checksum = ((RECORD_PAYLOAD * RECORD_COUNT) * "A".ord) & 0xffffffff
reader_error = nil
reader_thread = Thread.new do
  begin
    reader.each do |record|
      data = record.object["data"]
      raise "unexpected payload type #{data.class}" unless data.is_a?(String)
      raise "seq mismatch: #{record.sequence} != #{record.object['seq']}" if record.sequence != record.object["seq"]
      received_payload += data.bytesize
      checksum = (checksum + data.sum(32)) & 0xffffffff
      # record and data become garbage here; nothing is accumulated.
    end
  rescue StandardError => e
    reader_error = e
  end
end

writer = MessagePack::RecordStream::Writer.new(write_end, write_chunk_size: WRITE_CHUNK)
pattern = ("A" * RECORD_PAYLOAD).b
RECORD_COUNT.times do |index|
  writer.write_record("seq" => index + 1, "data" => pattern)
  GC.start if GC_EVERY > 0 && (index + 1) % GC_EVERY == 0
end
write_end.close
GC.start if GC_EVERY > 0

unless reader_thread.join(60)
  reader_thread.kill
  raise "reader thread timed out"
end
raise reader_error if reader_error

raise "payload bytes #{received_payload} != #{TOTAL_BYTES}" unless received_payload == TOTAL_BYTES
raise "checksum #{checksum} != #{expected_checksum}" unless checksum == expected_checksum
raise "consumed offset #{reader.consumed_offset} != committed #{writer.committed_offset}" \
  unless reader.consumed_offset == writer.committed_offset

puts "MEMORY_CHECK mode=transfer records=#{RECORD_COUNT} payload_bytes=#{received_payload} " \
     "framed_bytes=#{writer.committed_offset} consumed_offset=#{reader.consumed_offset} " \
     "checksum=0x#{format('%08x', checksum)} write_chunk=#{WRITE_CHUNK} record_payload=#{RECORD_PAYLOAD}"
