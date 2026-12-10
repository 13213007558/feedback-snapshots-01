# frozen_string_literal: true

# Throughput / RSS probe for Zlib::SegmentArchive.
#
#   ruby benchmark/segment_archive_benchmark.rb fullscan large [repeats]
#   ruby benchmark/segment_archive_benchmark.rb segment  large [repeats]
#
# `fullscan` is the original complete-scan baseline: one one-shot Inflate per
# independent segment plus a running CRC over the decoded bytes.  `segment` is
# the streaming manifest-verified merge (64 KiB chunks, real lengths and
# crc32_combine).  Both modes build the same deterministic healthy batch and
# must arrive at the same whole-archive CRC.
#
# Peak RSS is measured externally with `/usr/bin/time -l`; this script reports
# wall-clock medians and throughput.

require "zlib"
require "stringio"
require_relative "../lib/zlib/segment_archive"

mode = ARGV.fetch(0)
workload = ARGV.fetch(1, "normal")
repeats = (ARGV[2] || (workload == "large" ? 5 : 9)).to_i
CHUNK_SIZE = (ARGV[3] || 4 * 1024 * 1024).to_i

def build_batch(workload)
  rng = Random.new(20261210)
  segments = []
  expected_crc = 0
  total_bytes = 0

  add = lambda do |payload|
    compressed = Zlib::Deflate.deflate(payload.b)
    seg_crc = Zlib.crc32(payload.b, 0)
    expected_crc = Zlib.crc32(payload.b, expected_crc)
    total_bytes += payload.bytesize
    segments << { compressed: compressed, payload_length: payload.bytesize, crc32: seg_crc }
  end

  if workload == "large"
    # 32 MiB decoded across 32 independent 1 MiB segments, with legal empty
    # segments at the head, between and at the tail.
    add.call("".b)
    32.times do |index|
      block = rng.bytes(1024 * 1024)
      block = ("segment-%02d-" % index).b + block.byteslice(16..) if index.even?
      add.call(block)
      add.call("".b) if index == 7 || index == 15
    end
    add.call("".b)
  elsif workload == "xl"
    # 128 MiB across 64 independent 2 MiB incompressible segments.
    add.call("".b)
    64.times { add.call(rng.bytes(2 * 1024 * 1024)) }
    add.call("".b)
  else
    40.times do |index|
      line = "segment #{index} " + ("abcdefghij" * (200 + 26 * index)) + "\n"
      add.call(line.b)
      add.call("".b) if index % 7 == 0
    end
  end

  [segments, expected_crc, total_bytes]
end

def consume_fullscan(segments)
  crc = 0
  bytes = 0
  segments.each do |segment|
    decoded = Zlib::Inflate.inflate(segment[:compressed])
    bytes += decoded.bytesize
    crc = Zlib.crc32(decoded, crc)
  end
  [bytes, crc]
end

def consume_segment(segments)
  descriptors = segments.map do |segment|
    {
      data: segment[:compressed],
      length: segment[:payload_length],
      crc32: segment[:crc32]
    }
  end
  summary = Zlib::SegmentArchive.verify(descriptors, chunk_size: CHUNK_SIZE)
  raise "segment verification invalid: #{summary.failures.inspect}" unless summary.valid?

  [summary.length, summary.crc32]
end

segments, expected_crc, total_bytes = build_batch(workload)
consumer = mode == "segment" ? method(:consume_segment) : method(:consume_fullscan)

warm_bytes, warm_crc = consumer.call(segments)
raise "warmup mismatch #{warm_crc.inspect} != #{expected_crc.inspect}" unless warm_crc == expected_crc
raise "length mismatch #{warm_bytes} != #{total_bytes}" unless warm_bytes == total_bytes

samples = repeats.times.map do
  before = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  bytes, crc = consumer.call(segments)
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - before
  raise "output mismatch crc=#{crc} expected=#{expected_crc}" unless crc == expected_crc
  raise "length mismatch" unless bytes == total_bytes

  elapsed
end

sorted = samples.sort
median = sorted[sorted.size / 2]
mib = total_bytes / 1024.0 / 1024.0
puts format(
  "mode=%<mode>s workload=%<workload>s segments=%<n>d plain_mib=%<mib>.2f " \
  "repeats=%<r>d chunk=%<chunk>d median_seconds=%<sec>f median_throughput_mib_s=%<tput>.2f crc32=%<crc>08x",
  mode: mode, workload: workload, n: segments.size, mib: mib, r: repeats,
  chunk: CHUNK_SIZE, sec: median, tput: mib / median, crc: expected_crc
)
puts "samples_seconds=#{samples.map { |value| format('%.4f', value) }.join(',')}"
