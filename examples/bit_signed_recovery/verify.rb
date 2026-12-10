#!/usr/bin/env ruby
# frozen_string_literal: true

# Replayable acceptance check for question 77730 (B023):
#   * exact signed boundaries for narrow and wide bit widths;
#   * true truncation raises and the next independent record stays usable;
#   * 1000 mixed negative short records read in under 4 seconds;
#   * extra resident memory stays within 8 MiB.
#
# Run:  .venv/bin/ruby -Ilib examples/bit_signed_recovery/verify.rb
# (or:  ruby examples/bit_signed_recovery/verify.rb)

$LOAD_PATH.unshift File.expand_path('../../lib', __dir__)

require 'bindata'
require 'rbconfig'

WIDTHS = [2, 4, 7, 8, 12, 13, 16, 24, 32, 64].freeze
RECORD_COUNT = 1000
TIME_LIMIT_SECONDS = 4.0
RSS_LIMIT_BYTES = 8 * 1024 * 1024

failures = []

def check(condition, message)
  if condition
    puts "PASS  #{message}"
  else
    puts "FAIL  #{message}"
    failures << message
  end
end

def rss_bytes
  scale = RbConfig::CONFIG['host_os'].to_s =~ /darwin/i ? 1 : 1024

  if Process.respond_to?(:getrusage)
    return Process.getrusage(Process::RUSAGE_SELF).maxrss * scale
  end

  require 'fiddle'
  handle = Fiddle::Handle.new(nil)
  getrusage = Fiddle::Function.new(
    handle['getrusage'], [Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP], Fiddle::TYPE_INT
  )
  buffer = Fiddle::Pointer.malloc(2048)
  getrusage.call(0, buffer)
  max_rss = buffer.to_s(2048)[32, 8].unpack1('q<')
  Fiddle.free(buffer)
  max_rss * scale
rescue StandardError => error
  warn "RSS sampling unavailable: #{error.class}: #{error.message}"
  nil
end

classes = {}
def record_class(width, endian, classes)
  key = [width, endian]
  classes[key] ||=
    Class.new(BinData::Record) do
      send(endian == :big ? :sbit : :sbit_le, :reading, nbits: width)
    end
end

def expected_negative(width, index)
  minimum = -(1 << (width - 1))
  if (index % 17).zero?
    minimum
  elsif index % 3 == 0
    -1
  else
    magnitude = (index * 2_654_435_761 + width * 40_503) % (1 << (width - 1)) + 1
    -magnitude
  end
end

# ---- Functional boundary checks -------------------------------------------------
WIDTHS.each do |width|
  [:big, :little].each do |endian|
    klass = record_class(width, endian, classes)
    minimum = -(1 << (width - 1))
    maximum = (1 << (width - 1)) - 1

    [[:min, minimum, 1 << (width - 1)], [:max, maximum, maximum]].each do |kind, wanted, raw|
      sink = StringIO.new
      writer = BinData::IO::Write.new(sink)
      writer.writebits(raw, width, endian)
      writer.flush
      bytes = sink.string.b

      got = klass.read(bytes).reading
      check(got == wanted, "boundary #{kind} w=#{width} #{endian}: #{got} == #{wanted}")
    end
  end
end

# ---- Truncation + independent recovery ------------------------------------------
trunc_width = 12
trunc_class = record_class(trunc_width, :big, classes)
good_min_bytes = begin
  sink = StringIO.new
  writer = BinData::IO::Write.new(sink)
  writer.writebits(1 << (trunc_width - 1), trunc_width, :big)
  writer.flush
  sink.string.b
end
truncated = good_min_bytes.byteslice(0, 1)

truncation_raised = false
begin
  trunc_class.read(truncated)
rescue IOError
  truncation_raised = true
end
check(truncation_raised, 'truncated 12-bit negative raises IOError/EOFError')

reused = trunc_class.new
reused_read_raised = false
begin
  reused.read(truncated)
rescue IOError
  reused_read_raised = true
end
reused.read(good_min_bytes)
check(reused_read_raised && reused.reading == -(1 << 11),
      'reused record object recovers exact minimum after a failed read')

fresh_after = trunc_class.read(good_min_bytes).reading
check(fresh_after == -(1 << 11), 'independent good sample after truncation reads exact minimum')

# ---- Build 1000 mixed negative records -----------------------------------------
specs = Array.new(RECORD_COUNT) do |index|
  width = WIDTHS[index % WIDTHS.size]
  endian = (index.even? ? :big : :little)
  [width, endian, expected_negative(width, index)]
end

samples = Array.new(RECORD_COUNT)
blob = String.new(encoding: Encoding::BINARY)
sizes = Array.new(RECORD_COUNT)

specs.each_with_index do |(width, endian, value), index|
  klass = record_class(width, endian, classes)
  bytes = klass.new(reading: value).to_binary_s
  samples[index] = bytes
  sizes[index] = bytes.bytesize
  blob << bytes
end

# Warm up classes, caches and the JIT-ish paths before measuring RSS.
specs.each_with_index { |(width, endian, value), index| record_class(width, endian, classes).read(samples[index]) }
GC.start if defined?(GC)

rss_before = rss_bytes
start = Process.clock_gettime(Process::CLOCK_MONOTONIC)

# Entry 1: one fresh BinData read per record (independent samples).
fresh_ok = true
RECORD_COUNT.times do |index|
  width, endian, value = specs[index]
  got = record_class(width, endian, classes).read(samples[index]).reading
  fresh_ok = false unless got == value
end
fresh_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
check(fresh_ok, "fresh per-record entry decodes all #{RECORD_COUNT} mixed negatives")

# Entry 2: one shared BinData::IO::Read streaming the concatenated archive.
shared_start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
reader = BinData::IO::Read.new(blob)
shared_ok = true
shared_position = 0
RECORD_COUNT.times do |index|
  width, endian, value = specs[index]
  got = record_class(width, endian, classes).read(reader).reading
  shared_ok = false unless got == value
  shared_position += sizes[index]
end
shared_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - shared_start
position_ok = reader.instance_variable_get(:@io).offset == blob.bytesize
check(shared_ok, "shared-IO streaming entry decodes all #{RECORD_COUNT} mixed negatives")
check(position_ok, 'shared reader consumes exactly the archive bytes')

total_elapsed = fresh_elapsed + shared_elapsed
GC.start if defined?(GC)
rss_after = rss_bytes
extra_rss = rss_after - rss_before

puts format('timing   fresh=%.3fs shared=%.3fs combined=%.3fs (limit %.1fs)',
           fresh_elapsed, shared_elapsed, total_elapsed, TIME_LIMIT_SECONDS)
puts format('rss      maxrss=%.2f MiB measured-delta=%.2f MiB (limit %.0f MiB)',
           rss_after / 1024.0 / 1024.0, extra_rss / 1024.0 / 1024.0,
           RSS_LIMIT_BYTES / 1024.0 / 1024.0)
puts "ruby     #{RUBY_VERSION} #{RUBY_PLATFORM}"

check(total_elapsed < TIME_LIMIT_SECONDS,
      "1000 records x2 entries processed in #{format('%.3f', total_elapsed)}s < #{TIME_LIMIT_SECONDS}s")
if extra_rss.nil?
  puts 'WARN  RSS delta could not be measured in this environment'
else
  check(extra_rss <= RSS_LIMIT_BYTES,
        "extra RSS #{format('%.2f', extra_rss / 1024.0 / 1024.0)} MiB <= 8 MiB")
end

if failures.empty?
  puts "\nALL CHECKS PASSED"
  exit 0
else
  puts "\n#{failures.size} CHECK(S) FAILED"
  exit 1
end
