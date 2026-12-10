#!/usr/bin/env ruby
# frozen_string_literal: true

# Offline probes for the legacy list reader.
#
#   .venv/bin/ruby -Ilib -Iexamples examples/legacy_list/bench.rb
#
# Prints:
#   healthy:   time to read 256 healthy records in one buffer
#   shortread: peak additional RSS while replaying a stream one byte at a time
#   bounded:   bytes retained after each complete frame is consumed

require 'benchmark'
require 'fiddle'

$LOAD_PATH.unshift File.expand_path('../../lib', __dir__)
require 'legacy_list/corpus'
require 'legacy_list/reader'

module LegacyList
  module Bench
    MIB = 1024 * 1024

    module_function

    # Peak resident set size of this process, in bytes.
    # Darwin reports ru_maxrss in bytes; Linux reports kilobytes.
    def peak_rss
      buf = Fiddle::Pointer.malloc(256, Fiddle::RUBY_FREE)
      fn = Fiddle::Function.new(Fiddle::Handle::DEFAULT['getrusage'],
                                [Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP],
                                Fiddle::TYPE_INT)
      fn.call(0, buf)
      rss = buf[32, 8].unpack1('q')
      RUBY_PLATFORM.include?('darwin') ? rss : rss * 1024
    end

    def healthy
      blob = String.new(encoding: Encoding::BINARY)
      256.times { |i| blob << Corpus.healthy_record(i) }

      result = nil
      elapsed = Benchmark.realtime do
        reader = Reader.new
        reader.push(blob)
        reader.finish
        result = reader.results
      end

      raise 'healthy corpus did not produce 256 complete lists' unless
        result.size == 256 && result.all?(&:complete_list?)

      puts format('healthy records=256 elapsed_ms=%.2f', elapsed * 1000)
      elapsed
    end

    def shortread(frames = 512)
      stream = String.new(encoding: Encoding::BINARY)
      frames.times { |i| stream << Corpus.healthy_record(i) }

      before = peak_rss
      reader = Reader.new
      complete = 0
      stream.each_byte do |byte|
        reader.push(byte.chr)
        complete = reader.results.size
      end
      reader.finish
      after = peak_rss

      raise "only #{complete} of #{frames} records were completed" unless
        complete == frames && reader.results.all?(&:complete_list?)

      delta = after - before
      puts format('shortread frames=%d bytes=%d peak_delta=%d bytes (%.3f MiB)',
                  frames, stream.bytesize, delta, delta.to_f / MIB)
      delta
    end

    def bounded
      stream = String.new(encoding: Encoding::BINARY)
      64.times { |i| stream << Corpus.healthy_record(i) }

      reader = Reader.new
      max_retained = 0
      stream.each_byte do |byte|
        reader.push(byte.chr)
        max_retained = [max_retained, reader.instance_variable_get(:@stream).buffered_bytes].max
      end
      puts format('bounded max_retained=%d bytes', max_retained)
      max_retained
    end
  end
end

if $0 == __FILE__
  LegacyList::Bench.healthy
  LegacyList::Bench.shortread
  LegacyList::Bench.bounded
end
