# frozen_string_literal: true

require_relative 'test_helper'
require 'objspace'

# Reading many healthy entries from the central directory must stay quick and
# not retain per-entry state beyond the entries themselves.
class ZipEntryPlatformPerformanceTest < Minitest::Test
  ENTRY_COUNT = 1_000
  FOUR_SECONDS = 4
  TWELVE_MEBIBYTES = 12 * 1024 * 1024

  def teardown
    ::Zip.reset!
  end

  def test_reads_one_thousand_healthy_entries_quickly
    data = archive_of(ENTRY_COUNT)

    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    ::Zip::File.open_buffer(::StringIO.new(data)) do |zip|
      assert_equal(ENTRY_COUNT, zip.size)
      assert_equal(ENTRY_COUNT, zip.entries.map(&:name).uniq.size)
      zip.entries.each { |entry| assert(entry.attributes_complete?) }
    end
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_operator(elapsed, :<, FOUR_SECONDS, "reading #{ENTRY_COUNT} entries took #{elapsed}s")
  end

  def test_reads_one_thousand_healthy_entries_within_memory_budget
    data = archive_of(ENTRY_COUNT)
    baseline = retained_bytes

    retained = nil
    ::Zip::File.open_buffer(::StringIO.new(data)) do |zip|
      before = retained_bytes
      zip.entries.each(&:name)
      retained = retained_bytes - before
    end

    assert_operator(data.bytesize, :<, TWELVE_MEBIBYTES)
    assert_operator(retained - baseline, :<, TWELVE_MEBIBYTES)
  end

  private

  def retained_bytes
    GC.start
    ObjectSpace.memsize_of_all
  end

  def archive_of(count)
    local = ''.b
    central = ''.b
    count.times do |index|
      name = format('file-%05d.txt', index).b
      central << cdir_record(name, local.bytesize)
      local << [0x04034b50, 20, 0, 0, 0x21, 0x4aee, 0, 0, 0, name.bytesize, 0].pack('VvvvvvVVVvv')
      local << name
    end
    local + central +
      [0x06054b50, 0, 0, count, count, central.bytesize, local.bytesize, 0].pack('VvvvvVVv')
  end

  def cdir_record(name, offset)
    [0x02014b50, 20, 3, 20, 0, 0, 0x21, 0x4aee, 0, 0, 0,
     name.bytesize, 0, 0, 0, 0, ((0o10 << 12) | 0o644) << 16, offset].pack('VCCvvvvvVVVvvvvvVV') +
      name
  end
end
