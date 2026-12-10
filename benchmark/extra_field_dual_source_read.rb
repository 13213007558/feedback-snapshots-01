# frozen_string_literal: true

# Measures reading a healthy 1,000-entry archive whose local and central
# extra-field blocks carry different complete records (unknown fields plus
# Extended Timestamp fields on both sides). The acceptance budget for this
# scenario is 5 seconds wall time and at most 12 MiB of additional memory.
#
# Run with the repository's bundled Ruby:
#   .venv/bin/ruby -Ilib benchmark/extra_field_dual_source_read.rb

require 'tmpdir'
require 'zlib'
require 'objspace'
require_relative '../lib/zip'

COUNT = 1000
MTIME = 1_700_000_000
DOS_TIME = 0x6000
DOS_DATE = 0x4AEE

def build_archive(path)
  File.open(path, 'wb') do |io|
    cdir_records = []
    offset = 0

    COUNT.times do |index|
      name = format('dir%03d/file_%04d.txt', index % 20, index)
      content = ("payload-%04d-" % index) + ('x' * (index % 64))
      crc = Zlib.crc32(content)

      local_extra =
        ("ZZ".b + [4 + (index % 8)].pack('v') +
         Array.new(4 + (index % 8)) { |j| (index + j) & 0xFF }.pack('C*') +
         "UT".b + [13].pack('v') + [7].pack('C') +
         [MTIME + index, MTIME + index - 1, MTIME + index - 2].pack('lll'))
      cdir_extra =
        ("UT".b + [5].pack('v') + [1].pack('C') + [MTIME + index].pack('l<') +
         "\xA1\xB2".b + [6 + (index % 6)].pack('v') +
         Array.new(6 + (index % 6)) { |j| (index * 3 + j) & 0xFF }.pack('C*'))

      local_header =
        [Zip::LOCAL_ENTRY_SIGNATURE, 20, 0, 0, DOS_TIME, DOS_DATE,
         crc, content.bytesize, content.bytesize,
         name.bytesize, local_extra.bytesize].pack('VvvvvvVVVvv')
      local_blob = local_header + name.b + local_extra + content.b
      io.write(local_blob)

      cdir_header =
        [Zip::CENTRAL_DIRECTORY_ENTRY_SIGNATURE, 20, 3, 20, 0, 0,
         DOS_TIME, DOS_DATE, crc, content.bytesize, content.bytesize,
         name.bytesize, cdir_extra.bytesize, 0, 0, 0, 0, offset]
        .pack('VCCvvvvvVVVvvvvvVV')
      cdir_records << cdir_header + name.b + cdir_extra
      offset += local_blob.bytesize
    end

    cdir_offset = io.tell
    cdir_blob = cdir_records.join
    io.write(cdir_blob)
    io.write([Zip::CentralDirectory::END_OF_CD_SIG, 0, 0, COUNT, COUNT,
              cdir_blob.bytesize, cdir_offset, 0].pack('VvvvvVVv'))
  end
end

path = File.join(Dir.tmpdir, "zip-extra-dual-#{Process.pid}.zip")
build_archive(path)

GC.start
memory_before = ObjectSpace.memsize_of_all

started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
zip_file = Zip::File.open(path)
touched = 0
zip_file.each do |entry|
  raise "missing local extra for #{entry.name}" if entry.local_extra_raw.nil?
  raise "missing central extra for #{entry.name}" if entry.cdir_extra_raw.nil?

  entry.extra.each_value do |field|
    touched += field.to_local_bin.bytesize + field.to_c_dir_bin.bytesize if
      field.respond_to?(:to_local_bin)
  end
end
elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
memory_after = ObjectSpace.memsize_of_all
zip_file.close
File.delete(path)

memory_delta_mib = (memory_after - memory_before) / (1024.0 * 1024.0)
puts format('entries=%d touched_extra_bytes=%d elapsed_s=%.4f', COUNT, touched, elapsed)
puts format('objectspace_memory_delta_mib=%.2f (limit 12)', memory_delta_mib)

abort format('FAIL: read took %.3fs (limit 5s)', elapsed) if elapsed >= 5
abort format('FAIL: memory delta %.2f MiB (limit 12)', memory_delta_mib) if memory_delta_mib > 12
puts 'PASS: 1000 dual-source entries within time and memory budgets'
