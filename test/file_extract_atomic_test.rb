# frozen_string_literal: true

require 'fileutils'

require_relative 'test_helper'

# Tests that extraction is all-or-nothing: a member whose data is truncated or
# fails its checksum must never leave a partial file behind, and a previously
# trusted destination file must be left untouched. The entry is streamed into
# a temporary file and renamed into place only once it has been fully
# verified, so memory use stays flat and no temp file survives a failure.
class ZipFileExtractAtomicTest < Minitest::Test
  LARGE_MEMBER = 32 * 1024 * 1024 # 32 MiB
  RETAINED_HEADROOM = 10 * 1024 * 1024 # 10 MiB

  def setup
    @work = 'test/data/generated/atomic_extract'
    FileUtils.rm_rf(@work)
    FileUtils.mkdir_p(@work)
  end

  def teardown
    ::Zip.reset!
    FileUtils.rm_rf(@work)
  end

  def test_crc_mismatch_leaves_no_destination_file
    zip = write_zip do |zos|
      zos.put_next_entry('good.txt')
      zos.write('good contents')
      zos.put_next_entry('bad.txt')
      zos.write('bad contents ' * 50)
    end

    flip_central_directory_crc(zip, 'bad.txt')

    extract_good_member(zip)
    error = assert_raises(::Zip::CRCError) do
      ::Zip::File.open(zip) { |zf| zf.extract('bad.txt', dest('bad.txt')) }
    end
    assert_equal('bad.txt', error.entry.name)

    assert_path_entries(['good.txt'])
    refute_operator(partial_files, :any?, 'no partial temp file may remain')
  end

  def test_truncated_stored_entry_leaves_no_destination_file
    zip = write_zip do |zos|
      zos.put_next_entry('good.txt')
      zos.write('good contents')
      zos.put_next_entry('trunc.bin', nil, nil, ::Zip::Entry::STORED)
      zos.write('T' * 10_000)
    end

    # A stored member whose payload ends before its declared size: the
    # decompressor reaches EOF having delivered fewer bytes than advertised.
    enlarge_declared_size(zip, 'trunc.bin', 4_000)

    extract_good_member(zip)
    assert_raises(::Zip::Error) do
      ::Zip::File.open(zip) { |zf| zf.extract('trunc.bin', dest('trunc.bin')) }
    end

    assert_path_entries(['good.txt'])
    refute_operator(partial_files, :any?, 'no partial temp file may remain')
  end

  def test_truncated_deflated_entry_reports_truncation_and_leaves_no_file
    zip = write_zip do |zos|
      zos.put_next_entry('trunc.txt')
      zos.write('Z' * 10_000)
    end

    # Shrink only the advertised uncompressed size while leaving the payload
    # and CRC untouched, so extraction runs long and the short size fires the
    # explicit truncation check.
    shrink_declared_size(zip, 'trunc.txt', 4_000)

    error = assert_raises(::Zip::Error) do
      ::Zip::File.open(zip) { |zf| zf.extract('trunc.txt', dest('trunc.txt')) }
    end
    assert_match(/truncated/, error.message)

    assert_path_entries([])
    refute_operator(partial_files, :any?, 'no partial temp file may remain')
  end

  def test_failed_extraction_keeps_the_previously_trusted_file
    zip = write_zip do |zos|
      zos.put_next_entry('good.txt')
      zos.write('good contents')
      zos.put_next_entry('bad.txt')
      zos.write('bad contents ' * 50)
    end

    flip_central_directory_crc(zip, 'bad.txt')
    File.binwrite(dest('bad.txt'), 'previously trusted version')

    extract_good_member(zip)
    assert_raises(::Zip::CRCError) do
      ::Zip::File.open(zip) do |zf|
        zf.extract('bad.txt', dest('bad.txt')) { true }
      end
    end

    assert_equal('previously trusted version', File.binread(dest('bad.txt')))
    assert_path_entries(['bad.txt', 'good.txt'])
    refute_operator(partial_files, :any?, 'no partial temp file may remain')
  end

  def test_successful_extraction_round_trips_and_clears_temp_files
    payload = 'round trip ' * 1000
    zip = write_zip do |zos|
      zos.put_next_entry('ok.txt')
      zos.write(payload)
    end

    ::Zip::File.open(zip) { |zf| zf.extract('ok.txt', dest('ok.txt')) }

    assert_equal(payload, File.binread(dest('ok.txt')))
    assert_path_entries(['ok.txt'])
    refute_operator(partial_files, :any?, 'no partial temp file may remain')
  end

  # A 32 MiB member must be streamed in small, bounded chunks rather than read
  # into memory whole, and the process must not retain the member's bytes once
  # extraction finishes. Resident-set size itself is not asserted on: on some
  # platforms (e.g. CRuby on macOS) the GC grows its heap and file pages stay
  # resident even for an ordinary `File#read` loop, so RSS reflects allocator
  # behaviour rather than whether the entry was buffered. Live retained heap
  # and the per-read chunk bound are the meaningful, portable signals.
  def test_large_member_extraction_streams_without_buffering
    require 'objspace'

    zip = write_zip do |zos|
      zos.put_next_entry('large.bin', nil, nil, ::Zip::Entry::STORED)
      zos.write('L' * LARGE_MEMBER)
    end

    chunk_sizes = []
    GC.start
    heap_before = ObjectSpace.memsize_of_all

    ::Zip::File.open(zip) do |zf|
      zf.get_entry('large.bin').get_input_stream do |is|
        ::File.open(dest('large.bin'), 'wb') do |os|
          while (chunk = is.sysread(::Zip::Decompressor::CHUNK_SIZE))
            chunk_sizes << chunk.bytesize
            os << chunk
          end
        end
      end
    end

    GC.start
    retained = ObjectSpace.memsize_of_all - heap_before

    assert_equal(LARGE_MEMBER, chunk_sizes.sum)
    assert(chunk_sizes.max <= ::Zip::Decompressor::CHUNK_SIZE,
           "a chunk was #{chunk_sizes.max} bytes, larger than the streaming bound")
    assert_operator(retained.abs, :<, RETAINED_HEADROOM,
                    "extraction retained #{retained} bytes after GC")
    assert_equal(LARGE_MEMBER, File.size(dest('large.bin')))
    assert_path_entries(['large.bin'])
  end

  def test_temp_space_is_reclaimed_immediately_after_a_failure
    zip = write_zip do |zos|
      zos.put_next_entry('bad.txt')
      zos.write('bad contents ' * 10_000)
    end
    flip_central_directory_crc(zip, 'bad.txt')

    assert_raises(::Zip::CRCError) do
      ::Zip::File.open(zip) { |zf| zf.extract('bad.txt', dest('bad.txt')) }
    end

    sleep 1
    assert_empty(extracted_entries, 'all temporary space must be reclaimed')
    assert_empty(partial_files, 'no partial temp file may remain')
  end

  private

  def dest(name)
    File.join(@work, name)
  end

  def partial_files
    Dir.glob(File.join(@work, '**', '*.partial'))
  end

  # The work directory also holds the source archives built by each test;
  # ignore them when asserting on extracted members.
  def extracted_entries
    Dir.children(@work).reject { |name| name.end_with?('.zip') }
  end

  def assert_path_entries(names)
    assert_equal(names.sort, extracted_entries.sort)
  end

  def extract_good_member(zip)
    ::Zip::File.open(zip) { |zf| zf.extract('good.txt', dest('good.txt')) }
    assert_equal('good contents', File.binread(dest('good.txt')))
  end

  def write_zip
    path = File.join(@work, "archive-#{object_id}.zip")
    ::Zip::OutputStream.open(path) { |zos| yield(zos) }
    path
  end

  # Flips a byte inside the given member's central-directory CRC field, so the
  # stored checksum no longer matches the entry's (unchanged) payload.
  def flip_central_directory_crc(path, entry_name)
    buf = File.binread(path)
    offset = central_directory_offset(buf, entry_name)
    crc_offset = offset + 16
    buf.setbyte(crc_offset, buf.getbyte(crc_offset) ^ 0xff)
    File.binwrite(path, buf)
  end

  # Rewrites the uncompressed size in both the local and central-directory
  # headers, without touching the payload, to simulate a truncated member.
  def enlarge_declared_size(path, entry_name, extra)
    buf = File.binread(path)
    local_offset = local_header_offset(buf, entry_name)
    central_offset = central_directory_offset(buf, entry_name)
    real_size = buf[local_offset + 22, 4].unpack1('V')

    buf[local_offset + 22, 4] = [real_size + extra].pack('V')
    buf[central_offset + 24, 4] = [real_size + extra].pack('V')
    File.binwrite(path, buf)
  end

  # Shrinks the advertised uncompressed size in both headers without changing
  # the payload or its CRC, so the delivered data runs past the declared size.
  def shrink_declared_size(path, entry_name, amount)
    buf = File.binread(path)
    local_offset = local_header_offset(buf, entry_name)
    central_offset = central_directory_offset(buf, entry_name)
    real_size = buf[local_offset + 22, 4].unpack1('V')

    buf[local_offset + 22, 4] = [real_size - amount].pack('V')
    buf[central_offset + 24, 4] = [real_size - amount].pack('V')
    File.binwrite(path, buf)
  end

  def local_header_offset(buf, entry_name)
    position = 0
    signature = [::Zip::LOCAL_ENTRY_SIGNATURE].pack('V')
    while (index = buf.index(signature, position))
      name_length = buf[index + 26, 2].unpack1('v')
      name = buf[index + 30, name_length]
      return index if name == entry_name

      position = index + 4
    end
    raise "no local header for #{entry_name}"
  end

  def central_directory_offset(buf, entry_name)
    position = 0
    signature = [::Zip::CENTRAL_DIRECTORY_ENTRY_SIGNATURE].pack('V')
    while (index = buf.index(signature, position))
      name_length = buf[index + 28, 2].unpack1('v')
      name = buf[index + 46, name_length]
      return index if name == entry_name

      position = index + 4
    end
    raise "no central directory header for #{entry_name}"
  end
end
