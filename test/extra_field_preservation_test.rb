# frozen_string_literal: true

require_relative 'test_helper'
require 'zlib'

# Regression coverage for the two extra-field locations (local header and
# central directory) carrying different records: complete unknown fields are
# preserved byte-for-byte from their own source across a re-save, while a
# record whose declared length runs past the end of its block is corruption
# and must raise Zip::Error instead of being kept as an unknown extension.
class ZipExtraFieldPreservationTest < Minitest::Test
  MTIME = 1_500_000_000
  DOS_TIME = 0x6000
  DOS_DATE = 0x4AEE

  # Local block: a complete unknown 'ZZ' record followed by a UT local
  # record carrying mtime/atime/ctime (flag 0x07).
  LOCAL_EXTRA =
    ("ZZ".b + [3].pack('v') + [1, 2, 3].pack('C*') +
     "UT".b + [13].pack('v') + [7].pack('C') +
     [MTIME, MTIME - 10, MTIME - 20].pack('lll')).freeze

  # Central block: a UT central record (flag 0x01, mtime only) followed by a
  # complete unknown 'CAFE' record.
  CDIR_EXTRA =
    ("UT".b + [5].pack('v') + [1].pack('C') + [MTIME].pack('l<') +
     "\xCA\xFE".b + [4].pack('v') + "\xDE\xAD\xBE\xEF".b).freeze

  # The same central block, but the CAFE record claims 16 data bytes while
  # only the 4 present bytes are there (the field is stored half).
  TRUNCATED_CDIR_EXTRA =
    ("UT".b + [5].pack('v') + [1].pack('C') + [MTIME].pack('l<') +
     "\xCA\xFE".b + [16].pack('v') + "\xDE\xAD\xBE\xEF".b).freeze

  def setup
    @tmpdir = Dir.mktmpdir('zip-extra-preservation')
  end

  def teardown
    FileUtils.remove_entry(@tmpdir)
    Zip.reset!
  end

  def build_archive(path, local_extra:, cdir_extra:, entries: nil)
    entries ||= [entry_spec('meta.txt', 'hello-extra-world', local_extra, cdir_extra)]
    File.open(path, 'wb') do |io|
      cdir_records = []
      offset = 0

      entries.each do |spec|
        name, content, local_block, cdir_block = spec
        crc = Zlib.crc32(content)
        local_header =
          [Zip::LOCAL_ENTRY_SIGNATURE, 20, 0, 0, DOS_TIME, DOS_DATE,
           crc, content.bytesize, content.bytesize,
           name.bytesize, local_block.bytesize].pack('VvvvvvVVVvv')
        local_blob = local_header + name.b + local_block + content.b
        io.write(local_blob)

        cdir_header =
          [Zip::CENTRAL_DIRECTORY_ENTRY_SIGNATURE, 20, 3, 20, 0, 0,
           DOS_TIME, DOS_DATE, crc, content.bytesize, content.bytesize,
           name.bytesize, cdir_block.bytesize, 0, 0, 0, 0, offset]
          .pack('VCCvvvvvVVVvvvvvVV')
        cdir_records << [cdir_header + name.b + cdir_block, local_blob.bytesize]
        offset += local_blob.bytesize
      end

      cdir_offset = io.tell
      cdir_blob = cdir_records.map(&:first).join
      io.write(cdir_blob)
      eocd =
        [Zip::CentralDirectory::END_OF_CD_SIG, 0, 0, entries.size, entries.size,
         cdir_blob.bytesize, cdir_offset, 0].pack('VvvvvVVv')
      io.write(eocd)
    end
  end

  def entry_spec(name, content, local_extra, cdir_extra)
    [name, content, local_extra, cdir_extra]
  end

  # Returns the raw local/central extra blocks of the first entry in a zip.
  def raw_extra_blocks(path)
    data = File.binread(path)
    *_, name_len, local_extra_len = data[0, Zip::LOCAL_ENTRY_STATIC_HEADER_LENGTH]
                                   .unpack('VCCvvvvVVVvv')
    local_extra = data[Zip::LOCAL_ENTRY_STATIC_HEADER_LENGTH + name_len, local_extra_len]

    cdir_offset = data.rindex([Zip::CENTRAL_DIRECTORY_ENTRY_SIGNATURE].pack('V'))
    _sig, _ver_made, _fstype, _ver_need, _gp, _method, _mtime, _mdate,
    _crc, _csize, _size, cdir_name_len, cdir_extra_len, _comment_len,
    _disk, _iattr, _eattr, _offset =
      data[cdir_offset, Zip::CDIR_ENTRY_STATIC_HEADER_LENGTH]
        .unpack('VCCvvvvvVVVvvvvvVV')
    cdir_extra =
      data[cdir_offset + Zip::CDIR_ENTRY_STATIC_HEADER_LENGTH + cdir_name_len,
           cdir_extra_len]

    { local: local_extra, cdir: cdir_extra }
  end

  def resave_with_output_stream(src, dst)
    Zip::File.open(src) do |zip_file|
      Zip::OutputStream.open(dst) do |output|
        zip_file.each { |entry| entry.write_to_zip_output_stream(output) }
      end
    end
  end

  def test_complete_unknown_fields_keep_their_source_bytes
    src = File.join(@tmpdir, 'complete.zip')
    build_archive(src, local_extra: LOCAL_EXTRA, cdir_extra: CDIR_EXTRA)

    Zip::File.open(src) do |zip_file|
      entry = zip_file.entries.first

      # The two sources are attributed separately after reopening.
      assert_equal(LOCAL_EXTRA, entry.local_extra_raw)
      assert_equal(CDIR_EXTRA, entry.cdir_extra_raw)

      unknown = entry.extra[:unknown]
      assert_equal("ZZ\x03\x00\x01\x02\x03".b, unknown.to_local_bin)
      assert_equal("\xCA\xFE\x04\x00\xDE\xAD\xBE\xEF".b, unknown.to_c_dir_bin)

      # The known UT extension is still recognised from the merged model;
      # its exact source bytes are covered by the raw-block assertions above.
      assert(entry.extra.member?(:universaltime))
      assert_equal(MTIME, entry.extra[:universaltime].mtime.to_i)

      assert_equal('hello-extra-world', zip_file.read(entry))
    end
  end

  def test_resave_via_output_stream_preserves_both_blocks_byte_for_byte
    src = File.join(@tmpdir, 'complete.zip')
    dst = File.join(@tmpdir, 'resaved-stream.zip')
    build_archive(src, local_extra: LOCAL_EXTRA, cdir_extra: CDIR_EXTRA)

    resave_with_output_stream(src, dst)

    blocks = raw_extra_blocks(dst)
    assert_equal(LOCAL_EXTRA, blocks[:local], 'local extra block changed on re-save')
    assert_equal(CDIR_EXTRA, blocks[:cdir], 'central extra block changed on re-save')

    # Reopening the re-saved archive keeps the same attribution, and another
    # re-save is idempotent.
    dst2 = File.join(@tmpdir, 'resaved-stream-2.zip')
    resave_with_output_stream(dst, dst2)
    blocks2 = raw_extra_blocks(dst2)
    assert_equal(LOCAL_EXTRA, blocks2[:local])
    assert_equal(CDIR_EXTRA, blocks2[:cdir])
  end

  def test_resave_via_file_commit_preserves_both_blocks
    src = File.join(@tmpdir, 'complete-commit.zip')
    copy = File.join(@tmpdir, 'complete-copy.zip')
    build_archive(src, local_extra: LOCAL_EXTRA, cdir_extra: CDIR_EXTRA)
    FileUtils.cp(src, copy)

    Zip::File.open(copy) { |zip_file| zip_file.comment = 'resaved' }

    blocks = raw_extra_blocks(copy)
    assert_equal(LOCAL_EXTRA, blocks[:local])
    assert_equal(CDIR_EXTRA, blocks[:cdir])

    Zip::File.open(copy) do |zip_file|
      assert_equal('resaved', zip_file.comment)
      assert_equal('hello-extra-world', zip_file.read('meta.txt'))
      entry = zip_file.get_entry('meta.txt')
      assert_equal(LOCAL_EXTRA, entry.local_extra_raw)
      assert_equal(CDIR_EXTRA, entry.cdir_extra_raw)
    end
  end

  def test_truncated_central_directory_field_is_rejected
    path = File.join(@tmpdir, 'truncated-cdir.zip')
    build_archive(path, local_extra: LOCAL_EXTRA, cdir_extra: TRUNCATED_CDIR_EXTRA)

    error = assert_raises(Zip::ExtraFieldError) { Zip::File.open(path) }
    assert_includes(error.message.downcase, 'truncated')
    assert_includes(error.message, 'central directory')

    # The central-directory preview path must surface the same corruption
    # rather than returning a partial entry set.
    assert_raises(Zip::ExtraFieldError) do
      File.open(path, 'rb') do |file|
        Zip::CentralDirectory.new.read_from_stream(file)
      end
    end

    # The class-level cdir reader must not downgrade the extra-field error
    # to nil when positioned at the central directory record.
    assert_raises(Zip::ExtraFieldError) do
      File.open(path, 'rb') do |file|
        cdir_sig = [Zip::CENTRAL_DIRECTORY_ENTRY_SIGNATURE].pack('V')
        file.seek(File.binread(path).rindex(cdir_sig))
        Zip::Entry.read_c_dir_entry(file)
      end
    end
  end

  def test_truncated_local_header_field_is_rejected
    truncated_local =
      ("ZZ".b + [3].pack('v') + [1, 2, 3].pack('C*') +
       "\xCA\xFE".b + [16].pack('v') + "\xDE\xAD\xBE\xEF".b).freeze
    path = File.join(@tmpdir, 'truncated-local.zip')
    build_archive(path, local_extra: truncated_local, cdir_extra: CDIR_EXTRA)

    error = assert_raises(Zip::ExtraFieldError) { Zip::File.open(path) }
    assert_includes(error.message, 'local header')
  end

  def test_incomplete_record_header_is_rejected
    path = File.join(@tmpdir, 'short-header.zip')
    build_archive(path, local_extra: ''.b, cdir_extra: "\x55".b)

    assert_raises(Zip::ExtraFieldError) { Zip::File.open(path) }
  end

  def test_truncated_known_field_is_rejected
    # UT record declares 13 data bytes but the block only contains 5.
    truncated_ut =
      ("UT".b + [13].pack('v') + [7].pack('C') + [MTIME].pack('l<')).freeze
    path = File.join(@tmpdir, 'truncated-known.zip')
    build_archive(path, local_extra: ''.b, cdir_extra: truncated_ut)

    assert_raises(Zip::ExtraFieldError) { Zip::File.open(path) }
  end

  def test_healthy_1000_entries_are_read_within_time_budget
    count = 1000
    path = File.join(@tmpdir, 'thousand.zip')
    entries =
      Array.new(count) do |index|
        name = format('dir%03d/file_%04d.txt', index % 20, index)
        content = ("payload-%04d-" % index) + ('x' * (index % 64))
        local_block =
          ("ZZ".b + [4 + (index % 8)].pack('v') +
           Array.new(4 + (index % 8)) { |j| (index + j) & 0xFF }.pack('C*') +
           "UT".b + [13].pack('v') + [7].pack('C') +
           [MTIME + index, MTIME + index - 1, MTIME + index - 2].pack('lll'))
        cdir_block =
          ("UT".b + [5].pack('v') + [1].pack('C') + [MTIME + index].pack('l<') +
           "\xA1\xB2".b + [6 + (index % 6)].pack('v') +
           Array.new(6 + (index % 6)) { |j| (index * 3 + j) & 0xFF }.pack('C*'))
        entry_spec(name, content, local_block, cdir_block)
      end
    build_archive(path, local_extra: '', cdir_extra: '', entries: entries)

    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    Zip::File.open(path) do |zip_file|
      assert_equal(count, zip_file.size)
      zip_file.each do |entry|
        refute_nil(entry.local_extra_raw)
        refute_nil(entry.cdir_extra_raw)
      end

      first = zip_file.entries.first
      assert_equal(entries.first[1], zip_file.read(first))
      assert_equal(entries.first[2], first.local_extra_raw)
      assert_equal(entries.first[3], first.cdir_extra_raw)
    end
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert(elapsed < 5, "1000 entries took #{format('%.3f', elapsed)}s (limit 5s)")
  end
end
