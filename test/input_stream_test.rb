# frozen_string_literal: true

require 'stringio'
require 'tempfile'
require 'zlib'
require_relative 'test_helper'
require_relative 'helpers/assert_entry'

class ZipInputStreamTest < Minitest::Test
  include AssertEntry

  class IOLike
    extend Forwardable

    def initialize(path, mode)
      @file = File.new(path, mode)
    end

    delegate [:tell, :seek, :read, :eof?, :close] => :@file
  end

  def test_new
    zis = ::Zip::InputStream.new(TestZipFile::TEST_ZIP2.zip_name)
    assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
    assert_equal(true, zis.eof?)
    zis.close
  end

  def test_open_with_block
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
      assert_equal(true, zis.eof?)
    end
  end

  def test_open_without_block
    zis = ::Zip::InputStream.open(File.new(TestZipFile::TEST_ZIP2.zip_name, 'rb'))
    assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
  end

  def test_open_buffer_with_block
    ::Zip::InputStream.open(File.new(TestZipFile::TEST_ZIP2.zip_name, 'rb')) do |zis|
      assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
      assert_equal(true, zis.eof?)
    end
  end

  def test_open_string_io_without_block
    string_io = ::StringIO.new(::File.read(TestZipFile::TEST_ZIP2.zip_name, mode: 'rb'))
    zis = ::Zip::InputStream.open(string_io)
    assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
  end

  def test_open_string_io_with_block
    string_io = ::StringIO.new(::File.read(TestZipFile::TEST_ZIP2.zip_name, mode: 'rb'))
    ::Zip::InputStream.open(string_io) do |zis|
      assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
      assert_equal(true, zis.eof?)
    end
  end

  def test_open_buffer_without_block
    zis = ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name)
    assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
  end

  def test_open_io_like_with_block
    ::Zip::InputStream.open(IOLike.new(TestZipFile::TEST_ZIP2.zip_name, 'rb')) do |zis|
      assert_stream_contents(zis, TestZipFile::TEST_ZIP2)
      assert_equal(true, zis.eof?)
    end
  end

  def test_open_file_with_gp3bit_set
    assert_streaming_fixture('test/data/gpbit3stored.zip', %w[file1.txt file2.txt])
  end

  def test_open_file_with_gp3bit_set_created_by_osx_archive
    names = %w[1.txt __MACOSX/._1.txt 2.txt __MACOSX/._2.txt]
    assert_streaming_fixture('test/data/osx-archive.zip', names)
  end

  def test_streaming_entries_with_signed_data_descriptors
    entries = build_streaming_entries
    streaming_archive(entries, signed: true) do |path|
      assert_streaming_archive_contents(path, entries)
    end
  end

  def test_streaming_entries_with_unsigned_data_descriptors
    entries = build_streaming_entries
    streaming_archive(entries, signed: false) do |path|
      assert_streaming_archive_contents(path, entries)
    end
  end

  def test_streaming_archives_are_readable_by_the_high_level_api
    entries = build_streaming_entries
    streaming_archive(entries, signed: true) do |path|
      ::Zip::File.open(path) do |zip|
        entries.each do |name, contents, _|
          assert_equal(contents, zip.read(name))
          assert_equal(Zlib.crc32(contents), zip.get_entry(name).crc)
        end
      end
    end
  end

  def test_streaming_entries_are_aligned_for_every_read_size
    entries = build_streaming_entries
    [1, 512, 4096, 32_768].each do |read_size|
      streaming_archive(entries, signed: false) do |path|
        ::Zip::InputStream.open(path) do |zis|
          entries.each do |name, contents, _|
            entry = zis.get_next_entry
            assert_equal(name, entry.name)
            collected = +''.b
            while (chunk = zis.read(read_size))
              collected << chunk
            end
            assert_equal(contents, collected)
          end
          assert_nil(zis.get_next_entry)
        end
      end
    end
  end

  def test_streaming_entry_rejects_fake_boundary_in_payload
    entries = [
      ['a.txt', [0x04034b50].pack('V') + ('payload ' * 40), :store],
      ['b.txt', 'second ' * 30, :deflate]
    ]
    streaming_archive(entries, signed: true) do |path|
      assert_streaming_archive_contents(path, entries)
    end
  end

  def test_streaming_stored_entry_truncated_before_descriptor_raises
    entries = [['a.txt', 'x' * 5_000, :store]]
    streaming_archive(entries, signed: false) do |path|
      truncated = File.binread(path)[0, 100]
      ::Zip::InputStream.open(StringIO.new(truncated)) do |zis|
        zis.get_next_entry
        drain(zis)
        assert_raises(::Zip::Error) { zis.get_next_entry }
      end
    end
  end

  def test_streaming_read_keeps_retained_memory_bounded
    # A 3 MiB highly compressible entry inflates from a tiny payload, which would
    # blow the memory budget if the whole stream were buffered. The retained
    # window and inflater buffer must both stay bounded by chunk sizes.
    contents = ('<row><v>1</v></row>' * 200_000).b
    entries = [['big.xml', contents, :deflate]]
    streaming_archive(entries, signed: true) do |path|
      ::Zip::InputStream.open(path) do |zis|
        zis.get_next_entry
        peak_window = 0
        peak_inflater_buffer = 0
        total = 0
        while (chunk = zis.read(32_768))
          total += chunk.bytesize
          streaming_io = zis.instance_variable_get(:@streaming_io)
          peak_window = [peak_window, streaming_io.instance_variable_get(:@window).bytesize].max
          inflater_buffer = zis.instance_variable_get(:@decompressor)
                                        .instance_variable_get(:@buffer).bytesize
          peak_inflater_buffer = [peak_inflater_buffer, inflater_buffer].max
        end
        assert_equal(contents.bytesize, total)
        assert_operator(peak_window, :<=, 2 * ::Zip::Decompressor::CHUNK_SIZE)
        eight_mib = 8 * 1024 * 1024
        assert_operator(peak_window + peak_inflater_buffer, :<, eight_mib)
      end
    end
  end

  def test_open_split_archive_raises_error
    ::Zip::InputStream.open('test/data/invalid-split.zip') do |zis|
      error = assert_raises(::Zip::SplitArchiveError) do
        zis.get_next_entry
      end
      refute(error.message.empty?)
    end
  end

  def test_open_encrypted_archive_raises_error
    ::Zip::InputStream.open('test/data/zipWithEncryption.zip') do |zis|
      assert_raises(::Zip::Error) do
        zis.get_next_entry
      end
    end
  end

  def test_size_no_entry
    zis = ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name)
    assert_nil(zis.size)
  end

  def test_size_with_entry
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry
      assert_equal(123_702, zis.size)
    end
  end

  def test_get_entry_ftypes
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP4.zip_name) do |zis|
      entry = zis.get_next_entry
      assert_equal(:file, entry.ftype)

      entry = zis.get_next_entry
      assert_equal(:directory, entry.ftype)
    end
  end

  def test_incomplete_reads
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      entry = zis.get_next_entry # longAscii.txt
      assert_equal(false, zis.eof?)
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[0], entry.name)
      assert !zis.gets.empty?
      assert_equal(false, zis.eof?)
      entry = zis.get_next_entry # empty.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[1], entry.name)
      assert_equal(0, entry.size)
      assert_nil(zis.gets)
      assert_equal(true, zis.eof?)
      entry = zis.get_next_entry # empty_chmod640.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[2], entry.name)
      assert_equal(0, entry.size)
      assert_nil(zis.gets)
      assert_equal(true, zis.eof?)
      entry = zis.get_next_entry # short.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[3], entry.name)
      assert !zis.gets.empty?
      entry = zis.get_next_entry # longBinary.bin
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[4], entry.name)
      assert !zis.gets.empty?
    end
  end

  def test_incomplete_reads_from_string_io
    string_io = ::StringIO.new(::File.read(TestZipFile::TEST_ZIP2.zip_name, mode: 'rb'))
    ::Zip::InputStream.open(string_io) do |zis|
      entry = zis.get_next_entry # longAscii.txt
      assert_equal(false, zis.eof?)
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[0], entry.name)
      assert !zis.gets.empty?
      assert_equal(false, zis.eof?)
      entry = zis.get_next_entry # empty.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[1], entry.name)
      assert_equal(0, entry.size)
      assert_nil(zis.gets)
      assert_equal(true, zis.eof?)
      entry = zis.get_next_entry # empty_chmod640.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[2], entry.name)
      assert_equal(0, entry.size)
      assert_nil(zis.gets)
      assert_equal(true, zis.eof?)
      entry = zis.get_next_entry # short.txt
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[3], entry.name)
      assert !zis.gets.empty?
      entry = zis.get_next_entry # longBinary.bin
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[4], entry.name)
      assert !zis.gets.empty?
    end
  end

  def test_read_with_number_of_bytes_returns_nil_at_eof
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      entry = zis.get_next_entry # longAscii.txt
      zis.read(entry.size)
      assert_equal(true, zis.eof?)
      assert_nil(zis.read(1))
      assert_nil(zis.read(1))
    end
  end

  def test_read_with_zero_returns_empty_string
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      assert_equal('', zis.read(0))
    end
  end

  def test_rewind
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      e = zis.get_next_entry
      assert_equal(TestZipFile::TEST_ZIP2.entry_names[0], e.name)

      # Do a little reading
      buf = +''
      buf << zis.read(100)
      assert_equal(100, zis.pos)
      buf << (zis.gets || '')
      buf << (zis.gets || '')
      assert_equal(false, zis.eof?)

      zis.rewind

      buf2 = +''
      buf2 << zis.read(100)
      buf2 << (zis.gets || '')
      buf2 << (zis.gets || '')

      assert_equal(buf, buf2)

      zis.rewind
      assert_equal(false, zis.eof?)
      assert_equal(0, zis.pos)

      assert_entry(e.name, zis, e.name)
    end
  end

  def test_mix_read_and_gets
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry
      assert_equal('#!/usr/bin/env ruby', zis.gets(chomp: true))
      assert_equal(false, zis.eof?)
      assert_equal('', zis.gets(chomp: true))
      assert_equal(false, zis.eof?)
      assert_equal('$VERBOSE =', zis.read(10))
      assert_equal(false, zis.eof?)
    end
  end

  def test_ungetc
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry
      first_line = zis.gets(chomp: true)
      first_line.reverse.bytes.each { |b| zis.ungetc(b) }
      assert_equal('#!/usr/bin/env ruby', zis.gets(chomp: true))
      assert_equal('$VERBOSE =', zis.read(10))
    end
  end

  def test_readline_then_read
    ::Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry
      assert_equal("#!/usr/bin/env ruby\n", zis.readline)
      refute(zis.eof?)
      refute_empty(zis.read) # Also should not raise an error.
      assert(zis.eof?)
    end
  end

  # Remove the default value for InputStream#sysread(maxlen) for version 4
  # and remove this test.
  def test_sysread_with_no_maxlen_deflated
    Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry

      # Read with no maxlen specified. Should read the entire entry.
      buffer = zis.sysread
      assert_equal(123_702, buffer.length)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      # Now at EOF, should return empty string.
      assert_empty(zis.sysread)
    end
  end

  # Remove the default value for InputStream#sysread(maxlen) for version 4
  # and remove this test.
  def test_sysread_with_no_maxlen_stored
    Zip::InputStream.open('test/data/zipWithStoredCompression.zip') do |zis|
      zis.get_next_entry

      # Read with no maxlen specified. Should read the entire entry.
      buffer = zis.sysread
      assert_equal(1327, buffer.length)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      # Now at EOF, should return empty string.
      assert_empty(zis.sysread)
    end
  end

  def test_sysread_text_deflated
    Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name) do |zis|
      zis.get_next_entry

      # Read with no buffer specified.
      # No buffer means the returned string should be ASCII-8BIT encoded.
      buffer = zis.sysread(20)
      assert_equal("#!/usr/bin/env ruby\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      # Read with a buffer specified.
      # The buffer's encoding should be preserved and the read data should be forced to that encoding.
      buffer = +''
      output = zis.sysread(17, buffer)
      assert_equal("\n$VERBOSE = true\n", buffer)
      assert_same(buffer, output)
      assert_equal(Encoding::UTF_8, buffer.encoding)

      # Read with an ASCII-8BIT encoded buffer specified.
      buffer = +''.b
      zis.sysread(20, buffer)
      assert_equal("\nrequire 'rubyunit'\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)
    end
  end

  def test_sysread_text_stored
    Zip::InputStream.open('test/data/zipWithStoredCompression.zip') do |zis|
      zis.get_next_entry

      buffer = zis.sysread(24)
      assert_equal("\nAUTOMAKE_OPTIONS = gnu\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      buffer = +''
      zis.sysread(23, buffer)
      assert_equal("\nEXTRA_DIST = test.zip\n", buffer)
      assert_equal(Encoding::UTF_8, buffer.encoding)

      buffer = +''.b
      zis.sysread(14, buffer)
      assert_equal("\nCXXFLAGS= -g\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)
    end
  end

  def test_sysread_text_stored_encrypted
    Zip::InputStream.open(
      'test/data/zipWithStoredCompressionAndEncryption.zip',
      decrypter: Zip::TraditionalDecrypter.new('password')
    ) do |zis|
      zis.get_next_entry

      buffer = zis.sysread(24)
      assert_equal("\nAUTOMAKE_OPTIONS = gnu\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      buffer = +''
      zis.sysread(23, buffer)
      assert_equal("\nEXTRA_DIST = test.zip\n", buffer)
      assert_equal(Encoding::UTF_8, buffer.encoding)

      buffer = +''.b
      zis.sysread(14, buffer)
      assert_equal("\nCXXFLAGS= -g\n", buffer)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)
    end
  end

  def test_sysread_binary_stored
    Zip::InputStream.open('test/data/bin_stored.zip') do |zis|
      zis.get_next_entry

      buffer = zis.sysread(8)
      assert_equal([255, 254, 253, 252, 255, 254, 253, 252], buffer.bytes)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)

      buffer = +''
      zis.sysread(8, buffer)
      assert_equal([255, 254, 253, 252, 255, 254, 253, 252], buffer.bytes)
      assert_equal(Encoding::UTF_8, buffer.encoding)

      buffer = +''.b
      zis.sysread(8, buffer)
      assert_equal([255, 254, 253, 252, 255, 254, 253, 252], buffer.bytes)
      assert_equal(Encoding::ASCII_8BIT, buffer.encoding)
    end
  end

  def test_set_encoding
    Zip::InputStream.open(TestZipFile::TEST_ZIP2.zip_name, internal_encoding: Encoding::UTF_8) do |zis|
      zis.set_encoding(Encoding::UTF_8, Encoding::BINARY)
      zis.get_next_entry
      assert_equal(Encoding::BINARY, zis.readline.encoding)
    end
  end

  private

  LOCAL_HEADER_PACK = 'VvvvvvVVVvv'
  CENTRAL_DIRECTORY_PACK = 'VCCvvvvvVVVvvvvvVV'

  def build_streaming_entries
    [
      ['first.txt', 'first entry contents ' * 100, :deflate],
      ['second.txt', 'second entry contents ' * 80, :store],
      ['third.txt', 'third entry contents ' * 60, :deflate]
    ]
  end

  # Builds a zip whose local headers carry zero crc/sizes and general purpose
  # bit 3, with the metadata written to trailing data descriptors instead.
  def streaming_archive(entries, signed:)
    Tempfile.create(['streaming', '.zip'], binmode: true) do |file|
      write_streaming_archive(file, entries, signed)
      yield(file.path)
    end
  end

  def write_streaming_archive(io, entries, signed)
    central_directory = +''.b
    entries.each do |name, contents, method|
      payload = compressed_payload(contents, method)
      crc = Zlib.crc32(contents)
      local_header_offset = io.tell
      io << [0x04034b50, 20, 8, method == :store ? 0 : 8, 0, 0, 0, 0, 0,
             name.bytesize, 0].pack(LOCAL_HEADER_PACK)
      io << name
      io << payload
      if signed
        io << [0x08074b50, crc, payload.bytesize, contents.bytesize].pack('VVVV')
      else
        io << [crc, payload.bytesize, contents.bytesize].pack('VVV')
      end
      central_directory << [
        0x02014b50, 20, 0, 20, 8, method == :store ? 0 : 8, 0, 0,
        crc, payload.bytesize, contents.bytesize, name.bytesize, 0, 0, 0,
        0, 0, local_header_offset
      ].pack(CENTRAL_DIRECTORY_PACK)
      central_directory << name    end
    central_directory_offset = io.tell
    io << central_directory
    io << [0x06054b50, 0, 0, entries.size, entries.size,
           central_directory.bytesize, central_directory_offset, 0].pack('VvvvvVVv')
    io.flush
  end

  def compressed_payload(contents, method)
    return contents.dup if method == :store

    deflater = Zlib::Deflate.new(Zlib::DEFAULT_COMPRESSION, -Zlib::MAX_WBITS)
    payload = deflater.deflate(contents, Zlib::FINISH)
    deflater.close
    payload
  end

  def assert_streaming_archive_contents(path, entries)
    ::Zip::InputStream.open(path) do |zis|
      previous = nil
      entries.each do |name, contents, _|
        entry = zis.get_next_entry
        # Advancing to this entry finalizes the previous one, so its descriptor
        # metadata (crc and sizes) is now populated.
        verify_finalized(previous) if previous
        refute_nil(entry)
        assert_equal(name, entry.name)
        assert_equal(contents, zis.read)
        previous = [entry, contents]
      end
      assert_nil(zis.get_next_entry)
      verify_finalized(previous) if previous
    end
  end

  def verify_finalized(pair)
    entry, contents = pair
    assert_equal(Zlib.crc32(contents), entry.crc)
    assert_equal(contents.bytesize, entry.size)
    assert(entry.compressed_size.positive?)
  end

  def assert_streaming_fixture(path, expected_names)
    seen = []
    ::Zip::InputStream.open(path) do |zis|
      previous = nil
      while (entry = zis.get_next_entry)
        verify_finalized(previous) if previous
        contents = zis.read
        seen << entry.name
        previous = [entry, contents]
      end
      verify_finalized(previous) if previous
    end
    assert_equal(expected_names, seen)
  end

  def drain(zis)
    +''.b.tap { |out| out << zis.read(4096) until zis.eof? }
  end
end
