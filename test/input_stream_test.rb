# frozen_string_literal: true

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
    ::Zip::InputStream.open('test/data/gpbit3stored.zip') do |zis|
      error = assert_raises(::Zip::StreamingError) do
        zis.get_next_entry
      end
      assert_match(/file1\.txt/, error.message)
      assert_equal('file1.txt', error.entry.name)
    end
  end

  def test_open_file_with_gp3bit_set_created_by_osx_archive
    ::Zip::InputStream.open('test/data/osx-archive.zip') do |zis|
      error = assert_raises(::Zip::StreamingError) do
        zis.get_next_entry
      end
      assert_match(/1\.txt/, error.message)
      assert_equal('1.txt', error.entry.name)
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

  def test_delivery_limit_allows_chunked_reads_up_to_the_limit
    buffer = delivery_limit_archive

    Zip::InputStream.open(StringIO.new(buffer), delivery_limit: 7) do |zis|
      assert_equal('first', zis.get_next_entry.name)

      chunks = []
      chunks << zis.read(2)
      chunks << zis.read(3)
      chunks << zis.read(3)

      assert_equal(%w[ab cde f], chunks)
      assert_equal(6, zis.bytes_delivered)
      assert_equal(6, zis.pos)
    end
  end

  def test_delivery_limit_raises_after_one_byte_short
    buffer = delivery_limit_archive

    Zip::InputStream.open(StringIO.new(buffer), delivery_limit: 5) do |zis|
      assert_equal('first', zis.get_next_entry.name)

      assert_equal('ab', zis.read(2))
      # The read that would cross the limit is cut back to what is left.
      assert_equal('cde', zis.read(4))
      assert_equal(5, zis.bytes_delivered)
      assert_equal(5, zis.pos)

      # The member has one more byte, so no further read or member open is
      # allowed to deliver it.
      error = assert_raises(::Zip::DeliveryLimitExceededError) { zis.read(1) }
      assert_equal(5, error.limit)
      assert_equal(5, error.bytes_delivered)
      assert_raises(::Zip::DeliveryLimitExceededError) { zis.get_next_entry }
    end
  end

  def test_delivery_limit_spans_members_and_is_fresh_after_reopen
    buffer = delivery_limit_archive

    Zip::InputStream.open(StringIO.new(buffer), delivery_limit: 8) do |zis|
      assert_equal('first', zis.get_next_entry.name)
      assert_equal('ab', zis.read(2))
      assert_equal('cde', zis.read(3))

      assert_equal('second', zis.get_next_entry.name)
      assert_equal('gh', zis.read(2))
      assert_equal('i', zis.read(2))
      assert_equal(8, zis.bytes_delivered)

      assert_raises(::Zip::DeliveryLimitExceededError) { zis.read(1) }
      assert_raises(::Zip::DeliveryLimitExceededError) { zis.get_next_entry }
    end

    # Closing the handle ends the preview. A new preview starts with the full
    # allowance again, and the same member can be read from its start.
    Zip::InputStream.open(StringIO.new(buffer), delivery_limit: 6) do |zis|
      assert_equal('first', zis.get_next_entry.name)
      assert_equal('abcdef', zis.read(6))
      assert_equal(6, zis.bytes_delivered)
    end
  end

  def test_delivery_limit_applies_to_line_reads
    buffer = line_delivery_limit_archive

    Zip::InputStream.open(StringIO.new(buffer), delivery_limit: 6) do |zis|
      assert_equal('first', zis.get_next_entry.name)
      assert_equal("ab\n", zis.gets)
      assert_equal('cde', zis.gets)
      assert_nil(zis.gets)
    end

    Zip::InputStream.open(StringIO.new(buffer), delivery_limit: 5) do |zis|
      assert_equal('first', zis.get_next_entry.name)
      assert_equal("ab\n", zis.gets)
      assert_equal('cd', zis.gets)
      assert_raises(::Zip::DeliveryLimitExceededError) { zis.gets }
    end
  end

  def test_delivery_limit_must_be_a_non_negative_integer
    buffer = delivery_limit_archive

    assert_raises(ArgumentError) do
      Zip::InputStream.open(StringIO.new(buffer), delivery_limit: -1)
    end
    assert_raises(ArgumentError) do
      Zip::InputStream.open(StringIO.new(buffer), delivery_limit: '1')
    end
  end

  private

  def delivery_limit_archive
    buffer = ::Zip::OutputStream.write_buffer(::StringIO.new) do |zos|
      zos.put_next_entry('first')
      zos.write('abcdef')
      zos.put_next_entry('second')
      zos.write('ghij')
    end
    buffer.string
  end

  def line_delivery_limit_archive
    buffer = ::Zip::OutputStream.write_buffer(::StringIO.new) do |zos|
      zos.put_next_entry('first')
      zos.write("ab\ncde")
    end
    buffer.string
  end
end
