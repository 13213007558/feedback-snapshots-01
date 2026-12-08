# frozen_string_literal: true

require 'digest'

require_relative 'test_helper'

# Regression coverage for the "raw copy" rewrite path used by
# Zip::File#commit when an existing archive is edited (for example by adding
# a directory or a new member). Copying the original compressed bytes without
# decoding them used to publish an archive that still contained a corrupt
# member. The rewrite must now verify every preserved member, name the bad
# entry, and leave the previous target file untouched.
class RawCopyIntegrityTest < Minitest::Test
  def setup
    @tmpdir = Dir.mktmpdir('zip-raw-copy-')
  end

  def teardown
    FileUtils.rm_rf(@tmpdir)
    Zip.reset!
  end

  def test_failed_raw_copy_identifies_bad_entry_and_preserves_target
    archive = File.join(@tmpdir, 'service.zip')
    original = {
      'good/deflated.txt' => "normal entry content\n" * 200,
      'bad/member.txt'    => "the member that is damaged\n" * 300,
      'good/stored.bin'   => (0...256).to_a.pack('C*') * 16
    }
    build_archive(archive, original)
    corrupt_compressed_payload(archive, 'bad/member.txt')

    digest_before = Digest::SHA256.file(archive).hexdigest
    entries_before = Zip::File.open(archive) { |zf| zf.entries.map(&:name).sort }
    dir_contents_before = Dir.children(@tmpdir).sort

    error = assert_raises(Zip::EntryIntegrityError) do
      Zip::File.open(archive) do |zf|
        zf.mkdir('added-dir/')
        zf.get_output_stream('added.txt') { |io| io.write("appended payload\n" * 20) }
      end
    end

    assert_includes(error.message, 'bad/member.txt')
    assert_kind_of(Zip::Error, error)
    assert_equal('bad/member.txt', error.entry.name)

    # The atomic commit never replaced the target: bytes and directory state
    # are exactly as they were before the attempted edit (no temp leftovers).
    assert_equal(digest_before, Digest::SHA256.file(archive).hexdigest)
    assert_equal(dir_contents_before, Dir.children(@tmpdir).sort)

    # The original target stays usable: healthy members still verify, the
    # damaged member still fails on standalone extraction, and none of the
    # attempted additions were published.
    Zip::File.open(archive) do |zf|
      assert_equal(entries_before, zf.entries.map(&:name).sort)
      assert_equal(original['good/deflated.txt'], zf.read('good/deflated.txt'))
      assert_equal(original['good/stored.bin'], zf.read('good/stored.bin'))
      assert_raises(Zip::Error) { zf.read('bad/member.txt') }
    end
  end

  def test_successful_raw_copy_rewrite_keeps_content_crc_and_appends
    archive = File.join(@tmpdir, 'healthy.zip')
    original = {
      'docs/readme.txt' => ("Lorem ipsum dolor sit amet.\n" * 500),
      'data/blob.bin'   => Random.urandom(200_000)
    }
    build_archive(archive, original)

    Zip::File.open(archive) do |zf|
      zf.mkdir('new-dir/')
      zf.get_output_stream('reports/added.txt') do |io|
        io.write("freshly appended content\n" * 25)
      end
    end

    Zip::File.open(archive) do |zf|
      assert_equal(
        ['docs/readme.txt', 'data/blob.bin', 'new-dir/', 'reports/added.txt'].sort,
        zf.entries.map(&:name).sort
      )

      original.each do |name, content|
        entry = zf.get_entry(name)
        assert_equal(content, zf.read(entry))
        assert_equal(Zlib.crc32(content) & 0xffffffff, entry.crc)
        assert_equal(content.bytesize, entry.size)
      end

      added = zf.read('reports/added.txt')
      assert_equal("freshly appended content\n" * 25, added)
      assert_equal(
        Zlib.crc32(added) & 0xffffffff,
        zf.get_entry('reports/added.txt').crc
      )
      assert(zf.get_entry('new-dir/').directory?)
    end
  end

  def test_crc_mismatch_in_raw_member_aborts_commit
    archive = File.join(@tmpdir, 'crc.zip')
    build_archive(archive, 'member.txt' => "crc protected payload\n" * 100)

    # Damage a byte of the *decompressed* content's checksum relationship by
    # flipping a compressed payload byte near the end of the stream; this
    # either breaks inflation or changes the decoded bytes/CRC.
    corrupt_compressed_payload(archive, 'member.txt', position: :tail)

    digest_before = Digest::SHA256.file(archive).hexdigest
    assert_raises(Zip::EntryIntegrityError) do
      Zip::File.open(archive) { |zf| zf.mkdir('d/') }
    end
    assert_equal(digest_before, Digest::SHA256.file(archive).hexdigest)
  end

  def test_copy_raw_entry_directly_verifies_source
    source = File.join(@tmpdir, 'source.zip')
    target = File.join(@tmpdir, 'target.zip')
    build_archive(source, 'bad.txt' => "direct raw copy test\n" * 100)
    corrupt_compressed_payload(source, 'bad.txt')

    bad_entry = Zip::File.open(source) { |zf| zf.get_entry('bad.txt') }
    assert_raises(Zip::EntryIntegrityError) do
      Zip::OutputStream.open(target) { |zos| zos.copy_raw_entry(bad_entry) }
    end
  end

  private

  def build_archive(path, members)
    Zip::OutputStream.open(path) do |zos|
      members.each do |name, content|
        method = name.end_with?('.bin') ? Zip::Entry::STORED : Zip::Entry::DEFLATED
        zos.put_next_entry(name, '', Zip::ExtraField.new, method)
        zos.write(content)
      end
    end
  end

  # Flips one byte inside the member's compressed payload using the actual
  # local header layout, so the corruption is always within the data segment.
  def corrupt_compressed_payload(path, name, position: :middle)
    payload_offset = nil
    compressed_size = nil
    Zip::File.open(path) do |zf|
      entry = zf.get_entry(name)
      compressed_size = entry.compressed_size
      File.open(path, 'rb') do |f|
        f.seek(entry.local_header_offset)
        local = Zip::Entry.read_local_entry(f)
        payload_offset = f.tell
        raise "local header for #{name} not found" unless local
      end
    end

    offset = case position
             when :tail then payload_offset + [compressed_size - 2, 1].max
             else payload_offset + compressed_size / 2
             end

    File.open(path, 'r+b') do |f|
      f.seek(offset)
      byte = f.read(1).unpack1('C')
      f.seek(offset)
      f.write([byte ^ 0xff].pack('C'))
    end
  end
end
