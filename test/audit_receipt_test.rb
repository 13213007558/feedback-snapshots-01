# frozen_string_literal: true

require_relative 'test_helper'
require 'fileutils'
require 'json'

class AuditReceiptTest < Minitest::Test
  def setup
    @dir = ::File.join(Dir.mktmpdir('zip-audit'), 'audit')
    ::FileUtils.mkdir_p(@dir)
    @archive = ::File.join(@dir, 'archive.zip')
    @sources = ::File.join(@dir, 'sources')
    ::FileUtils.mkdir_p(@sources)
  end

  def teardown
    ::FileUtils.rm_rf(@dir)
    ::Zip.reset!
  end

  # Creates a fresh archive containing one entry per name (content is the
  # name so that the entry is real and readable back).
  def build_archive(*names)
    ::Zip::File.open(@archive, create: true) do |zf|
      names.each { |n| zf.get_output_stream(n) { |o| o.write "body of #{n}" } }
    end
  end

  def source_file(name, body = "source #{name}")
    path = ::File.join(@sources, name)
    ::File.binwrite(path, body)
    path
  end

  def kinds(receipt)
    receipt.changes.map(&:kind)
  end

  def test_audited_archive_reports_no_receipt_before_a_write
    build_archive('a.txt')
    ::Zip::File.open(@archive, audit: true) do |zf|
      zf.get_output_stream('b.txt') { |o| o.write 'b' }
      assert(zf.auditing?)
      assert_nil(zf.audit_receipt)
    end
  end

  def test_receipt_kinds_and_summary_match_the_committed_directory
    build_archive('keep.txt', 'old.txt')
    zf = ::Zip::File.new(@archive, audit: true, audit_public_names: %w[keep.txt new.txt renamed.txt])
    zf.get_output_stream('new.txt') { |o| o.write 'new' }
    zf.rename('old.txt', 'renamed.txt')
    zf.remove('keep.txt')
    zf.commit

    receipt = zf.audit_receipt
    refute_nil(receipt)
    assert_equal(%i[renamed removed added].sort, kinds(receipt).sort)
    assert_equal({ renamed: 1, removed: 1, added: 1 }, receipt.summary)
  end

  def test_receipt_version_matches_an_independent_reader
    build_archive('base.txt')
    zf = ::Zip::File.new(@archive, audit: true)
    zf.get_output_stream('added.txt') { |o| o.write 'x' }
    zf.commit

    expected = ::Zip::AuditJournal.version_for(@archive)
    refute_nil(expected)
    assert_equal(expected, zf.audit_receipt.version)

    # An independent reader can reproduce the same version from disk.
    recomputed = ::Zip::File.open(@archive) do |reader|
      description = ::Zip::AuditJournal.directory_description(reader.entries)
      "sha256:#{Digest::SHA256.hexdigest(description)}"
    end
    assert_equal(expected, recomputed)
  end

  def test_receipt_contains_no_contents
    build_archive('secret.txt')
    zf = ::Zip::File.new(@archive, audit: true, audit_public_names: %w[secret.txt])
    zf.get_output_stream('added.txt') { |o| o.write 'TOP SECRET PAYLOAD' }
    zf.commit

    serialized = zf.audit_receipt.to_json
    refute_includes serialized, 'TOP SECRET PAYLOAD'
    refute_includes serialized, 'body of secret.txt'
    parsed = ::JSON.parse(serialized)
    assert_equal(1, parsed['schema_version'])
    parsed['changes'].each do |change|
      assert_equal(%w[kind from to].sort, change.keys.sort)
    end
  end

  def test_names_are_withheld_without_a_disclosure_policy
    build_archive('base.txt')
    zf = ::Zip::File.new(@archive, audit: true)
    zf.get_output_stream('added.txt') { |o| o.write 'x' }
    zf.commit

    change = zf.audit_receipt.changes.first
    assert_equal(:added, change.kind)
    assert_nil(change.to)
  end

  def test_only_approved_names_are_disclosed
    build_archive('old.txt')
    zf = ::Zip::File.new(@archive, audit: true, audit_public_names: %w[renamed.txt])
    zf.rename('old.txt', 'renamed.txt')
    zf.commit

    change = zf.audit_receipt.changes.first
    assert_equal(:renamed, change.kind)
    assert_nil(change.from) # old name not approved
    assert_equal('renamed.txt', change.to)
  end

  def test_custom_name_filter
    build_archive('visible-1.txt', 'hidden-1.txt')
    filter = ->(name) { name.start_with?('visible') }
    zf = ::Zip::File.new(@archive, audit: true, audit_include_name: filter)
    zf.get_output_stream('visible-2.txt') { |o| o.write 'x' }
    zf.get_output_stream('hidden-2.txt') { |o| o.write 'x' }
    zf.commit

    names = zf.audit_receipt.changes.map(&:to)
    assert_equal(['visible-2.txt'], names.compact)
  end

  def test_failed_write_produces_no_new_receipt_and_leaves_archive_intact
    build_archive('base.txt')
    zf = ::Zip::File.new(@archive, audit: true)
    zf.get_output_stream('added.txt') { |o| o.write 'x' }
    zf.commit
    first_receipt = zf.audit_receipt

    before = ::File.binread(@archive)

    # Add an entry whose source disappears before the write, so the commit
    # fails while reading it.
    src = source_file('volatile.txt')
    zf.add('volatile.txt', src)
    ::File.delete(src)

    assert_raises(Errno::ENOENT) { zf.commit }

    # The archived bytes are untouched and the receipt still describes the
    # last successful write, not the failed one.
    assert_equal(before, ::File.binread(@archive))
    assert_same(first_receipt, zf.audit_receipt)
    assert_equal(::Zip::AuditJournal.version_for(@archive), zf.audit_receipt.version)
  end

  def test_second_successful_write_replaces_the_receipt
    build_archive('base.txt')
    zf = ::Zip::File.new(@archive, audit: true)
    zf.get_output_stream('one.txt') { |o| o.write '1' }
    zf.commit
    first = zf.audit_receipt

    zf.get_output_stream('two.txt') { |o| o.write '2' }
    zf.commit
    second = zf.audit_receipt

    refute_same(first, second)
    assert_equal([:added], kinds(second))
    assert_equal(::Zip::AuditJournal.version_for(@archive), second.version)
    assert_equal(%w[base.txt one.txt two.txt],
                 ::Zip::File.open(@archive) { |r| r.entries.map(&:name) }.sort)
  end

  def test_writer_failure_leaves_no_receipt_when_there_was_none
    build_archive('base.txt')
    zf = ::Zip::File.new(@archive, audit: true)
    zf.get_output_stream('added.txt') { |o| o.write 'x' }

    # Force the low-level writer to fail after entries have been staged.
    original = ::Zip::OutputStream.method(:open)
    failing = lambda do |*args, **kwargs, &blk|
      original.call(*args, **kwargs) do |zos|
        blk.call(zos)
        raise IOError, 'simulated write failure'
      end
    end

    ::Zip::OutputStream.stub(:open, failing) do
      assert_raises(IOError) { zf.commit }
    end

    assert_nil(zf.audit_receipt)
    assert_equal(%w[base.txt], ::Zip::File.open(@archive) { |r| r.entries.map(&:name) })
  end

  def test_rename_chain_is_a_single_rename
    build_archive('a.txt')
    zf = ::Zip::File.new(@archive, audit: true, audit_public_names: %w[a.txt z.txt])
    zf.rename('a.txt', 'b.txt')
    zf.rename('b.txt', 'c.txt')
    zf.rename('c.txt', 'z.txt')
    zf.commit

    changes = zf.audit_receipt.changes
    assert_equal(1, changes.length)
    assert_equal(:renamed, changes.first.kind)
    assert_equal('a.txt', changes.first.from)
    assert_equal('z.txt', changes.first.to)
  end

  def test_rewriting_same_name_content_is_not_structural
    build_archive('a.txt')
    zf = ::Zip::File.new(@archive, audit: true)
    zf.get_output_stream('a.txt') { |o| o.write 'new body' }
    zf.commit

    assert_equal([], zf.audit_receipt.changes)
    assert(zf.audit_receipt.empty?)
  end

  def test_mkdir_and_add_recursive_are_tracked
    src_dir = ::File.join(@sources, 'tree')
    ::FileUtils.mkdir_p(::File.join(src_dir, 'sub'))
    ::File.binwrite(::File.join(src_dir, 'top.txt'), 'top')
    ::File.binwrite(::File.join(src_dir, 'sub', 'deep.txt'), 'deep')

    build_archive('base.txt')
    zf = ::Zip::File.new(@archive, audit: true)
    zf.mkdir('newdir')
    zf.add_recursive(src_dir)
    zf.commit

    added = zf.audit_receipt.changes.select { |c| c.kind == :added }
    assert_equal(4, added.length) # newdir/, top.txt, sub/, sub/deep.txt
  end

  def test_buffer_write_seals_a_receipt_with_a_version
    out = ::StringIO.new
    zf = ::Zip::File.open_buffer(::StringIO.new, create: true, audit: true)
    zf.get_output_stream('one.txt') { |o| o.write '1' }
    zf.write_buffer(out)
    receipt = zf.audit_receipt

    refute_nil(receipt)
    assert_equal(::Zip::AuditJournal.version_for_buffer(out.string), receipt.version)
  end

  def test_auditing_is_off_by_default
    build_archive('a.txt')
    ::Zip::File.open(@archive) do |zf|
      refute(zf.auditing?)
      assert_nil(zf.audit_receipt)
    end
  end

  def test_block_form_receipt_is_available_after_close
    build_archive('a.txt')
    captured = nil
    ::Zip::File.open(@archive, audit: true) do |zf|
      zf.get_output_stream('b.txt') { |o| o.write 'b' }
      captured = zf
    end

    receipt = captured.audit_receipt
    refute_nil(receipt)
    assert_equal([:added], kinds(receipt))
    assert_equal(::Zip::AuditJournal.version_for(@archive), receipt.version)
  end

  def test_close_without_changes_keeps_the_last_receipt
    build_archive('a.txt')
    zf = ::Zip::File.new(@archive, audit: true)
    zf.get_output_stream('b.txt') { |o| o.write 'b' }
    zf.commit
    receipt = zf.audit_receipt

    zf.close # no further changes

    assert_same(receipt, zf.audit_receipt)
  end

  def test_new_archive_records_every_entry_as_added
    zf = ::Zip::File.new(@archive, create: true, audit: true,
                                   audit_public_names: %w[a.txt dir/])
    zf.get_output_stream('a.txt') { |o| o.write 'a' }
    zf.mkdir('dir')
    zf.commit

    receipt = zf.audit_receipt
    assert_equal(2, receipt.changes.length)
    assert(receipt.changes.all? { |c| c.kind == :added })
    assert_equal(::Zip::AuditJournal.version_for(@archive), receipt.version)
  end

  def test_receipt_to_h_shape
    receipt = ::Zip::AuditReceipt.new(
      archive_id: 'sha256:abc',
      version: 'sha256:def',
      changes: [{ kind: :added, from: nil, to: 'x' }]
    )
    assert_equal(
      {
        schema_version: 1,
        archive_id: 'sha256:abc',
        version: 'sha256:def',
        summary: { added: 1 },
        changes: [{ kind: :added, from: nil, to: 'x' }]
      },
      receipt.to_h
    )
  end
end
