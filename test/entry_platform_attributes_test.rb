# frozen_string_literal: true

require_relative 'test_helper'

# Platform metadata read from the central directory must distinguish a value
# the archive actually declared (including explicit zero permissions and a DOS
# read-only flag) from attributes that could not be verified.
class ZipEntryPlatformAttributesTest < Minitest::Test
  DOS_DATE = 0x21 # 1980-01-01.

  def teardown
    ::Zip.reset!
  end

  def test_unix_entry_with_explicit_zero_permissions
    data = archive([cdir_record('zero.txt', 3, unix_attributes(0o10, 0))])

    entry = open_buffer(data).entries.first

    assert_equal(:file, entry.ftype)
    assert_equal(0, entry.unix_permissions)
    assert(entry.attributes_complete?)
    refute_nil(entry.platform_metadata[:unix_permissions])
    assert_equal(0, entry.platform_metadata[:unix_permissions])
  end

  def test_dos_entry_with_read_only_attribute
    data = archive([cdir_record('dos.txt', 0, Zip::DOS_ATTRIBUTE_READ_ONLY)])

    entry = open_buffer(data).entries.first

    assert_equal(:file, entry.ftype)
    assert_nil(entry.unix_permissions)
    assert(entry.dos_read_only?)
    assert(entry.attributes_complete?)
  end

  def test_unix_entry_with_unknown_file_type_has_no_type_or_permissions
    data = archive([cdir_record('odd.txt', 3, 0o0000)])

    entry = open_buffer(data).entries.first

    assert_nil(entry.ftype)
    assert_nil(entry.unix_permissions)
    refute(entry.attributes_complete?)
    refute(entry.platform_metadata[:type])
  end

  def test_truncated_central_directory_record_does_not_report_inferred_defaults
    # The first record declares an extra block that runs into the following
    # healthy record. It must expose no type or permissions, and the following
    # record must remain readable.
    truncated = cdir_record(
      'cut.txt', 3, unix_attributes(0o10, 0o755),
      extra: 'Ux'.b + [8].pack('v') + 'ab'.b, declared_extra_length: 8
    )
    healthy = cdir_record('good.txt', 3, unix_attributes(0o10, 0o644))
    data = archive([truncated, healthy])

    entries = open_buffer(data).entries
    damaged, intact = entries

    assert_equal(2, entries.size)
    refute(damaged.attributes_complete?)
    assert_nil(damaged.ftype)
    assert_nil(damaged.unix_permissions)

    assert_equal('good.txt', intact.name)
    assert_equal(:file, intact.ftype)
    assert_equal(0o644, intact.unix_permissions)
    assert(intact.attributes_complete?)
  end

  def test_record_truncated_at_the_external_attributes
    # Only the fixed header through the external attributes survives; the
    # local header offset field is missing. No permissions may be inferred.
    truncated = cdir_record('cut.txt', 3, unix_attributes(0o10, 0o755))[0, 42]
    healthy = cdir_record('good.txt', 3, unix_attributes(0o10, 0o644))

    entries = open_buffer(archive([truncated, healthy])).entries

    assert_equal(2, entries.size)
    refute(entries.first.attributes_complete?)
    assert_nil(entries.first.unix_permissions)
    assert_equal('good.txt', entries.last.name)
    assert(entries.last.attributes_complete?)
  end

  def test_round_trip_preserves_explicit_zero_permissions_and_dos_read_only
    data = archive([
                     cdir_record('zero.txt', 3, unix_attributes(0o10, 0)),
                     cdir_record('dos.txt', 0, Zip::DOS_ATTRIBUTE_READ_ONLY)
                   ])

    ::Dir.mktmpdir do |dir|
      path = ::File.join(dir, 'attributes.zip')
      ::File.binwrite(path, data)
      ::Zip::File.open(path) { |zip| zip.commit }

      ::Zip::File.open(path) do |zip|
        assert_equal(0, zip.get_entry('zero.txt').unix_permissions)
        assert(zip.get_entry('dos.txt').dos_read_only?)
      end
    end
  end

  def test_entry_list_preview_and_detail_agree
    data = archive([
                     cdir_record('zero.txt', 3, unix_attributes(0o10, 0)),
                     cdir_record('dos.txt', 0, Zip::DOS_ATTRIBUTE_READ_ONLY),
                     cdir_record('regular.txt', 3, unix_attributes(0o10, 0o644))
                   ])

    ::Zip::File.open_buffer(::StringIO.new(data)) do |zip|
      listed = zip.entries.to_h { |entry| [entry.name, entry.platform_metadata] }
      listed.each_key do |name|
        assert_equal(listed[name], zip.get_entry(name).platform_metadata)
      end
    end
  end

  def test_incomplete_entries_are_separated_from_healthy_ones
    truncated = cdir_record('cut.txt', 3, unix_attributes(0o10, 0o755))[0, 42]
    healthy = cdir_record('good.txt', 3, unix_attributes(0o10, 0o644))
    data = archive([truncated, healthy])

    ::Zip::File.open_buffer(::StringIO.new(data)) do |zip|
      assert_equal(2, zip.size)
      assert_equal(1, zip.incomplete_entries.size)
      crashed, intact = zip.entries
      assert_equal('good.txt', intact.name)
      assert_equal([crashed], zip.incomplete_entries)
    end
  end

  private

  def open_buffer(data)
    ::Zip::File.open_buffer(::StringIO.new(data))
  end

  def unix_attributes(file_type, permissions)
    ((file_type << 12) | permissions) << 16
  end

  def cdir_record(name, fstype, external_attributes,
                  extra: ''.b, declared_extra_length: extra.bytesize,
                  local_header_offset: 0)
    name = name.b
    [
      0x02014b50, 20, fstype, 20, 0, 0, DOS_DATE, 0, 0, 0, 0,
      name.bytesize, declared_extra_length, 0, 0, 0,
      external_attributes, local_header_offset
    ].pack('VCCvvvvvVVVvvvvvVV') + name + extra
  end

  def archive(records)
    central = records.join
    eocd = [0x06054b50, 0, 0, records.size, records.size, central.bytesize, 0, 0].pack('VvvvvVVv')
    central + eocd
  end
end
