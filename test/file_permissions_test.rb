# frozen_string_literal: true

require 'tmpdir'

require_relative 'test_helper'

class FilePermissionsTest < Minitest::Test
  ZIPNAME = File.join(File.dirname(__FILE__), 'umask.zip')
  FILENAME = File.join(File.dirname(__FILE__), 'umask.txt')

  def teardown
    FileUtils.rm_f(ZIPNAME)
    FileUtils.rm_f(FILENAME)
  end

  def test_current_umask
    create_files
    assert_matching_permissions FILENAME, ZIPNAME
  end

  def test_umask_000
    apply_umask(0o000) do
      create_files
    end

    assert_matching_permissions FILENAME, ZIPNAME
  end

  def test_umask_066
    apply_umask(0o066) do
      create_files
    end

    assert_matching_permissions FILENAME, ZIPNAME
  end

  def test_umask_027
    apply_umask(0o027) do
      create_files
    end

    assert_matching_permissions FILENAME, ZIPNAME
  end

  def assert_matching_permissions(expected_file, actual_file)
    assert_equal(
      ::File.stat(expected_file).mode.to_s(8).rjust(4, '0'),
      ::File.stat(actual_file).mode.to_s(8).rjust(4, '0')
    )
  end

  def create_files
    ::Zip::File.open(ZIPNAME, create: true) do |zip|
      zip.comment = 'test'
    end

    ::File.open(FILENAME, 'w') do |file|
      file << 'test'
    end
  end

  # If anything goes wrong, make sure the umask is restored.
  def apply_umask(umask)
    saved_umask = ::File.umask(umask)
    yield
  ensure
    ::File.umask(saved_umask)
  end

  def test_new_archive_with_requested_permissions
    skip 'File modes are not supported on Windows' if windows?

    ::Dir.mktmpdir do |dir|
      zipname = ::File.join(dir, 'new.zip')

      ::Zip::File.open(zipname, create: true, permissions: 0o600) do |zip|
        zip.get_output_stream('hello.txt') { |f| f.write 'hello' }
      end

      assert_equal 0o600, file_mode(zipname)
      assert_equal 'hello', ::Zip::File.open(zipname) { |zip| zip.read('hello.txt') }
    end
  end

  def test_requested_permissions_are_restrictive_while_writing
    skip 'File modes are not supported on Windows' if windows?

    ::Dir.mktmpdir do |dir|
      zipname = ::File.join(dir, 'new.zip')
      observed_mode = nil
      observing_class = Class.new(::Zip::File) do
        define_method :create_restricted_tmp_file do |tmp_filename|
          super(tmp_filename)
          observed_mode = ::File.stat(tmp_filename).mode & 0o777
        end
      end

      zf = observing_class.new(zipname, create: true, permissions: 0o644)
      zf.comment = 'test'
      zf.close

      # The staged temporary file is restrictive (0o600) from creation,
      # and the requested mode is applied to the finished archive.
      assert_equal 0o600, observed_mode
      assert_equal 0o644, file_mode(zipname)
    end
  end

  def test_update_preserves_existing_permissions
    skip 'File modes are not supported on Windows' if windows?

    ::Dir.mktmpdir do |dir|
      zipname = ::File.join(dir, 'existing.zip')
      ::Zip::File.open(zipname, create: true) do |zip|
        zip.get_output_stream('old.txt') { |f| f.write 'old' }
      end
      ::File.chmod(0o640, zipname)

      ::Zip::File.open(zipname) do |zip|
        zip.get_output_stream('new.txt') { |f| f.write 'new' }
      end

      assert_equal 0o640, file_mode(zipname)
      ::Zip::File.open(zipname) do |zip|
        assert_equal 'old', zip.read('old.txt')
        assert_equal 'new', zip.read('new.txt')
      end
    end
  end

  def test_update_with_requested_permissions
    skip 'File modes are not supported on Windows' if windows?

    ::Dir.mktmpdir do |dir|
      zipname = ::File.join(dir, 'existing.zip')
      ::Zip::File.open(zipname, create: true) do |zip|
        zip.get_output_stream('old.txt') { |f| f.write 'old' }
      end
      ::File.chmod(0o644, zipname)

      ::Zip::File.open(zipname, permissions: 0o600) do |zip|
        zip.get_output_stream('new.txt') { |f| f.write 'new' }
      end

      assert_equal 0o600, file_mode(zipname)
    end
  end

  def test_failed_commit_preserves_existing_archive_and_permissions
    skip 'File modes are not supported on Windows' if windows?

    ::Dir.mktmpdir do |dir|
      zipname = ::File.join(dir, 'existing.zip')
      ::Zip::File.open(zipname, create: true) do |zip|
        zip.get_output_stream('old.txt') { |f| f.write 'old' }
      end
      ::File.chmod(0o640, zipname)

      src_path = ::File.join(dir, 'source.txt')
      ::File.write(src_path, 'new')
      zf = ::Zip::File.new(zipname)
      zf.add('new.txt', src_path)
      # Remove the source file so that writing the staged archive fails.
      ::File.unlink(src_path)

      assert_raises(Errno::ENOENT) { zf.commit }

      # The pre-existing archive is untouched: same mode, same entries,
      # and no temporary files are left behind.
      assert_equal 0o640, file_mode(zipname)
      assert_equal ['existing.zip'], ::Dir.children(dir)
      ::Zip::File.open(zipname) do |zip|
        assert_equal ['old.txt'], zip.entries.map(&:name)
        assert_equal 'old', zip.read('old.txt')
      end
    end
  end

  def test_permissions_unsupported_on_stringio_backend
    io = StringIO.new
    zf = ::Zip::File.new(io, create: true, permissions: 0o600)
    zf.get_output_stream('a.txt') { |f| f.write 'a' }

    error = assert_raises(::Zip::PermissionsUnsupportedError) { zf.commit }

    assert_match(/does not support/, error.message)
  end

  def test_permissions_unsupported_on_write_buffer
    zf = ::Zip::File.new(StringIO.new, create: true, permissions: 0o600)
    zf.get_output_stream('a.txt') { |f| f.write 'a' }

    assert_raises(::Zip::PermissionsUnsupportedError) { zf.write_buffer }
  end

  def test_stringio_backend_without_permissions_still_commits_quietly
    io = StringIO.new
    zf = ::Zip::File.new(io, create: true)
    zf.get_output_stream('a.txt') { |f| f.write 'a' }

    assert_nil zf.commit
  end

  private

  def file_mode(path)
    ::File.stat(path).mode & 0o777
  end

  def windows?
    RUBY_PLATFORM.match?(/mswin|mingw|cygwin/)
  end
end
