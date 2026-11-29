# frozen_string_literal: true

require_relative 'test_helper'

class DecryptionPolicyTest < Minitest::Test
  MEMBER_A = 'member_a.txt'
  MEMBER_B = 'member_b.txt'
  PASSWORD_A = 'password-a'
  PASSWORD_B = 'password-b'
  CONTENT_A = 'alpha' * 50
  CONTENT_B = 'bravo' * 70

  def setup
    @archive = build_archive
    @archive_path = ::File.join(Dir.tmpdir, "decryption-policy-#{object_id}.zip")
    ::File.binwrite(@archive_path, @archive.string)
    @requests = []
  end

  def teardown
    Zip.reset!
    ::File.unlink(@archive_path) if @archive_path && ::File.exist?(@archive_path)
  end

  def test_two_members_interleaved_read_through_zip_file
    policy = Zip::DecryptionPolicy.new(
      credentials: { MEMBER_A => PASSWORD_A, MEMBER_B => PASSWORD_B }
    )

    read_a = +''
    read_b = +''

    # A file-backed archive gives each entry its own IO handle, so the two
    # decryption streams can be consumed concurrently without sharing an
    # offset.
    Zip::File.open(@archive_path, decryption_policy: policy) do |zip|
      stream_a = zip.get_input_stream(MEMBER_A)
      stream_b = zip.get_input_stream(MEMBER_B)

      # Interleave the two members byte-by-byte to prove the streams keep
      # independent decryption state.
      until stream_a.eof? && stream_b.eof?
        read_a << stream_a.sysread(7) unless stream_a.eof?
        read_b << stream_b.sysread(11) unless stream_b.eof?
      end
    end

    assert_equal CONTENT_A, read_a
    assert_equal CONTENT_B, read_b
  end

  def test_provider_receives_only_allowed_members
    provider = lambda do |entry_name|
      @requests << entry_name
      { MEMBER_A => PASSWORD_A, MEMBER_B => PASSWORD_B }.fetch(entry_name)
    end
    policy = Zip::DecryptionPolicy.new(
      provider: provider,
      allowed_entries: [MEMBER_A, MEMBER_B]
    )

    Zip::File.open_buffer(@archive, decryption_policy: policy) do |zip|
      assert_equal CONTENT_A, zip.read(MEMBER_A)
      assert_equal CONTENT_B, zip.read(MEMBER_B)
      assert_equal CONTENT_A, zip.read(MEMBER_A)
    end

    assert_equal [MEMBER_A, MEMBER_B, MEMBER_A], @requests
  end

  def test_provider_is_never_called_for_disallowed_members
    disallowed_called = false
    provider = lambda do |entry_name|
      disallowed_called = true if entry_name == MEMBER_B
      PASSWORD_A if entry_name == MEMBER_A
    end
    policy = Zip::DecryptionPolicy.new(
      provider: provider,
      allowed_entries: [MEMBER_A]
    )

    Zip::File.open_buffer(@archive, decryption_policy: policy) do |zip|
      assert_equal CONTENT_A, zip.read(MEMBER_A)

      error = assert_raises(Zip::CredentialNotAllowedError) do
        zip.read(MEMBER_B)
      end
      assert_equal MEMBER_B, error.entry_name
    end

    refute disallowed_called
  end

  def test_failure_of_one_member_leaves_the_other_readable
    policy = Zip::DecryptionPolicy.new(
      credentials: { MEMBER_A => 'wrong-password', MEMBER_B => PASSWORD_B }
    )

    Zip::File.open_buffer(@archive, decryption_policy: policy) do |zip|
      assert_raises(Zip::Error) do
        zip.read(MEMBER_A)
      end

      # The other member still opens with its own fresh decrypter.
      assert_equal CONTENT_B, zip.read(MEMBER_B)

      # Re-opening the failing member also does not affect the healthy one.
      assert_raises(Zip::Error) { zip.read(MEMBER_A) }
      assert_equal CONTENT_B, zip.read(MEMBER_B)
    end
  end

  def test_credentials_take_precedence_over_whole_archive_decrypter
    whole_archive = Zip::TraditionalDecrypter.new('whole-archive-password')
    policy = Zip::DecryptionPolicy.new(
      credentials: { MEMBER_A => PASSWORD_A }
    )

    Zip::File.open_buffer(
      @archive, decrypter: whole_archive, decryption_policy: policy
    ) do |zip|
      assert_equal CONTENT_A, zip.read(MEMBER_A)
      # Member B has no per-member credential, so the whole-archive decrypter
      # is attempted and must fail (it holds the wrong password).
      assert_raises(Zip::Error) { zip.read(MEMBER_B) }
    end
  end

  def test_whole_archive_decrypter_still_works_without_a_policy
    archive = build_archive(PASSWORD_A, PASSWORD_A)
    decrypter = Zip::TraditionalDecrypter.new(PASSWORD_A)

    Zip::File.open_buffer(archive, decrypter: decrypter) do |zip|
      assert_equal CONTENT_A, zip.read(MEMBER_A)
      assert_equal CONTENT_B, zip.read(MEMBER_B)
    end
  end

  def test_policy_without_any_credential_keeps_password_required_error
    policy = Zip::DecryptionPolicy.new

    Zip::File.open_buffer(@archive, decryption_policy: policy) do |zip|
      error = assert_raises(Zip::Error) do
        zip.read(MEMBER_A)
      end
      assert_equal 'A password is required to decode this zip file.', error.message
    end
  end

  def test_policy_requires_allowed_entries_when_provider_given
    error = assert_raises(ArgumentError) do
      Zip::DecryptionPolicy.new(provider: ->(name) { name })
    end
    assert_equal 'allowed_entries is required when a provider is given', error.message
  end

  def test_policy_rejects_a_non_callable_provider
    error = assert_raises(ArgumentError) do
      Zip::DecryptionPolicy.new(provider: :not_callable, allowed_entries: [MEMBER_A])
    end
    assert_equal 'provider must respond to #call', error.message
  end

  def test_policy_accepts_a_ready_made_decrypter_credential
    decrypter = Zip::TraditionalDecrypter.new(PASSWORD_A)
    policy = Zip::DecryptionPolicy.new(credentials: { MEMBER_A => decrypter })

    Zip::File.open_buffer(@archive, decryption_policy: policy) do |zip|
      assert_equal CONTENT_A, zip.read(MEMBER_A)
    end
  end

  def test_input_stream_resolves_a_fresh_decrypter_per_member
    provider = lambda do |entry_name|
      @requests << entry_name
      { MEMBER_A => PASSWORD_A, MEMBER_B => PASSWORD_B }.fetch(entry_name)
    end
    policy = Zip::DecryptionPolicy.new(
      provider: provider,
      allowed_entries: [MEMBER_A, MEMBER_B]
    )

    read = {}
    Zip::InputStream.open(
      StringIO.new(@archive.string), decryption_policy: policy
    ) do |stream|
      while (entry = stream.get_next_entry)
        read[entry.name] = stream.read
      end
    end

    assert_equal({ MEMBER_A => CONTENT_A, MEMBER_B => CONTENT_B }, read)
    assert_equal [MEMBER_A, MEMBER_B], @requests
  end

  def test_policy_builds_an_aes_decrypter_from_the_entry_strength
    policy = Zip::DecryptionPolicy.new(
      credentials: { 'zip-aes-256.txt' => 'password' }
    )

    Zip::File.open('test/data/zip-aes-256.zip', decryption_policy: policy) do |zip|
      assert_equal ::File.read('test/data/zip-aes-256.txt'),
                   zip.read('zip-aes-256.txt')
    end
  end

  def test_each_resolution_builds_a_fresh_decrypter_and_never_reuses_state
    policy = Zip::DecryptionPolicy.new(
      credentials: { MEMBER_A => PASSWORD_A, MEMBER_B => PASSWORD_B }
    )

    Zip::File.open_buffer(@archive) do |zip|
      entry_a = zip.find_entry(MEMBER_A)
      entry_b = zip.find_entry(MEMBER_B)

      decrypters = [
        policy.decrypter_for(entry_a),
        policy.decrypter_for(entry_b),
        policy.decrypter_for(entry_a)
      ]

      assert_equal 3, decrypters.size
      assert_equal decrypters, decrypters.uniq
      assert(decrypters.all? { |decrypter| decrypter.is_a?(Zip::TraditionalDecrypter) })
    end
  end

  private

  def build_archive(password_a = PASSWORD_A, password_b = PASSWORD_B)
    Zip::OutputStream.write_buffer(::StringIO.new) do |out|
      out.instance_variable_set(:@encrypter, Zip::TraditionalEncrypter.new(password_a))
      out.put_next_entry(MEMBER_A)
      out.write(CONTENT_A)

      out.instance_variable_set(:@encrypter, Zip::TraditionalEncrypter.new(password_b))
      out.put_next_entry(MEMBER_B)
      out.write(CONTENT_B)
    end
  end
end
