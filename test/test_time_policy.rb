require 'common'
require 'tmpdir'
require 'fileutils'

class TestTimePolicy < Net::SCP::TestCase
  FIXED_MTIME = Time.utc(2026, 1, 1, 0, 0, 0, 123_456)
  FIXED_ATIME = Time.utc(2026, 1, 1, 0, 0, 0, 654_321)
  REMOTE_MTIME = Time.at(1_700_000_000, 111_111)
  REMOTE_ATIME = Time.at(1_700_000_010, 222_222)

  # ---------------------------------------------------------------------------
  # Policy normalization
  # ---------------------------------------------------------------------------

  def test_no_time_options_defaults_to_none_for_both_directions
    assert_equal :none, Net::SCP::TimePolicy.resolve({}, :upload).mode
    assert_equal :none, Net::SCP::TimePolicy.resolve({}, :download).mode
  end

  def test_legacy_preserve_shorthand_resolves_to_preserve_rule
    upload = Net::SCP::TimePolicy.resolve({ :preserve => true }, :upload)
    download = Net::SCP::TimePolicy.resolve({ :preserve => true }, :download)
    assert_equal :preserve, upload.mode
    assert_equal :preserve, download.mode
    assert upload.emit_times?
    assert download.request_remote_times?
    assert download.apply_received_times?
  end

  def test_direction_aliases_normalize_symbols
    assert_equal :none, Net::SCP::TimePolicy.resolve({ :upload_times => :ignore }, :upload).mode
    assert_equal :none, Net::SCP::TimePolicy.resolve({ :download_time_rule => :discard }, :download).mode
    assert_equal :preserve, Net::SCP::TimePolicy.resolve({ :download_times => :remote }, :download).mode
    assert_equal :preserve, Net::SCP::TimePolicy.resolve({ :upload_time_policy => :source }, :upload).mode
  end

  def test_time_value_becomes_fixed_pair_with_equal_times
    rule = Net::SCP::TimePolicy.resolve({ :upload_times => FIXED_MTIME }, :upload)
    assert_equal :fixed, rule.mode
    assert_equal FIXED_MTIME, rule.mtime
    assert_equal FIXED_MTIME, rule.atime
    assert rule.emit_times?
  end

  def test_array_pair_and_t_order_array
    pair = Net::SCP::TimePolicy.resolve({ :download_times => [FIXED_MTIME, FIXED_ATIME] }, :download)
    assert_equal FIXED_MTIME, pair.mtime
    assert_equal FIXED_ATIME, pair.atime

    t_order = Net::SCP::TimePolicy.resolve(
      { :upload_time_rule => [1_700_000_000, 123_456, 1_700_000_010, 654_321] }, :upload)
    assert_equal Time.at(1_700_000_000, 123_456), t_order.mtime
    assert_equal Time.at(1_700_000_010, 654_321), t_order.atime
    assert_equal "T1700000000 123456 1700000010 654321\n", t_order.wire_directive
  end

  def test_hash_rule_accepts_symbol_and_string_keys
    symbol_hash = Net::SCP::TimePolicy.resolve(
      { :download_time_rule => { :mtime => FIXED_MTIME, :atime => FIXED_ATIME } }, :download)
    assert_equal FIXED_MTIME, symbol_hash.mtime
    assert_equal FIXED_ATIME, symbol_hash.atime

    string_hash = Net::SCP::TimePolicy.resolve(
      { :upload_times => { 'mtime' => FIXED_MTIME, 'atime' => FIXED_ATIME } }, :upload)
    assert_equal FIXED_MTIME, string_hash.mtime
    assert_equal FIXED_ATIME, string_hash.atime
  end

  def test_unified_policy_object_carries_both_directions
    policy = Net::SCP::TimePolicy.new(
      :upload => { :mtime => FIXED_MTIME, :atime => FIXED_ATIME },
      :download => :ignore)
    assert policy.complete?
    assert_equal :fixed, policy.rule_for(:upload).mode
    assert_equal :none, policy.rule_for(:download).mode
    assert_same policy, Net::SCP::TimePolicy.from_options(:time_policy => policy)
  end

  def test_bare_declared_rule_is_incomplete_with_code
    error = assert_raises(Net::SCP::TimePolicyError) do
      Net::SCP::TimePolicy.resolve({ :upload_times => :declared }, :upload)
    end
    assert_equal :missing_declared_times, error.code
    assert_equal %i[mtime atime], error.missing
    assert_kind_of Net::SCP::Error, error
  end

  def test_declared_hash_without_times_is_incomplete
    error = assert_raises(Net::SCP::TimePolicyError) do
      Net::SCP::TimePolicy.resolve({ :download_time_rule => { :mode => :fixed } }, :download)
    end
    assert_equal :missing_declared_times, error.code
  end

  def test_unified_policy_missing_requested_direction_is_incomplete_scope
    error = assert_raises(Net::SCP::TimePolicyError) do
      Net::SCP::TimePolicy.resolve({ :time_policy => { :upload => FIXED_MTIME } }, :download)
    end
    assert_equal :incomplete_scope, error.code
    assert_equal [:download], error.missing
  end

  def test_unknown_rule_spec_raises_recognizable_error
    error = assert_raises(Net::SCP::TimePolicyError) do
      Net::SCP::TimePolicy.resolve({ :upload_times => Object.new }, :upload)
    end
    assert_equal :invalid_time_rule, error.code
  end

  # ---------------------------------------------------------------------------
  # Upload wire behavior with the scripted Net::SSH::Test channel
  # ---------------------------------------------------------------------------

  def test_upload_fixed_rule_writes_declared_times_not_source_times
    content = 'build artifact'
    prepare_file('/path/to/local.sh', content, 0o755, Time.at(9_999_999_999, 111), Time.at(9_999_999_000, 222))

    expect_scp_session '-t -p /path/to/remote.sh' do |channel|
      channel.gets_ok
      channel.sends_data "T1767225600 123456 1767225610 654321\n"
      channel.gets_ok
      channel.sends_data "C0755 #{content.bytesize} local.sh\n"
      channel.gets_ok
      channel.sends_data content
      channel.sends_ok
      channel.gets_ok
    end

    assert_scripted do
      scp.upload!('/path/to/local.sh', '/path/to/remote.sh',
                  :upload_times => { :mtime => Time.at(1_767_225_600, 123_456),
                                     :atime => Time.at(1_767_225_610, 654_321) })
    end
  end

  def test_upload_shared_policy_with_none_rule_sends_no_time_record_or_p_flag
    content = 'data'
    prepare_file('/path/to/local.txt', content, 0o644, Time.now, Time.now)
    policy = Net::SCP::TimePolicy.new(:upload => :ignore, :download => :ignore)

    expect_scp_session '-t /path/to/remote.txt' do |channel|
      channel.gets_ok
      channel.sends_data "C0644 #{content.bytesize} local.txt\n"
      channel.gets_ok
      channel.sends_data content
      channel.sends_ok
      channel.gets_ok
    end

    assert_scripted { scp.upload!('/path/to/local.txt', '/path/to/remote.txt', :time_policy => policy) }
  end

  def test_incomplete_upload_policy_raises_before_opening_channel
    session = stub('session', :logger => nil)
    session.expects(:open_channel).never
    scp = Net::SCP.new(session)

    error = assert_raises(Net::SCP::TimePolicyError) do
      scp.upload!(StringIO.new('x'), '/path/to/remote.txt', :upload_times => :declared)
    end
    assert_equal :missing_declared_times, error.code
  end

  def test_incomplete_shared_policy_on_download_raises_before_opening_channel
    session = stub('session', :logger => nil)
    session.expects(:open_channel).never
    scp = Net::SCP.new(session)

    error = assert_raises(Net::SCP::TimePolicyError) do
      scp.download!('/path/to/remote.txt', '/tmp/local.txt',
                    :time_policy => Net::SCP::TimePolicy.new(:upload => FIXED_MTIME))
    end
    assert_equal :incomplete_scope, error.code
    assert_equal [:download], error.missing
  end

  # ---------------------------------------------------------------------------
  # Download disk behavior against real temporary files
  # ---------------------------------------------------------------------------

  def test_download_ignore_rule_receives_t_but_never_utimes_the_file
    Dir.mktmpdir('net-scp-policy-test') do |dir|
      dest = File.join(dir, 'artifact.sh')
      old_umask = File.umask(0o022)
      begin
        expect_scp_session '-f /path/to/artifact.sh' do |channel|
          channel.sends_ok
          channel.gets_data "T#{REMOTE_MTIME.to_i} #{REMOTE_MTIME.usec} " \
                            "#{REMOTE_ATIME.to_i} #{REMOTE_ATIME.usec}\n"
          channel.sends_ok
          channel.gets_data "C0755 12 artifact.sh\n"
          channel.sends_ok
          channel.gets_data '0123456789ab'
          channel.gets_ok
          channel.sends_ok
        end

        File.expects(:utime).never
        assert_scripted do
          scp.download!('/path/to/artifact.sh', dest, :download_times => :ignore)
        end

        assert_equal '0123456789ab', File.binread(dest)
        assert_equal 0o755, File.stat(dest).mode & 0o777
        assert_operator File.mtime(dest).to_i, :>, Time.now.to_i - 300
        assert_not_equal REMOTE_MTIME.to_i, File.mtime(dest).to_i
      ensure
        File.umask(old_umask)
      end
    end
  end

  def test_download_preserve_rule_writes_received_remote_times_to_real_file
    Dir.mktmpdir('net-scp-policy-test') do |dir|
      dest = File.join(dir, 'artifact.sh')
      old_umask = File.umask(0o022)
      begin
        expect_scp_session '-f -p /path/to/artifact.sh' do |channel|
          channel.sends_ok
          channel.gets_data "T#{REMOTE_MTIME.to_i} #{REMOTE_MTIME.usec} " \
                            "#{REMOTE_ATIME.to_i} #{REMOTE_ATIME.usec}\n"
          channel.sends_ok
          channel.gets_data "C0755 4 artifact.sh\n"
          channel.sends_ok
          channel.gets_data 'abcd'
          channel.gets_ok
          channel.sends_ok
        end

        assert_scripted do
          scp.download!('/path/to/artifact.sh', dest, :download_times => :preserve)
        end

        assert_equal 'abcd', File.binread(dest)
        assert_equal 0o755, File.stat(dest).mode & 0o777
        assert_equal REMOTE_MTIME, File.mtime(dest)
        assert_equal REMOTE_ATIME, File.atime(dest)
      ensure
        File.umask(old_umask)
      end
    end
  end

  def test_download_fixed_rule_writes_declared_times_instead_of_remote_t
    Dir.mktmpdir('net-scp-policy-test') do |dir|
      dest = File.join(dir, 'artifact.sh')
      old_umask = File.umask(0o022)
      begin
        expect_scp_session '-f /path/to/artifact.sh' do |channel|
          channel.sends_ok
          channel.gets_data "T#{REMOTE_MTIME.to_i} #{REMOTE_MTIME.usec} " \
                            "#{REMOTE_ATIME.to_i} #{REMOTE_ATIME.usec}\n"
          channel.sends_ok
          channel.gets_data "C0755 4 artifact.sh\n"
          channel.sends_ok
          channel.gets_data 'abcd'
          channel.gets_ok
          channel.sends_ok
        end

        assert_scripted do
          scp.download!('/path/to/artifact.sh', dest,
                       :download_times => { :mtime => FIXED_MTIME, :atime => FIXED_ATIME })
        end

        assert_equal 'abcd', File.binread(dest)
        assert_equal 0o755, File.stat(dest).mode & 0o777
        assert_equal FIXED_MTIME, File.mtime(dest)
        assert_equal FIXED_ATIME, File.atime(dest)
        assert_not_equal REMOTE_MTIME.to_i, File.mtime(dest).to_i
      ensure
        File.umask(old_umask)
      end
    end
  end
end
