require 'test/unit'
require_relative 'scope_acceptance'

class TestScope < Test::Unit::TestCase
  def test_full_acceptance_scenario_with_channel_double_and_temp_trees
    report = ScopeAcceptance::Runner.new.run
    unless report.passed?
      report.entries.reject { |entry| entry[:ok] }.each do |entry|
        puts "FAILED #{entry[:section]} / #{entry[:label]}: #{entry[:detail]}"
      end
    end
    assert report.passed?, 'scope acceptance scenario had failing checks'
  end

  def test_registration_matches_actual_pairs_not_display_names
    scope = Net::SCP::Scope.new
    scope.register('/tree/alpha/same.txt', '/remote/alpha/same.txt', direction: :upload)

    approved = entry(:upload, :file, '/tree/alpha/same.txt', '/remote/alpha/same.txt', 'same.txt')
    same_basename_other_subdir = entry(:upload, :file, '/tree/beta/same.txt', '/remote/beta/same.txt', 'same.txt')
    same_target_different_source = entry(:upload, :file, '/tree/decoy/same.txt', '/remote/alpha/same.txt', 'same.txt')

    assert scope.allows?(approved)
    refute scope.allows?(same_basename_other_subdir)
    refute scope.allows?(same_target_different_source)
  end

  def test_directory_registration_approves_whole_subtree_on_both_sides
    scope = Net::SCP::Scope.new
    scope.register('/srv/archive/alpha', '/local/dst/archive/alpha', direction: :download)

    assert scope.allows?(entry(:download, :directory, '/srv/archive/alpha', '/local/dst/archive/alpha', 'alpha'))
    assert scope.allows?(entry(:download, :file, '/srv/archive/alpha/sub/x.txt', '/local/dst/archive/alpha/sub/x.txt', 'x.txt'))
    refute scope.allows?(entry(:download, :file, '/srv/archive/beta/same.txt', '/local/dst/archive/beta/same.txt', 'same.txt'))
  end

  def test_direction_is_binding
    scope = Net::SCP::Scope.new
    scope.register('/local/a', '/remote/a', direction: :upload)

    assert scope.allows?(entry(:upload, :file, '/local/a', '/remote/a', 'a'))
    refute scope.allows?(entry(:download, :file, '/remote/a', '/local/a', 'a'))
  end

  def test_callable_approver_supports_entry_and_pair_arguments
    pair_lambda = Net::SCP::Scope.new(->(source, target) { source.include?('alpha') && target.include?('alpha') })
    entry_block = Net::SCP::Scope.new { |candidate| candidate.name == 'ok.txt' }

    alpha = entry(:upload, :file, '/tree/alpha/f', '/r/alpha/f', 'f')
    beta = entry(:upload, :file, '/tree/beta/f', '/r/beta/f', 'f')
    assert pair_lambda.allows?(alpha)
    refute pair_lambda.allows?(beta)
    assert entry_block.allows?(entry(:upload, :file, 's', 't', 'ok.txt'))
    refute entry_block.allows?(entry(:upload, :file, 's', 't', 'bad.txt'))
  end

  def test_array_and_hash_rules_and_scope_coercion
    array_scope = Net::SCP::Scope.new([['/a', '/r/a'], ['/b', '/r/b']])
    assert array_scope.allows?(entry(:upload, :file, '/a', '/r/a', 'a'))
    refute array_scope.allows?(entry(:upload, :file, '/c', '/r/c', 'c'))

    hash_scope = Net::SCP::Scope.new({ '/d' => '/r/d' })
    assert hash_scope.allows?(entry(:upload, :file, '/d', '/r/d', 'd'))

    scp = Net::SCP.new(ScopeAcceptance::FakeSession.new)
    coerced = scp.send(:coerce_scope, [['/a', '/r/a']])
    assert_kind_of Net::SCP::Scope, coerced
    assert_nil scp.send(:coerce_scope, nil)
    assert_raises(ArgumentError) { scp.send(:coerce_scope, 42) }
  end

  def test_non_strict_denied_top_level_io_is_reported_and_transfers_nothing
    Dir.mktmpdir('scope-unit-') do |tmp|
      io = StringIO.new('caller owned payload')
      scope = Net::SCP::Scope.new
      session = ScopeAcceptance::FakeSession.new
      scp = Net::SCP.new(session)
      peer = ScopeAcceptance::UploadPeer.new(File.join(tmp, 'remote'))
      channel = scp.upload(io, '/virtual/same.txt', scope: scope)
      ScopeAcceptance::Runner.new.drive_channel(channel, peer)

      assert_nil channel.process_error
      assert_nil channel.close_error
      assert channel.sent_events.empty?
      decision = channel[:scope_decisions].first
      refute decision.allowed?
      assert_equal 'same.txt', decision.entry.name
      assert !io.closed?
    end
  end

  def test_strict_scope_raises_scope_error_after_finish
    Dir.mktmpdir('scope-unit-strict-') do |tmp|
      io = StringIO.new('caller owned payload')
      scope = Net::SCP::Scope.new(strict: true)
      session = ScopeAcceptance::FakeSession.new
      scp = Net::SCP.new(session)
      peer = ScopeAcceptance::UploadPeer.new(File.join(tmp, 'remote'))
      channel = scp.upload(io, '/virtual/same.txt', scope: scope)
      ScopeAcceptance::Runner.new.drive_channel(channel, peer)

      assert_kind_of Net::SCP::ScopeError, channel.process_error || channel.close_error
      assert_match(/scope rejected 1 member/, (channel.process_error || channel.close_error).message)
      assert !io.closed?
    end
  end

  def test_scope_strict_option_flag_makes_rejection_fatal_without_mutating_scope
    Dir.mktmpdir('scope-unit-flag-') do |tmp|
      io = StringIO.new('caller owned payload')
      scope = Net::SCP::Scope.new
      session = ScopeAcceptance::FakeSession.new
      scp = Net::SCP.new(session)
      peer = ScopeAcceptance::UploadPeer.new(File.join(tmp, 'remote'))
      channel = scp.upload(io, '/virtual/same.txt', :scope => scope, :scope_strict => true)
      ScopeAcceptance::Runner.new.drive_channel(channel, peer)

      assert_kind_of Net::SCP::ScopeError, channel.process_error || channel.close_error
      refute scope.strict?, 'per-call :scope_strict must not mutate the shared scope'
      assert !io.closed?
    end
  end

  private

  def entry(direction, kind, source, target, name, io: nil)
    Net::SCP::Scope::Entry.new(
      :direction => direction, :kind => kind, :source => source,
      :target => target, :name => name, :io => io
    )
  end
end
