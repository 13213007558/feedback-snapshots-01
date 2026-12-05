# frozen_string_literal: true
require 'net/pop'
require 'test/unit'
require 'digest/md5'
require 'socket'

class TestPOP < Test::Unit::TestCase
  def setup
    @users = {'user' => 'pass' }
    @ok_user = 'user'
    @stamp_base = "#{$$}.#{Time.now.to_i}@localhost"
  end

  def test_pop_auth_ok
    pop_test(false) do |pop|
      assert_instance_of Net::POP3, pop
      assert_nothing_raised do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_pop_auth_ng
    pop_test(false) do |pop|
      assert_instance_of Net::POP3, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, 'bad password')
      end
    end
  end

  def test_apop_ok
    pop_test(@stamp_base) do |pop|
      assert_instance_of Net::APOP, pop
      assert_nothing_raised do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_apop_ng
    pop_test(@stamp_base) do |pop|
      assert_instance_of Net::APOP, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, 'bad password')
      end
    end
  end

  def test_apop_invalid
    pop_test("\x80"+@stamp_base) do |pop|
      assert_instance_of Net::APOP, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_apop_invalid_at
    pop_test(@stamp_base.sub('@', '.')) do |pop|
      assert_instance_of Net::APOP, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_pop_user_crlf_injection
    pop_test(false) do |pop|
      assert_raise ArgumentError do
        pop.start("user\r\nDELE 1", @users[@ok_user])
      end
    end
  end

  def test_pop_pass_crlf_injection
    pop_test(false) do |pop|
      assert_raise ArgumentError do
        pop.start(@ok_user, "pass\r\nDELE 1")
      end
    end
  end

  def test_apop_crlf_injection
    pop_test(@stamp_base) do |pop|
      assert_raise ArgumentError do
        pop.start("user\r\nDELE 1", @users[@ok_user])
      end
    end
  end

  def test_popmail
    # totally not representative of real messages, but
    # enough to test frozen bugs
    lines = [ "[ruby-core:85210]" , "[Bug #14416]" ].freeze
    command = Object.new
    command.instance_variable_set(:@lines, lines)

    def command.retr(n)
      @lines.each { |l| yield "#{l}\r\n" }
    end

    def command.top(number, nl)
      @lines.each do |l|
        yield "#{l}\r\n"
        break if (nl -= 1) <= 0
      end
    end

    net_pop = :unused
    popmail = Net::POPMail.new(1, 123, net_pop, command)
    res = popmail.pop
    assert_equal "[ruby-core:85210]\r\n[Bug #14416]\r\n", res
    assert_not_predicate res, :frozen?

    res = popmail.top(1)
    assert_equal "[ruby-core:85210]\r\n", res
    assert_not_predicate res, :frozen?
  end

  # --- UIDL-approved deletion -------------------------------------------

  FakeMail = Struct.new(:uid, :deleted)

  # A minimal POP3 peer over a socketpair.  DELETE marks only take effect
  # when QUIT is accepted, and every received command is recorded.
  class FakePOPPeer
    def initialize(mailbox, fail_dele_at: nil, rset_reply: :ok,
                   quit_reply: :ok)
      @mailbox = mailbox.map {|uid| FakeMail.new(uid, false) }
      @fail_dele_at = fail_dele_at
      @rset_reply = rset_reply
      @quit_reply = quit_reply
      @commands = []
    end

    attr_reader :commands

    def serve(client)
      client.write "+OK fake ready\r\n"
      while line = client.gets
        line = line.chomp
        @commands << line
        case line
        when /\AUSER /, /\APASS /
          client.write "+OK\r\n"
        when /\AUIDL\z/
          client.write "+OK\r\n"
          @mailbox.each_with_index do |mail, index|
            client.write "#{index + 1} #{mail.uid}\r\n"
          end
          client.write ".\r\n"
        when /\ASTAT\z/
          live = @mailbox.count {|mail| !mail.deleted }
          client.write "+OK #{live} 0\r\n"
        when /\ALIST\z/
          client.write "+OK\r\n"
          @mailbox.each_with_index do |mail, index|
            client.write "#{index + 1} 1\r\n" unless mail.deleted
          end
          client.write ".\r\n"
        when /\ADELE (\d+)\z/
          number = $1.to_i
          if @fail_dele_at == number
            client.write "-ERR refused\r\n"
          elsif mail = @mailbox[number - 1]
            mail.deleted = true
            client.write "+OK\r\n"
          else
            client.write "-ERR no such message\r\n"
          end
        when /\ARSET\z/
          case @rset_reply
          when :ok
            @mailbox.each {|mail| mail.deleted = false }
            client.write "+OK\r\n"
          when :failure
            client.write "-ERR rset refused\r\n"
          when :drop
            return
          end
        when /\AQUIT\z/
          case @quit_reply
          when :ok
            @mailbox.reject! {|mail| mail.deleted }
            client.write "+OK bye\r\n"
          when :failure
            client.write "-ERR quit refused\r\n"
          when :drop
            return
          end
          return
        else
          client.write "-ERR unknown\r\n"
        end
      end
    end

    def remaining_uids
      @mailbox.map(&:uid)
    end
  end

  # Test-only transport override.  It is prepended to Net::POP3 so the
  # objects remain genuine Net::POP3/Net::APOP instances while the
  # socketpair substitutes for a TCP listener.  Only active while the
  # class-level factory is set, so production behaviour is untouched.
  module SocketPairTransport
    class << self
      attr_accessor :factory
    end

    def do_start(account, password)   # :nodoc:
      factory = SocketPairTransport.factory
      return super unless factory
      client, @socket_server_thread = factory.call
      @socket = Net::InternetMessageIO.new(
        client, read_timeout: @read_timeout, debug_output: @debug_output
      )
      @command = Net::POP3Command.new(@socket)
      if apop?
        @command.apop(account, password)
      else
        @command.auth(account, password)
      end
      @started = true
    ensure
      if factory && !@started
        client.close if client
        @socket = nil
        @command = nil
      end
    end
    private :do_start
  end
  Net::POP3.prepend(SocketPairTransport)

  class FakePOPRun
    attr_reader :result, :error, :commands, :remaining_uids

    def initialize(mailbox, approved, **options)
      peer = FakePOPPeer.new(mailbox, **options)
      factory = lambda do
        client, server = Socket.pair(:UNIX, :STREAM, 0)
        thread = Thread.start do
          begin
            peer.serve(server)
          ensure
            server.close rescue nil
          end
        end
        [client, thread]
      end
      save = SocketPairTransport.factory
      SocketPairTransport.factory = factory
      pop = Net::POP3.new('unused.example', 110)
      begin
        @result = pop.delete_by_uidl(approved, 'user', 'pass')
      rescue => err
        @error = err
      ensure
        SocketPairTransport.factory = save
        @commands = peer.commands.dup
        @remaining_uids = peer.remaining_uids
        thread = pop.instance_variable_get(:@socket_server_thread)
        thread.join(2) if thread
      end
    end
  end

  def uidl_run(mailbox, approved, **options)
    FakePOPRun.new(mailbox, approved, **options)
  end

  def assert_uidl_prefix(run, expected_dele)
    assert_equal ['USER user', 'PASS pass', 'UIDL'] +
                 expected_dele.map {|number| "DELE #{number}" },
                 run.commands.first(3 + expected_dele.size),
                 "commands were #{run.commands.inspect}"
  end

  def test_uidl_delete_normal_completion_after_reorder
    # Approved from one listing; the reopened session lists B before A.
    run = uidl_run(%w[uid-b uid-a uid-c], %w[uid-a uid-b])

    assert_nil run.error
    assert_equal :committed, run.result.stage
    assert_predicate run.result, :committed?
    assert_equal [2, 1], run.result.marked
    assert_equal %w[uid-a uid-b], run.result.approved_uids
    assert_equal %w[uid-c], run.result.remaining_uids
    assert_predicate run.result, :remaining_uids_known?
    assert_equal true, run.result.quit_confirmed

    assert_uidl_prefix(run, [2, 1])
    assert_equal ['QUIT'], run.commands.last(1)
    assert_equal %w[uid-c], run.remaining_uids
  end

  def test_uidl_delete_first_mark_rejected_leaves_mailbox_intact
    run = uidl_run(%w[uid-b uid-a uid-c], %w[uid-a], fail_dele_at: 2)

    assert_nil run.error
    assert_equal :mark_rejected, run.result.stage
    refute_predicate run.result, :committed?
    assert_equal [], run.result.marked
    assert_equal %w[uid-b uid-a uid-c], run.remaining_uids
    assert_uidl_prefix(run, [2])
    assert_equal ['QUIT'], run.commands.last(1)
    assert_equal %w[uid-b uid-a uid-c], run.result.remaining_uids
    assert_predicate run.result, :remaining_uids_known?
  end

  def test_uidl_delete_second_mark_fails_then_rset_withdraws_group
    # A is marked first (session number 2); B is second and is refused
    # (session number 1).
    run = uidl_run(%w[uid-b uid-a uid-c], %w[uid-a uid-b],
                   fail_dele_at: 1, rset_reply: :ok)

    assert_nil run.error
    assert_equal :withdrawn, run.result.stage
    refute_predicate run.result, :committed?
    assert_predicate run.result, :rollback_confirmed?
    assert_equal [2], run.result.marked
    assert_equal [2], run.result.withdrawn
    assert_equal true, run.result.quit_confirmed

    assert_uidl_prefix(run, [2, 1])
    assert_equal %w[RSET QUIT], run.commands.last(2)
    assert_equal %w[uid-b uid-a uid-c], run.remaining_uids
  end

  def test_uidl_delete_rset_refused_does_not_quit_with_remaining_marks
    run = uidl_run(%w[uid-b uid-a uid-c], %w[uid-a uid-b],
                   fail_dele_at: 1, rset_reply: :failure)

    assert_nil run.error
    assert_equal :rollback_failed, run.result.stage
    refute_predicate run.result, :committed?
    refute_predicate run.result, :rollback_confirmed?

    assert_uidl_prefix(run, [2, 1])
    # QUIT is deliberately not sent: the mark for A is still active.
    assert_equal false, run.commands.include?('QUIT')
    assert_nil run.result.quit_confirmed
    # No QUIT was sent, so the deletions are known not to be committed.
    assert_equal false, run.result.committed
  end

  def test_uidl_delete_quit_lost_after_confirmed_rset_keeps_withdrawal
    run = uidl_run(%w[uid-b uid-a uid-c], %w[uid-a uid-b],
                   fail_dele_at: 1, rset_reply: :ok, quit_reply: :drop)

    assert_nil run.error
    # RSET already settled this group; the missing QUIT reply only
    # affects the session end, not the withdrawal.
    assert_equal :withdrawn, run.result.stage
    assert_predicate run.result, :rollback_confirmed?
    refute_predicate run.result, :committed?
    assert_nil run.result.quit_confirmed
    assert_equal %w[uid-b uid-a uid-c], run.remaining_uids

    assert_equal %w[RSET QUIT], run.commands.last(2)
    assert_predicate run.result, :remaining_uids_known?
    assert_equal %w[uid-b uid-a uid-c], run.result.remaining_uids
  end

  def test_uidl_delete_quit_reply_interrupted_reports_unknown_commit
    run = uidl_run(%w[uid-b uid-a uid-c], %w[uid-a uid-b],
                   quit_reply: :drop)

    assert_nil run.error
    assert_equal :unknown, run.result.stage
    assert_nil run.result.committed
    assert_predicate run.result, :commit_unknown?
    assert_nil run.result.quit_confirmed
    assert_equal [2, 1], run.result.marked
    refute_predicate run.result, :remaining_uids_known?

    assert_uidl_prefix(run, [2, 1])
    assert_equal ['QUIT'], run.commands.last(1)
    # The client must not claim an outcome.  The stand-in did not commit
    # because it never read a closing reply, which is recorded separately.
    assert_equal %w[uid-b uid-a uid-c], run.remaining_uids
  end

  def test_delete_by_uidl_class_entry_opens_its_own_session
    peer = FakePOPPeer.new(%w[uid-b uid-a uid-c])
    peer_thread = nil
    factory = lambda do
      client, server = Socket.pair(:UNIX, :STREAM, 0)
      peer_thread = Thread.start do
        begin
          peer.serve(server)
        ensure
          server.close rescue nil
        end
      end
      [client, peer_thread]
    end
    save = SocketPairTransport.factory
    SocketPairTransport.factory = factory
    result = nil
    begin
      result = Net::POP3.delete_by_uidl(
        'unused.example', 110, 'user', 'pass', %w[uid-a uid-b]
      )
    ensure
      SocketPairTransport.factory = save
      peer_thread.join(2) if peer_thread
    end

    assert_equal :committed, result.stage
    assert_equal [2, 1], result.marked
    assert_equal ['USER user', 'PASS pass', 'UIDL',
                  'DELE 2', 'DELE 1', 'QUIT'], peer.commands
    assert_equal %w[uid-c], peer.remaining_uids
  end

  def test_delete_by_uidl_refuses_to_reuse_a_started_session
    peer = FakePOPPeer.new(%w[uid-a uid-b])
    factory = lambda do
      client, server = Socket.pair(:UNIX, :STREAM, 0)
      thread = Thread.start do
        begin
          peer.serve(server)
        ensure
          server.close rescue nil
        end
      end
      [client, thread]
    end
    save = SocketPairTransport.factory
    SocketPairTransport.factory = factory
    pop = Net::POP3.new('unused.example', 110)
    begin
      pop.start('user', 'pass')
      assert_raise IOError do
        pop.delete_by_uidl(%w[uid-a], 'user', 'pass')
      end
      # The caller's own session and its marks are untouched.
      pop.mails[0].delete
      pop.finish
    ensure
      SocketPairTransport.factory = save
    end

    assert_equal ['USER user', 'PASS pass', 'STAT', 'LIST', 'DELE 1', 'QUIT'],
                 peer.commands
    assert_equal %w[uid-b], peer.remaining_uids
    assert_equal false, peer.commands.include?('RSET')
  end

  def test_uidl_delete_single_uid_and_duplicates_are_one_group
    repeated = uidl_run(%w[uid-b uid-a], %w[uid-a uid-a])
    assert_nil repeated.error
    assert_equal %w[uid-a], repeated.result.approved_uids
    assert_equal [2], repeated.result.marked
    assert_equal %w[uid-b], repeated.remaining_uids
  end

  def test_uidl_delete_missing_uid_needs_new_approval
    run = uidl_run(%w[uid-b uid-c], %w[uid-a uid-b])

    assert_nil run.error
    assert_equal :committed, run.result.stage
    assert_equal %w[uid-a], run.result.missing_uids
    assert_equal [1], run.result.marked
    assert_uidl_prefix(run, [1])
    assert_equal %w[uid-c], run.remaining_uids
  end

  def test_ordinary_mail_delete_still_uses_session_number
    peer = FakePOPPeer.new(%w[uid-a uid-b])
    factory = lambda do
      client, server = Socket.pair(:UNIX, :STREAM, 0)
      thread = Thread.start do
        begin
          peer.serve(server)
        rescue IOError, SystemCallError
          nil
        ensure
          server.close rescue nil
        end
      end
      [client, thread]
    end
    save = SocketPairTransport.factory
    SocketPairTransport.factory = factory
    pop = Net::POP3.new('unused.example', 110)
    begin
      pop.start('user', 'pass')
      pop.mails[1].delete
      pop.finish
    ensure
      SocketPairTransport.factory = save
      thread = pop.instance_variable_get(:@socket_server_thread)
      thread.join(2) if thread
    end

    assert_include peer.commands, 'DELE 2'
    assert_equal %w[uid-a], peer.remaining_uids
  end

  def pop_test(apop=false)
    factory = lambda do
      client, server = Socket.pair(:UNIX, :STREAM, 0)
      thread = Thread.start do
        begin
          pop_server_loop(server, apop)
        ensure
          server.close rescue nil
        end
      end
      [client, thread]
    end
    save = SocketPairTransport.factory
    SocketPairTransport.factory = factory
    client_thread = Thread.start do
      begin
        pop = Net::POP3::APOP(apop).new('unused.example', 110)
        #pop.set_debug_output $stderr
        yield pop
      ensure
        begin
          pop.finish
        rescue IOError
          raise unless $!.message == "POP session not yet started"
        end
        thread = pop.instance_variable_get(:@socket_server_thread)
        thread.join(2) if thread
      end
    end
    assert_join_threads([client_thread])
  ensure
    SocketPairTransport.factory = save
  end

  def pop_server_loop(sock, apop)
    if apop
      sock.print "+OK ready <#{apop}>\r\n"
    else
      sock.print "+OK ready\r\n"
    end
    user = nil
    while line = sock.gets
      case line
      when /^USER (.+)\r\n/
        user = $1
        if @users.key?(user)
          sock.print "+OK\r\n"
        else
          sock.print "-ERR unknown user\r\n"
        end
      when /^PASS (.+)\r\n/
        if @users[user] == $1
          sock.print "+OK\r\n"
        else
          sock.print "-ERR invalid password\r\n"
        end
      when /^APOP (.+) (.+)\r\n/
        user = $1
        if apop && Digest::MD5.hexdigest("<#{apop}>#{@users[user]}") == $2
          sock.print "+OK\r\n"
        else
          sock.print "-ERR authentication failed\r\n"
        end
      when /^QUIT/
        sock.print "+OK bye\r\n"
        return
      else
        sock.print "-ERR command not recognized\r\n"
        return
      end
    end
  end
end
