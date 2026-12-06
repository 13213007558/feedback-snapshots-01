# frozen_string_literal: true

require "net/imap"
require "test/unit"
require_relative "fake_server"

class IMAPCommandObserverTest < Net::IMAP::TestCase
  MAIL_A = "Mailbox A"
  MAIL_B = "Mailbox B"
  STATUS_ATTRS = %w[MESSAGES UIDNEXT].freeze
  CRLF = "\r\n"
  TEST_TIMEOUT = 30

  def wait_until(timeout: 10, interval: 0.01)
    deadline = Time.now + timeout
    loop do
      return if yield
      flunk "condition not met within #{timeout}s" if Time.now >= deadline
      sleep interval
    end
  end

  # Starts a raw scripted TCP server.  The script block runs in the server
  # thread with the accepted socket.  The thread is registered with the test
  # case so teardown joins it.
  def start_scripted_server
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    server_socket = nil
    error = nil
    thread = Thread.new do
      begin
        server_socket = server.accept
        yield server_socket
      rescue => e
        error = e
      ensure
        server_socket&.close rescue nil
        server.close rescue nil
      end
    end
    @threads << thread
    [server, port, thread, -> { error }]
  end

  # Reads STATUS command lines and returns {mailbox => tag}, independent of
  # the order in which concurrently started calls reach the server.
  def parse_status_commands(lines)
    tags_by_mailbox = {}
    lines.each do |line|
      match = line.match(/\A(\S+)\s+STATUS\s+(?:"([^"]+)"|(\S+))/i)
      raise "bad STATUS command: #{line.inspect}" unless match
      mailbox = match[2] || match[3]
      tags_by_mailbox[mailbox] = match[1]
    end
    tags_by_mailbox
  end

  def run_with_timeout(&block)
    Timeout.timeout(TEST_TIMEOUT, &block)
  end

  # The acceptance scenario from the task: two STATUS requests for different
  # mailboxes are interleaved.  The first observer is canceled before its own
  # STATUS data and tag arrive; the late A data and tag cross B's result and
  # one unsolicited notification.  All three channels are reconciled.
  test "interleaved STATUS: canceled observer stays closed, second request keeps its data, listeners get everything" do
    listener = []
    commands_seen = Queue.new
    burst_gate = Queue.new

    _server, port, server_thread, server_error = start_scripted_server do |sock|
      sock.write("* OK [CAPABILITY IMAP4rev1] scripted ready#{CRLF}")
      line1 = sock.gets(CRLF) or raise "EOF reading STATUS commands"
      line2 = sock.gets(CRLF) or raise "EOF reading STATUS commands"
      tags = parse_status_commands([line1, line2])
      raise "missing tag for #{MAIL_A}" unless tags[MAIL_A]
      raise "missing tag for #{MAIL_B}" unless tags[MAIL_B]
      commands_seen << tags

      burst_gate.pop
      sock.write(
        "* STATUS \"#{MAIL_A}\" (MESSAGES 10 UIDNEXT 100)#{CRLF}" +
        "* STATUS \"#{MAIL_B}\" (MESSAGES 20 UIDNEXT 200)#{CRLF}" +
        "* 1 EXISTS#{CRLF}" +
        "#{tags[MAIL_B]} OK STATUS completed#{CRLF}" +
        "#{tags[MAIL_A]} OK STATUS completed#{CRLF}"
      )
      sock.flush rescue nil

      line_noop = sock.gets(CRLF)
      if line_noop
        match = line_noop.match(/\A(\S+)\s+NOOP\b/i) or raise "expected NOOP: #{line_noop.inspect}"
        sock.write("* 2 EXPUNGE#{CRLF}#{match[1]} OK NOOP completed#{CRLF}")
        sock.flush rescue nil
      end
      while (line = sock.gets(CRLF))
        if line =~ /\ALOGOUT/i
          sock.write("* BYE logging out#{CRLF}#{line[/\A(\S+)/, 1]} OK LOGOUT completed#{CRLF}")
        end
      end
    end

    imap = nil
    run_with_timeout do
      imap = Net::IMAP.new("127.0.0.1", port:, response_handlers: [lambda { |resp| listener << resp }])
      begin
        obs_a = Net::IMAP::CommandObserver.for_status(MAIL_A)
        obs_b = Net::IMAP::CommandObserver.for_status(MAIL_B)

        status_a = Thread.new do
          imap.status(MAIL_A, STATUS_ATTRS, observer: obs_a)
        rescue => e
          e
        end
        status_b = Thread.new do
          imap.status(MAIL_B, STATUS_ATTRS, observer: obs_b)
        rescue => e
          e
        end
        @threads << status_a << status_b

        tags = commands_seen.pop(timeout: TEST_TIMEOUT) or flunk "server never reported STATUS commands"
        wait_until { obs_a.tag && obs_b.tag }
        assert_equal tags[MAIL_A], obs_a.tag
        assert_equal tags[MAIL_B], obs_b.tag
        assert obs_a.active? && obs_b.active?

        # First caller cancels observation before its late data/tag.
        obs_a.cancel
        assert obs_a.canceled?
        refute obs_a.active?
        obs_a.cancel # idempotent

        burst_gate << :go

        assert status_a.join(15), "STATUS A thread did not finish"
        assert status_b.join(15), "STATUS B thread did not finish"
        result_a = status_a.value
        result_b = status_b.value
        refute_kind_of Exception, result_a
        refute_kind_of Exception, result_b
        assert_equal({ "MESSAGES" => 10, "UIDNEXT" => 100 }, result_a)
        assert_equal({ "MESSAGES" => 20, "UIDNEXT" => 200 }, result_b)

        wait_until { listener.count { |r| r.is_a?(Net::IMAP::TaggedResponse) } >= 2 }

        # Observation channel: canceled A never reopens; active B gets only B.
        assert obs_a.canceled?
        assert_empty obs_a.drain
        assert_equal 0, obs_a.delivered_count
        assert_equal Net::IMAP::CommandObserver::END_OF_OBSERVATION, obs_a.pop_event(timeout: 0.2)

        assert obs_b.completed?
        b_events = obs_b.drain
        assert_equal 1, b_events.length
        b_response = b_events.first
        assert_kind_of Net::IMAP::UntaggedResponse, b_response
        assert_equal "STATUS", b_response.name
        assert_kind_of Net::IMAP::StatusData, b_response.data
        assert_equal MAIL_B, b_response.data.mailbox
        assert_equal({ "MESSAGES" => 20, "UIDNEXT" => 200 }, b_response.data.attr)
        assert_equal Net::IMAP::CommandObserver::END_OF_OBSERVATION, obs_b.pop_event(timeout: 0.2)

        # Default listener channel: every original object, in wire order.
        untagged = listener.select { |r| r.is_a?(Net::IMAP::UntaggedResponse) }
        tagged   = listener.select { |r| r.is_a?(Net::IMAP::TaggedResponse) }
        assert_equal %w[OK STATUS STATUS EXISTS], untagged.map(&:name)
        assert_equal [tags[MAIL_B], tags[MAIL_A]], tagged.map(&:tag)
        status_responses = untagged.select { |r| r.name == "STATUS" }
        assert_equal [MAIL_A, MAIL_B], status_responses.map { |r| r.data.mailbox }
        exists_response = untagged.find { |r| r.name == "EXISTS" }
        assert_equal 1, exists_response.data
        # The observer receives the same original object, not a copy.
        assert_same status_responses.last, b_response

        # The connection still completes another command and keeps consuming
        # unsolicited notifications on the existing channel.
        noop = imap.noop
        assert_kind_of Net::IMAP::TaggedResponse, noop
        assert_equal "OK", noop.name
        assert_equal "RUBY0003", noop.tag
        assert_equal [2], imap.responses("EXPUNGE")
        assert listener.any? { |r|
          r.is_a?(Net::IMAP::TaggedResponse) && r.tag == noop.tag
        }

        assert_nil server_error.call
      ensure
        imap&.disconnect(timeout: 5)
        server_thread.join(5)
      end
    end
  end

  test "cancel after an early event drops later STATUS and never reopens, while the call result stays owned" do
    early_gate = Queue.new
    late_gate  = Queue.new

    _server, port, server_thread, server_error = start_scripted_server do |sock|
      sock.write("* OK ready#{CRLF}")
      line = sock.gets(CRLF) or raise "EOF"
      tags = parse_status_commands([line])
      tag = tags[MAIL_A] or raise "missing A tag"
      # Early matching STATUS arrives while the observer is active.
      sock.write("* STATUS \"#{MAIL_A}\" (MESSAGES 5 UIDNEXT 50)#{CRLF}")
      sock.flush rescue nil
      early_gate << :sent
      late_gate.pop
      # Late duplicate STATUS + final tag after cancellation.
      sock.write("* STATUS \"#{MAIL_A}\" (MESSAGES 9 UIDNEXT 90)#{CRLF}")
      sock.write("#{tag} OK STATUS completed#{CRLF}")
      sock.flush rescue nil
      while sock.gets(CRLF); end
    end

    imap = nil
    run_with_timeout do
      imap = Net::IMAP.new("127.0.0.1", port:)
      begin
        observer = Net::IMAP::CommandObserver.for_status(MAIL_A)
        status_thread = Thread.new do
          imap.status(MAIL_A, STATUS_ATTRS, observer: observer)
        rescue => e
          e
        end
        @threads << status_thread

        assert_equal :sent, early_gate.pop(timeout: TEST_TIMEOUT)
        wait_until { observer.delivered_count == 1 }
        early_event = observer.drain.first
        assert_equal({ "MESSAGES" => 5, "UIDNEXT" => 50 }, early_event.data.attr)

        observer.cancel
        assert observer.canceled?
        late_gate << :go

        assert status_thread.join(15)
        result = status_thread.value
        refute_kind_of Exception, result
        # The command's own collector is independent of the public cancellation
        # and attributes the final mailbox-matching data to this call.
        assert_equal({ "MESSAGES" => 9, "UIDNEXT" => 90 }, result)

        assert observer.canceled?
        assert_equal 1, observer.delivered_count
        assert_empty observer.drain
        assert_equal Net::IMAP::CommandObserver::END_OF_OBSERVATION,
                     observer.pop_event(timeout: 0.2)
        assert_nil server_error.call
      ensure
        imap&.disconnect(timeout: 5)
        server_thread.join(5)
      end
    end
  end

  test "plain status calls without observers stay correctly attributed under interleaving" do
    burst_gate = Queue.new
    commands_seen = Queue.new

    _server, port, server_thread, server_error = start_scripted_server do |sock|
      sock.write("* OK ready#{CRLF}")
      line1 = sock.gets(CRLF)
      line2 = sock.gets(CRLF)
      tags = parse_status_commands([line1, line2])
      commands_seen << tags
      burst_gate.pop
      # A's data and tag are deliberately last, after B's completion window.
      sock.write(
        "* STATUS \"#{MAIL_B}\" (MESSAGES 200)#{CRLF}" +
        "#{tags[MAIL_B]} OK STATUS done#{CRLF}" +
        "* STATUS \"#{MAIL_A}\" (MESSAGES 100)#{CRLF}" +
        "#{tags[MAIL_A]} OK STATUS done#{CRLF}"
      )
      sock.flush rescue nil
      while sock.gets(CRLF); end
    end

    imap = nil
    run_with_timeout do
      imap = Net::IMAP.new("127.0.0.1", port:)
      begin
        thread_a = Thread.new { imap.status(MAIL_A, ["MESSAGES"]) }
        thread_b = Thread.new { imap.status(MAIL_B, ["MESSAGES"]) }
        @threads << thread_a << thread_b
        commands_seen.pop(timeout: TEST_TIMEOUT) or flunk "server never reported commands"
        burst_gate << :go

        assert thread_a.join(15) && thread_b.join(15)
        assert_equal({ "MESSAGES" => 100 }, thread_a.value)
        assert_equal({ "MESSAGES" => 200 }, thread_b.value)
        assert_nil server_error.call
      ensure
        imap&.disconnect(timeout: 5)
        server_thread.join(5)
      end
    end
  end

  test "observe_command with a custom matcher keeps tag ownership and routes only matches" do
    command_seen = Queue.new

    _server, port, server_thread, server_error = start_scripted_server do |sock|
      sock.write("* OK ready#{CRLF}")
      line = sock.gets(CRLF) or raise "EOF"
      tag = line[/\A(\S+)/, 1]
      command_seen << tag
      sock.write("* 7 EXISTS#{CRLF}")
      sock.write("* STATUS \"#{MAIL_A}\" (MESSAGES 3)#{CRLF}")
      sock.write("#{tag} OK NOOP completed#{CRLF}")
      sock.flush rescue nil
      while sock.gets(CRLF); end
    end

    imap = nil
    run_with_timeout do
      imap = Net::IMAP.new("127.0.0.1", port:)
      begin
        observer = imap.command_observer("NOOP") # no scope: every untagged response
        observed = Queue.new
        worker = Thread.new do
          observed << imap.observe_command("NOOP", observer: observer)
        rescue => e
          observed << e
        end
        @threads << worker
        tag = command_seen.pop(timeout: TEST_TIMEOUT)

        tagged = observed.pop(timeout: 15)
        refute_kind_of Exception, tagged
        assert_kind_of Net::IMAP::TaggedResponse, tagged
        assert_equal tag, tagged.tag
        assert_equal "OK", tagged.name
        assert observer.completed?
        assert_equal tag, observer.completion.tag

        events = observer.drain
        assert_equal 2, events.length
        assert_equal %w[EXISTS STATUS], events.map(&:name)
        assert_equal 7, events.first.data

        # A mailbox-scoped STATUS observer rejects the EXISTS and the other
        # mailbox's STATUS via the shared scope predicate.
        status_observer = Net::IMAP::CommandObserver.for_status(MAIL_B)
        status_observer.bind!(tag: tag, command: "STATUS")
        exists = Net::IMAP::UntaggedResponse.new("EXISTS", 7, "* 7 EXISTS\r\n")
        status_a = Net::IMAP::UntaggedResponse.new(
          "STATUS", Net::IMAP::StatusData.new(MAIL_A, { "MESSAGES" => 3 }), "")
        status_b = Net::IMAP::UntaggedResponse.new(
          "STATUS", Net::IMAP::StatusData.new(MAIL_B, { "MESSAGES" => 4 }), "")
        refute status_observer.matches?(exists)
        refute status_observer.matches?(status_a)
        assert status_observer.matches?(status_b)
        assert_nil server_error.call
      ensure
        imap&.disconnect(timeout: 5)
        server_thread.join(5)
      end
    end
  end

  test "CommandObserver lifecycle and scope construction" do
    observer = Net::IMAP::CommandObserver.for_status(MAIL_A)
    assert_kind_of Queue, observer.queue
    assert observer.pending?
    assert_nil observer.tag
    assert_equal "STATUS", observer.command
    assert_equal MAIL_A, observer.mailbox
    assert_equal 0, observer.delivered_count
    assert_nil observer.pop_event(timeout: 0)

    observer.bind!(tag: "RUBY0009", command: :status)
    assert observer.active?
    assert_equal "RUBY0009", observer.tag
    assert_equal "STATUS", observer.command
    assert_raise(ArgumentError) { observer.bind!(tag: "RUBY0010", command: "STATUS") }

    custom = stub_command_observer(matcher: ->(resp) { resp.name == "EXISTS" })
    exists = Net::IMAP::UntaggedResponse.new("EXISTS", 1, "")
    status = Net::IMAP::UntaggedResponse.new(
      "STATUS", Net::IMAP::StatusData.new(MAIL_A, {}), "")
    assert custom.matches?(exists)
    refute custom.matches?(status)

    observer.cancel
    assert observer.canceled?
    refute observer.active?
    assert_equal Net::IMAP::CommandObserver::END_OF_OBSERVATION,
                 observer.pop_event(timeout: 0)
  end

  private

  def stub_command_observer(**options)
    Net::IMAP::CommandObserver.new(command: "NOOP", **options).tap do |obs|
      obs.bind!(tag: "RUBY0001", command: "NOOP")
    end
  end
end
