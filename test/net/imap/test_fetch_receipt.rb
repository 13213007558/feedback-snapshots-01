# frozen_string_literal: true

require "net/imap"
require "test/unit"
require "socket"

class FetchReceiptTest < Net::IMAP::TestCase
  # In-memory IMAP transport.  The server-side script is explicit, so tests can
  # show exactly which literal bytes reached the client.
  class ScriptedIMAP < Net::IMAP
    def initialize(socket, **opts)
      @test_socket = socket
      super("localhost", **opts)
    end

    private def tcp_socket(*) = @test_socket
  end

  def fetch_reply(lines = [])
    ->(socket) do
      command = socket.gets or raise EOFError, "script ended"
      tag = command.split(" ", 2).first
      lines.each { |line| socket.print line }
      socket.print "#{tag} OK FETCH completed\r\n"
    end
  end

  def select_reply(uidvalidity)
    ->(socket) do
      command = socket.gets or raise EOFError, "script ended"
      tag = command.split(" ", 2).first
      socket.print "* 1 EXISTS\r\n"
      socket.print "* OK [UIDVALIDITY #{uidvalidity}] mailbox epoch\r\n"
      socket.print "#{tag} OK SELECT completed\r\n"
    end
  end

  # +script+ is an array of callables.  Each callable is run once, in order,
  # after the client sends the corresponding command.
  def with_scripted_server(script: [])
    client_socket, server_socket = UNIXSocket.pair
    server_socket.sync = true
    server_thread = Thread.new do
      begin
        server_socket.print "* OK [CAPABILITY IMAP4REV1] ready\r\n"
        server_socket.gets or raise EOFError, "no LOGIN"
        server_socket.print "RUBY0001 OK LOGIN completed\r\n"
        server_socket.gets or raise EOFError, "no SELECT"
        server_socket.print "* 1 EXISTS\r\n"
        server_socket.print "* OK [UIDVALIDITY 111] mailbox epoch\r\n"
        server_socket.print "RUBY0002 OK SELECT completed\r\n"
        script.each { |step| step.call server_socket }
      rescue IOError, Errno::EPIPE
        # The client disconnected after the script finished.
      ensure
        server_socket.close unless server_socket.closed?
      end
    end
    @threads << server_thread

    imap = ScriptedIMAP.new(client_socket, open_timeout: 5)
    imap.login "user", "password"
    imap.select "INBOX"
    yield imap
  ensure
    begin
      imap&.disconnect
    rescue IOError
    end
    client_socket&.close unless client_socket&.closed?
    server_thread&.join(2)
  end

  test "out-of-order and duplicate partial literals count once" do
    short = "* 1 FETCH (UID 42 BODY[2]<0> {4}\r\nabcd)\r\n"
    later = "* 1 FETCH (UID 42 BODY[2]<6> {2}\r\ngh)\r\n"
    overlap = "* 1 FETCH (UID 42 BODY[2]<2> {3}\r\ncde)\r\n"
    retry_line = "* 1 FETCH (UID 42 BODY[2]<6> {2}\r\ngh)\r\n"
    with_scripted_server(script: [
      fetch_reply([short]),
      fetch_reply([later]),
      fetch_reply([overlap]),
      fetch_reply([retry_line]),
      fetch_reply(["* 1 FETCH (UID 42 BODY[2]<5> {1}\r\nf)\r\n"]),
      fetch_reply(["* 1 FETCH (UID 42 BODY[2]<8> {2}\r\nij)\r\n"]),
    ]) do |imap|
      receipt = Net::IMAP::FetchReceipt.new
      fetched = imap.uid_fetch 42, "BODY.PEEK[2]<0.10>", receipt: receipt
      assert_equal 1, fetched.size
      assert_instance_of Net::IMAP::FetchData, fetched[0]
      assert_equal "abcd", fetched[0].part(2, offset: 0)

      imap.uid_fetch 42, "BODY.PEEK[2]<0.10>", receipt: receipt
      imap.uid_fetch 42, "BODY.PEEK[2]<0.10>", receipt: receipt
      imap.uid_fetch 42, "BODY.PEEK[2]<0.10>", receipt: receipt

      coverage = receipt.coverage(uid: 42, section: "BODY[2]")
      assert_equal [0...5, 6...8], coverage.ranges
      assert_equal 7, coverage.bytes
      assert_equal :partial, coverage.status
      assert_equal [5...6, 8...10], coverage.missing
      assert_equal [5...6, 8...10], receipt.missing(uid: 42, section: "BODY[2]")
      assert_equal [0...5, 6...8], receipt.ranges(uid: 42, section: "BODY[2]")
      assert_equal 7, receipt.bytes(uid: 42, section: "BODY[2]")
      assert_equal :partial, receipt.status(uid: 42, section: "BODY[2]")

      imap.uid_fetch 42, "BODY.PEEK[2]<0.10>", receipt: receipt
      imap.uid_fetch 42, "BODY.PEEK[2]<0.10>", receipt: receipt

      coverage = receipt.coverage(uid: 42, section: "BODY[2]")
      assert_equal [0...10], coverage.ranges
      assert_equal 10, coverage.bytes
      assert_equal :complete, coverage.status
      assert_empty coverage.missing
      assert_empty receipt.gaps(uid: 42, section: "BODY[2]")
    end
  end

  test "short literals only complete the actual bytes" do
    with_scripted_server(script: [
      fetch_reply(["* 1 FETCH (UID 42 BODY[1]<0> {4}\r\nabcd)\r\n"]),
    ]) do |imap|
      receipt = Net::IMAP::FetchReceipt.new
      imap.uid_fetch 42, "BODY.PEEK[1]<0.10>", receipt: receipt

      coverage = receipt.coverage(uid: 42, section: "BODY[1]")
      assert_equal [0...4], coverage.ranges
      assert_equal 4, coverage.bytes
      assert_equal [4...10], coverage.missing
      assert_equal :partial, coverage.status
    end
  end

  test "invalid UIDVALIDITY inputs are rejected" do
    assert_raise(Net::IMAP::DataFormatError) do
      Net::IMAP::FetchReceipt.new(uidvalidity: 0)
    end
    assert_raise(Net::IMAP::DataFormatError) do
      Net::IMAP::FetchReceipt.new(uidvalidity: 2**32)
    end
    assert_equal 123, Net::IMAP::FetchReceipt.new(uidvalidity: 123).uidvalidity
  end

  test "summary fields don't complete a body section" do
    with_scripted_server(script: [
      fetch_reply([
        "* 1 FETCH (UID 42 ENVELOPE (NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL))\r\n"
      ]),
    ]) do |imap|
      receipt = Net::IMAP::FetchReceipt.new
      imap.uid_fetch 42, ["ENVELOPE", "BODY.PEEK[1]<0.10>"], receipt: receipt

      assert_equal :received, receipt.field_status(uid: 42, field: "ENVELOPE")
      coverage = receipt.coverage(uid: 42, section: "BODY[1]")
      assert_equal :pending, coverage.status
      assert_empty coverage.ranges
      assert_equal [0...10], coverage.missing
      refute receipt.complete?(uid: 42, section: "BODY[1]")
    end
  end

  test "NIL and empty literals never complete an interval" do
    with_scripted_server(script: [
      fetch_reply(["* 1 FETCH (UID 42 BODY[TEXT] NIL)\r\n"]),
      fetch_reply(["* 1 FETCH (UID 42 BODY[TEXT] {0}\r\n)\r\n"]),
    ]) do |imap|
      receipt = Net::IMAP::FetchReceipt.new
      imap.uid_fetch 42, "BODY.PEEK[TEXT]", receipt: receipt
      imap.uid_fetch 42, "BODY.PEEK[TEXT]", receipt: receipt

      coverage = receipt.coverage(uid: 42, section: "BODY[TEXT]")
      assert_equal :pending, coverage.status
      assert_empty coverage.ranges
      assert_equal 0, coverage.bytes
      refute receipt.complete?(uid: 42, section: "BODY[TEXT]")
    end
  end

  test "UIDVALIDITY change keeps old receipts from completing new epoch" do
    with_scripted_server(script: [
      fetch_reply(["* 1 FETCH (UID 42 BODY[2]<0> {4}\r\nabcd)\r\n"]),
      select_reply(222),
      fetch_reply(["* 1 FETCH (UID 42 BODY[2] {3}\r\nxyz)\r\n"]),
    ]) do |imap|
      receipt = Net::IMAP::FetchReceipt.new
      imap.uid_fetch 42, "BODY.PEEK[2]<0.10>", receipt: receipt
      old = receipt.coverage(uid: 42, section: "BODY[2]")
      refute old.complete?
      assert_equal [0...4], old.ranges

      imap.select "INBOX"
      imap.uid_fetch 42, "BODY.PEEK[2]<0.10>", receipt: receipt

      new_coverage = receipt.coverage(uid: 42, section: "BODY[2]")
      assert_equal 222, new_coverage.uidvalidity
      assert_equal [0...3], new_coverage.ranges
      assert_equal :complete, new_coverage.status
      assert_empty new_coverage.missing

      stale = receipt.coverage(uid: 42, section: "BODY[2]", uidvalidity: 111)
      assert_equal 111, stale.uidvalidity
      assert_equal [0...4], stale.ranges
      assert_equal [4...10], stale.missing
      refute stale.complete?
      assert_equal [0...4], old.ranges
      assert_equal [4...10], old.missing
    end
  end

  test "receipt: true returns the usual FetchData array plus receipt" do
    with_scripted_server(script: [
      fetch_reply(["* 1 FETCH (UID 42 BODY[3] {5}\r\nhello)\r\n"]),
    ]) do |imap|
      result = imap.uid_fetch 42, "BODY.PEEK[3]", receipt: true

      assert_instance_of Net::IMAP::FetchReceipt::Result, result
      assert_equal 1, result.size
      assert_instance_of Net::IMAP::FetchData, result[0]
      assert_equal "hello", result[0].part(3)
      assert_instance_of Net::IMAP::FetchReceipt, result.receipt
      coverage = result.receipt.coverage(uid: 42, section: "BODY[3]")
      assert_equal [0...5], coverage.ranges
      assert_equal :complete, coverage.status
    end
  end


  test "plain fetch also accepts a receipt" do
    with_scripted_server(script: [
      ->(socket) do
        command = socket.gets or raise EOFError, "script ended"
        tag = command.split(" ", 2).first
        socket.print "* 5 FETCH (UID 42 BODY[4]<0> {3}\r\nabc)\r\n"
        socket.print "#{tag} OK FETCH completed\r\n"
      end,
    ]) do |imap|
      receipt = Net::IMAP::FetchReceipt.new
      fetched = imap.fetch 5, "BODY.PEEK[4]<0.6>", receipt: receipt
      assert_equal 1, fetched.size
      assert_instance_of Net::IMAP::FetchData, fetched[0]
      assert_equal 5, fetched[0].seqno
      coverage = receipt.coverage(uid: 42, section: "BODY[4]")
      assert_equal [0...3], coverage.ranges
      assert_equal [3...6], coverage.missing
    end
  end

  test "planned fetch continues after an earlier incomplete receipt" do
    receipt = Net::IMAP::FetchReceipt.new(uidvalidity: 111)
    receipt.expect uid: 42, section: "BODY[1]", ranges: [0...20]
    receipt.record Net::IMAP::UIDFetchData.new(
      42, "BODY[1]<0>" => "abcdefgh", "BODY[1]<13>" => "mnopqrs"
    )
    assert_equal [8...13], receipt.gaps(uid: 42, section: "BODY[1]")
    refute receipt.complete?(uid: 42, section: "BODY[1]")
  end

  test "receipt persists only ranges and field states" do
    receipt = Net::IMAP::FetchReceipt.new(uidvalidity: 111)
    receipt.record Net::IMAP::UIDFetchData.new(
      42,
      "BODY[1]<0>" => "secret",
      "BODY[1]<12>" => "contains",
      "ENVELOPE" => Net::IMAP::Envelope.new(nil, nil, nil, nil, nil, nil, nil,
                                            nil, nil, nil),
      "FLAGS" => [:Seen]
    )
    receipt.expect uid: 42, section: "BODY[1]", ranges: [0...30]

    serialized = receipt.to_h
    assert_equal 111, serialized[:uidvalidity]
    section = serialized[:sections].find { |_, name, _| name == "BODY[1]" }.last
    assert_equal :partial, section[:status]
    assert_equal [0...6, 12...20], section[:ranges]
    assert_equal 14, section[:bytes]
    assert_equal [6...12, 20...30], receipt.gaps(uid: 42, section: "BODY[1]")
    assert_equal({"ENVELOPE" => :received, "FLAGS" => :received},
                 serialized[:fields][42])
    refute_includes serialized.inspect, "secret"
    refute_includes serialized.inspect, "contains"
    refute_match(/\bNIL|Subject:|From:/, serialized.inspect)
  end

end
