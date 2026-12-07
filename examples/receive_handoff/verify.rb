# frozen_string_literal: true

# Independent acceptance check for the Async::WebSocket receive-handoff
# lifecycle.
#
# The business receive side of an established WebSocket session is temporarily
# handed to a diagnostic reader and then returned to the original owner. This
# script exercises the exact acceptance scenarios from the task:
#
#   1. A local in-memory duplex carries REAL WebSocket frames (the production
#      Protocol::WebSocket::Framer codec and the production
#      Async::WebSocket::Client::Framer pool hook). The peer interleaves a ping
#      and two text messages. The diagnostic lease reads the first message and
#      returns early. The check verifies the auto-generated pong frame on the
#      wire, that the second message is received by the restored owner, and the
#      point at which the underlying transport and the pool resource are finally
#      released (exactly once, after the owner finishes the session).
#
#   2. The peer sends a normal close frame while the diagnostic holds the read
#      right. The diagnostic stops after the preceding message; the resumed
#      owner reads the close, recognises the end of the SAME session, completes
#      the close handshake, and the original lifecycle closes the underlying
#      transport and returns the pool resource exactly once each.
#
# Only the byte transport and the pool are test doubles; every frame is encoded
# and decoded by the real WebSocket implementation.
#
# Run from the repository root with the locked development environment:
#
#   sh .feedback/ruby-env.sh ruby examples/receive_handoff/verify.rb
#
# It exits non-zero if any acceptance condition fails.

require_relative "../../lib/async/websocket/client"

require "protocol/websocket/framer"
require "protocol/websocket/connection"

# A pair of in-memory byte endpoints modelling one full-duplex local connection.
# It implements the small IO-like contract used by Protocol::WebSocket::Framer
# (`read`, `write`, `flush`, `close`) and records every close call. Reads are
# served from a scripted byte buffer, so frame ordering is deterministic while
# the frame parsing/serialisation itself is entirely real.
class MemoryTransport
	def self.pair(timeline = nil)
		client_side = new("client", timeline)
		peer_side = new("peer", timeline)
		client_side.peer = peer_side
		peer_side.peer = client_side
		[client_side, peer_side]
	end

	def initialize(name, timeline = nil)
		@name = name
		@timeline = timeline
		@peer = nil
		@incoming = String.new.force_encoding(Encoding::BINARY)
		@closed = false
		@read_eof = false
		@close_calls = 0
	end

	attr_accessor :peer
	attr_reader :name, :close_calls

	def write(bytes)
		data = bytes.to_s.b
		@peer.deliver(data)
		data.bytesize
	end

	def deliver(data)
		@incoming << data
	end

	def read(length)
		if @incoming.bytesize >= length
			chunk = @incoming.byteslice(0, length)
			@incoming = @incoming.byteslice(length..) || String.new.force_encoding(Encoding::BINARY)
			chunk
		elsif @read_eof
			nil
		else
			raise EOFError, "#{@name} transport has no buffered bytes for a #{length}-byte read"
		end
	end

	def flush
		# Memory transport is immediately flushed.
	end

	def close
		@close_calls += 1
		return if @closed

		@closed = true
		@timeline << [:transport_close, @name] if @timeline
		@peer.mark_read_eof
	end

	def mark_read_eof
		@read_eof = true
	end

	def closed?
		@closed
	end
end

# A recording stand-in for the Async::HTTP connection pool. It records the
# acquire/release contract and the exact resource token that flows through
# Async::WebSocket::Client::Framer#close.
class RecordingPool
	def initialize(timeline = nil)
		@timeline = timeline
		@token = Object.new
		@events = []
		@released = []
	end

	attr_reader :token, :events, :released

	def acquire
		@events << [:acquire, @token]
		@timeline << [:pool_acquire] if @timeline
		@token
	end

	def release(resource)
		@events << [:release, resource]
		@released << resource
		@timeline << [:pool_release] if @timeline
	end

	def release_count
		@released.size
	end
end

# Build one wired local WebSocket session: the under-test Async::WebSocket::Connection
# sits behind the production pool-aware Client::Framer, while a real
# Protocol::WebSocket::Connection acts as the remote peer.
def build_session(timeline)
	client_io, peer_io = MemoryTransport.pair(timeline)
	pool = RecordingPool.new(timeline)
	token = pool.acquire

	framer = Async::WebSocket::Client::Framer.new(pool, token, client_io)
	connection = Async::WebSocket::Connection.new(framer, nil, mask: true)

	peer_framer = Protocol::WebSocket::Framer.new(peer_io)
	peer = Protocol::WebSocket::Connection.new(peer_framer)

	{
		client: connection,
		framer: framer,
		peer: peer,
		peer_framer: peer_framer,
		pool: pool,
		token: token,
		client_io: client_io,
		peer_io: peer_io
	}
end

failures = []

def check(failures, label, condition, detail = nil)
	if condition
		puts "  PASS  #{label}"
	else
		puts "  FAIL  #{label}#{detail ? " | #{detail}" : ""}"
		failures << label
	end
end

def read_next_peer_frame(session)
	session[:peer_framer].read_frame
rescue EOFError
	nil
end

# ---------------------------------------------------------------------------
# Scenario 1: interleaved ping + two messages; diagnostic reads the first and
# returns early. Verify the pong, the second message's recipient and the
# final release timing via real frames and pool records.
# ---------------------------------------------------------------------------
puts "Scenario 1: interleaved ping + two messages, diagnostic reads first and returns"

timeline1 = []
session1 = build_session(timeline1)
client1 = session1[:client]
peer1 = session1[:peer]
pool1 = session1[:pool]
token1 = session1[:token]
client_io1 = session1[:client_io]

ping_payload = "ping-handshake-payload"
message_one = "business-message-one"
message_two = "business-message-two"

# The peer sends the three frames interleaved on the same in-memory session.
peer1.send_ping(ping_payload)
peer1.send_text(message_one)
peer1.send_text(message_two)

diagnostic_messages = []
capabilities = {}
pong_frame = nil

client1.receive_handoff do |diagnostic|
	capabilities[:read] = diagnostic.respond_to?(:read)
	capabilities[:closed?] = diagnostic.respond_to?(:closed?)
	capabilities[:close] = diagnostic.respond_to?(:close)
	capabilities[:send_text] = diagnostic.respond_to?(:send_text)
	capabilities[:write] = diagnostic.respond_to?(:write)

	first_message = diagnostic.read
	diagnostic_messages << first_message.to_str
	timeline1 << [:diagnostic_read_first]

	# The single read above walked the frame loop: the interleaved ping was
	# dispatched as a control frame and the connection replied with a real pong
	# before the first business message was returned.
	pong_frame = read_next_peer_frame(session1)
	timeline1 << [:pong_verified]
end
timeline1 << [:handoff_returned]

check(failures, "diagnostic received exactly the first business message",
	diagnostic_messages == [message_one], diagnostic_messages.inspect)
check(failures, "the pong is a real opcode-0xA frame emitted during the handoff",
	pong_frame && pong_frame.opcode == 0x0A, pong_frame.inspect)
check(failures, "the pong payload equals the ping payload after unmasking",
	pong_frame && pong_frame.unpack == ping_payload, pong_frame && pong_frame.unpack.inspect)
check(failures, "the client-written pong is masked like a real client frame",
	pong_frame && pong_frame.mask.is_a?(String) && pong_frame.mask.bytesize == 4,
	pong_frame && pong_frame.mask.inspect)
check(failures, "the lease grants read/state observation but no close/write/send authority",
	capabilities[:read] == true && capabilities[:closed?] == true &&
		capabilities[:close] == false && capabilities[:send_text] == false &&
		capabilities[:write] == false, capabilities.inspect)
check(failures, "the lease is returned to the owner after the block",
	client1.receive_lease.nil?, client1.receive_lease.inspect)
check(failures, "handoff return closed neither the transport nor the pool",
	client_io1.close_calls == 0 && pool1.released.empty?,
	"close_calls=#{client_io1.close_calls} releases=#{pool1.released.size}")

# The owner resumes the SAME session and receives the second message.
second_message = client1.read
timeline1 << [:owner_read_second]

check(failures, "the second message is received by the restored owner on the same session",
	second_message && second_message.to_str == message_two, second_message.inspect)
check(failures, "the session is still open before the original lifecycle tears it down",
	client1.closed? == false)

# The original connection lifecycle ends the session: close the connection,
# which closes the pool-aware framer and releases the pooled HTTP connection.
client1.close
timeline1 << [:owner_close_returned]

check(failures, "underlying transport close executes exactly once at final teardown",
	client_io1.close_calls == 1, "close_calls=#{client_io1.close_calls}")
check(failures, "pool resource is returned exactly once",
	pool1.release_count == 1, "release_count=#{pool1.release_count}")
released_token1 = pool1.released.first
check(failures, "the pool record returns the same token acquired for this session",
	released_token1.equal?(token1))

peer_close = read_next_peer_frame(session1)
check(failures, "the peer observes the final real close frame",
	peer_close && peer_close.opcode == 0x08, peer_close.inspect)
check(failures, "the peer sees end-of-stream after the final close frame",
	read_next_peer_frame(session1).nil?)

order1 = timeline1.map(&:first)
check(failures, "release happens after the second message reaches the owner and last",
	order1.index(:owner_read_second) < order1.index(:transport_close) &&
		order1.index(:transport_close) < order1.index(:pool_release) &&
		order1.count(:pool_release) == 1 && order1.count(:transport_close) == 1,
	timeline1.inspect)
check(failures, "pong verification happened before the handoff was returned",
	order1.index(:pong_verified) < order1.index(:handoff_returned) &&
		order1.index(:handoff_returned) < order1.index(:owner_read_second),
	timeline1.inspect)

puts "  timeline: #{timeline1.map(&:first).join(" -> ")}"

# ---------------------------------------------------------------------------
# Scenario 2: the peer closes normally during the handoff. The resumed owner
# must recognise the end of the same session; close and pool return once each.
# ---------------------------------------------------------------------------
puts "Scenario 2: peer normal close during handoff; resumed owner recognises session end"

timeline2 = []
session2 = build_session(timeline2)
client2 = session2[:client]
peer2 = session2[:peer]
peer_framer2 = session2[:peer_framer]
pool2 = session2[:pool]
token2 = session2[:token]
client_io2 = session2[:client_io]

handoff_message = "message-before-close"
close_reason = "normal-close-during-handoff"

# The first message is already queued; the peer's normal close is injected
# below while the diagnostic lease is active (the handoff window).
peer2.send_text(handoff_message)

diagnostic_messages2 = []
client2.receive_handoff do |diagnostic|
	message = diagnostic.read
	diagnostic_messages2 << message.to_str
	timeline2 << [:diagnostic_read_first]

	# The peer closes normally while the diagnostic still holds the read right.
	peer2.send_close(Protocol::WebSocket::Error::NO_ERROR, close_reason)
	timeline2 << [:peer_close_during_handoff]

	check(failures, "the queued close is not consumed by the diagnostic's early return",
		diagnostic.closed? == false, "state=#{client2.instance_variable_get(:@state).inspect}")
end
timeline2 << [:handoff_returned]

check(failures, "diagnostic read the message queued ahead of the close",
	diagnostic_messages2 == [handoff_message], diagnostic_messages2.inspect)
check(failures, "the session is still open immediately after the lease returns",
	client2.closed? == false, "state=#{client2.instance_variable_get(:@state).inspect}")

# The resumed owner reads the queued close frame on the same connection.
end_of_session = client2.read
timeline2 << [:owner_recognized_end]

check(failures, "the resumed owner's read reports the normal session end (nil)",
	end_of_session.nil?, end_of_session.inspect)
check(failures, "the same session is marked closed after the close frame",
	client2.closed? == true)
check(failures, "the close was handled on the same framer/session instance",
	client2.framer.equal?(session2[:framer]))

close_reply = read_next_peer_frame(session2)
reply_code, reply_reason = close_reply ? close_reply.unpack : nil
check(failures, "the owner's read completed the close handshake with a real close reply",
	close_reply && close_reply.opcode == 0x08 && reply_code == Protocol::WebSocket::Error::NO_ERROR &&
		reply_reason == close_reason,
	close_reply && close_reply.unpack.inspect)

# The original lifecycle performs the single underlying close and pool return.
client2.close
timeline2 << [:owner_close_returned]

check(failures, "underlying close executes exactly once for the close-during-handoff session",
	client_io2.close_calls == 1, "close_calls=#{client_io2.close_calls}")
check(failures, "pool resource is returned exactly once for the close-during-handoff session",
	pool2.release_count == 1, "release_count=#{pool2.release_count}")
check(failures, "the returned pool token is the one acquired for the same session",
	pool2.released.first.equal?(token2))
check(failures, "no further frame (no duplicate close) is sent after the handshake reply",
	read_next_peer_frame(session2).nil?)

order2 = timeline2.map(&:first)
check(failures, "the peer close is injected inside the handoff window and read by the resumed owner",
	order2.index(:diagnostic_read_first) < order2.index(:peer_close_during_handoff) &&
		order2.index(:peer_close_during_handoff) < order2.index(:handoff_returned) &&
		order2.index(:handoff_returned) < order2.index(:owner_recognized_end),
	timeline2.inspect)
check(failures, "the owner recognises the end before the single close and pool return",
	order2.index(:owner_recognized_end) < order2.index(:transport_close) &&
		order2.index(:transport_close) < order2.index(:pool_release) &&
		order2.count(:transport_close) == 1 && order2.count(:pool_release) == 1,
	timeline2.inspect)

puts "  timeline: #{timeline2.map(&:first).join(" -> ")}"

# ---------------------------------------------------------------------------
# Lifecycle invariants: exclusive readership and safe return semantics.
# ---------------------------------------------------------------------------
puts "Lifecycle invariants: exclusive reader and block-safe return"

timeline3 = []
session3 = build_session(timeline3)
client3 = session3[:client]

block_error = nil
begin
	client3.receive_handoff do |diagnostic|
		raise "diagnostic tool failed mid-diagnosis"
	end
rescue RuntimeError => error
	block_error = error
end

check(failures, "exceptions from the diagnostic block propagate to the caller",
	block_error&.message == "diagnostic tool failed mid-diagnosis", block_error.inspect)
check(failures, "the lease is returned even when the diagnostic block raises",
	client3.receive_lease.nil?, client3.receive_lease.inspect)

session3[:peer].send_text("message-after-failed-handoff")
after_error_message = client3.read
check(failures, "the owner can continue the same session after a failed handoff",
	after_error_message && after_error_message.to_str == "message-after-failed-handoff",
	after_error_message.inspect)
client3.close

session4 = build_session([])
session4[:peer].send_text("explicit-lease-one")
session4[:peer].send_text("explicit-lease-two")

lease4 = session4[:client].receive_handoff
first4 = lease4.read
check(failures, "explicit lease reads through the same protocol loop",
	first4.to_str == "explicit-lease-one", first4.inspect)
check(failures, "explicit return! returns the read right once", lease4.return! == true)
check(failures, "a second return! is a safe no-op", lease4.return! == false)
check(failures, "reading through a returned lease is rejected",
	begin
		lease4.read
		false
	rescue Async::WebSocket::ReadershipError
		true
	end)
second4 = session4[:client].read
check(failures, "the owner reads the next message after explicit return",
	second4.to_str == "explicit-lease-two", second4.inspect)

leased = session4[:client].receive_handoff
owner_read_blocked =
	begin
		session4[:client].read
		false
	rescue Async::WebSocket::ReadershipError
		true
	end
nested_handoff_blocked =
	begin
		session4[:client].receive_handoff
		false
	rescue Async::WebSocket::ReadershipError
		true
	end
check(failures, "the owner cannot read while a lease is active", owner_read_blocked)
check(failures, "a second concurrent handoff is rejected", nested_handoff_blocked)
leased.return!
session4[:client].close

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
if failures.empty?
	puts ""
	puts "ACCEPTANCE PASSED: all receive-handoff checks succeeded " \
		"(scenario 1 frames/pong/recipient/release timing, scenario 2 " \
		"close-during-handoff with exactly-once close and pool return)."
	exit 0
else
	puts ""
	puts "ACCEPTANCE FAILED: #{failures.size} check(s) failed:"
	failures.each {|label| puts " - #{label}"}
	exit 1
end
