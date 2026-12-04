# frozen_string_literal: true

# Acceptance coverage for the real startup boundary of an HTTP/1 CONNECT
# handoff:
#
# - A 200 (or any successful tunnel response) is the only point at which the
#   underlying IO — together with bytes already left after the handshake — is
#   handed to the application.
# - An ordinary rejection is read as a normal response body; the Connection
#   keeps ownership of the stream and its close.
# - Cancellation scheduled before vs. after the handoff changes who may close
#   the real connection, and the original caller observes the outcome.

require "protocol/http1/connection"

require "tunnel_handoff_context"

describe Protocol::HTTP1::Connection do
	include_context TunnelHandoffContext

	with "a successful HTTP/1 CONNECT tunnel" do
		it "hands the usable tunnel IO and the bytes left after the handshake to the application" do
			first_tunnel_bytes = "TUNNEL-FIRST-BYTE-0123456789"

			peer = Thread.new do
				TunnelHandoff::Peer.read_request_headers(server_stream)
				# The handshake and the first tunnel bytes arrive in one write, so
				# the bytes are already on the connection when headers finish parsing.
				TunnelHandoff::Peer.accept_connect(server_stream, first_tunnel_bytes)
			end

			result = TunnelHandoff.establish(client, target: "target.example:443")

			# The original caller receives a working tunnel result, not a response.
			expect(result[:outcome]).to be == :tunnel
			expect(result[:status]).to be == 200

			# The application receives the exact, real underlying stream.
			expect(result[:tunnel]).to be == client_stream
			expect(client).to be(:hijacked?)
			expect(client.stream).to be_nil

			# The first byte after the handshake was consumed by the tunnel owner.
			expect(result[:first_chunk]).to be == first_tunnel_bytes

			# The parser only constructed the tunnel remainder body; it never drained it.
			expect(result[:body]).to be_a(Protocol::HTTP1::Body::Remainder)

			# The handoff itself only flushes; it must not close the real stream.
			expect(client_stream.close_count).to be == 0

			# Close responsibility now belongs to the application: exactly one real close.
			result[:tunnel].close
			expect(client_stream.close_count).to be == 1

			# A late cleanup through the detached Connection must not close the tunnel again.
			client.close
			expect(client_stream.close_count).to be == 1

			peer.join(5)
		ensure
			peer&.kill
			peer&.join(2)
			server_stream.close rescue nil
		end

		it "reports cancellation after handoff and leaves the close to the tunnel owner" do
			# Fires when the caller parks in the first tunnel read after hijack.
			tunnel_read_entered = Queue.new
			client_stream.on_read do |method|
				tunnel_read_entered << method if method == :readpartial
			end

			peer = Thread.new do
				TunnelHandoff::Peer.read_request_headers(server_stream)
				# Handshake only: no tunnel bytes, so the post-handoff read blocks.
				server_stream.write("HTTP/1.1 200 OK\r\n\r\n")
				server_stream.flush
				sleep(10)
			rescue StandardError
				# Torn down by the test cleanup.
			end

			caller = Thread.new do
				TunnelHandoff.establish(client, target: "target.example:443")
			end

			expect(tunnel_read_entered.pop(timeout: 5)).to be == :readpartial
			sleep(0.05)
			caller.raise(TunnelHandoff::Canceled, "tunnel session canceled after handoff")
			caller.join(5)

			result = caller.value

			# The original caller observes the cancellation, but the takeover already happened.
			expect(result[:outcome]).to be == :canceled
			expect(result[:error]).to be_a(TunnelHandoff::Canceled)
			expect(result[:hijacked]).to be == true
			expect(result[:tunnel]).to be == client_stream

			# The Connection detached the stream, so cancellation cleanup must not close it.
			expect(client_stream.close_count).to be == 0
			client.close
			expect(client_stream.close_count).to be == 0

			# The application is the real owner and closes the connection exactly once.
			result[:tunnel].close
			expect(client_stream.close_count).to be == 1
		ensure
			peer&.kill
			peer&.join(2)
			server_stream.close rescue nil
		end

		it "reports cancellation before handoff and closes the connection exactly once" do
			# Fires when the caller blocks waiting for the response status line.
			response_read_entered = Queue.new
			client_stream.on_read do |method|
				response_read_entered << method if method == :gets
			end

			peer = Thread.new do
				TunnelHandoff::Peer.read_request_headers(server_stream)
				# The proxy never answers: the caller stays parked in the handshake read.
				sleep(10)
			rescue StandardError
				# Torn down by the test cleanup.
			end

			caller = Thread.new do
				TunnelHandoff.establish(client, target: "target.example:443")
			end

			expect(response_read_entered.pop(timeout: 5)).to be == :gets
			sleep(0.05)
			caller.raise(TunnelHandoff::Canceled, "canceled while waiting for CONNECT response")
			caller.join(5)

			result = caller.value

			# No tunnel was ever transferred; the original caller gets the cancellation.
			expect(result[:outcome]).to be == :canceled
			expect(result[:error]).to be_a(TunnelHandoff::Canceled)
			expect(result[:hijacked]).to be == false
			expect(result[:tunnel]).to be_nil

			# The Connection still owned the stream, so its cleanup performs the single real close.
			expect(client_stream.close_count).to be == 1
		ensure
			peer&.kill
			peer&.join(2)
			server_stream.close rescue nil
		end
	end

	with "an ordinary CONNECT rejection" do
		it "reads the normal response body and keeps close responsibility with the connection" do
			error_body = "CONNECT denied by policy!"
			request_line = Queue.new

			peer = Thread.new do
				line = server_stream.gets(Protocol::HTTP1::Connection::CRLF)
				request_line << line&.chomp
				TunnelHandoff::Peer.read_request_headers(server_stream)
				TunnelHandoff::Peer.reject_connect(
					server_stream,
					status: 403,
					reason: "Forbidden",
					body: error_body
				)
				server_stream.close rescue nil
			rescue StandardError
				# The client may close first; the scripted peer is best-effort.
			end

			result = TunnelHandoff.establish(client, target: "target.example:443")

			# The pair really carried the CONNECT handshake.
			expect(request_line.pop(timeout: 5)).to be == "CONNECT target.example:443 HTTP/1.1"

			# The original caller receives the ordinary rejection with its body.
			expect(result[:outcome]).to be == :rejected
			expect(result[:status]).to be == 403
			expect(result[:body]).to be == error_body
			expect(result[:ownership]).to be == :connection
			expect(result.key?(:tunnel)).to be == false

			# No takeover occurred, so the Connection closes the real stream exactly once.
			expect(client_stream.close_count).to be == 1

			peer.join(5)
		ensure
			peer&.kill
			peer&.join(2)
			server_stream.close rescue nil
		end

		it "reports cancellation while the rejection response is pending and closes once" do
			response_read_entered = Queue.new
			client_stream.on_read do |method|
				response_read_entered << method if method == :gets
			end
			release_peer = Queue.new

			peer = Thread.new do
				TunnelHandoff::Peer.read_request_headers(server_stream)
				release_peer.pop(timeout: 10)
				TunnelHandoff::Peer.reject_connect(
					server_stream,
					status: 407,
					reason: "Proxy Authentication Required",
					body: ""
				)
			rescue StandardError
				# The client canceled and closed its end before the rejection was sent.
			end

			caller = Thread.new do
				TunnelHandoff.establish(client, target: "target.example:443")
			end

			expect(response_read_entered.pop(timeout: 5)).to be == :gets
			sleep(0.05)
			caller.raise(TunnelHandoff::Canceled, "canceled while rejection response was pending")
			caller.join(5)

			result = caller.value

			# Rejection was never delivered; the original caller gets the cancellation.
			expect(result[:outcome]).to be == :canceled
			expect(result[:error]).to be_a(TunnelHandoff::Canceled)
			expect(result[:hijacked]).to be == false
			expect(result[:tunnel]).to be_nil

			# The Connection owns the stream on this path and closes it exactly once.
			expect(client_stream.close_count).to be == 1

			release_peer << :go
			peer.join(5)
		ensure
			release_peer << :go rescue nil
			peer&.kill
			peer&.join(2)
			server_stream.close rescue nil
		end
	end
end
