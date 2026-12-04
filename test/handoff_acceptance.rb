# frozen_string_literal: true

# Standalone acceptance driver for the Async::WebSocket::Handoff contract.
#
# It drives the same gateway code over real local transports for both delivery
# paths:
#
#   * HTTP/1.1 Upgrade  (Async::HTTP::Protocol::HTTP1 -> UpgradeResponse, 101)
#   * HTTP/2 CONNECT    (Async::HTTP::Protocol::HTTP2 -> ConnectResponse, 200)
#
# Because this sandbox forbids bind(2) for TCP and named Unix sockets, each
# connection is carried by one end of a Socket.pair(AF_UNIX, SOCK_STREAM) and
# the stock async-http protocol connections are attached directly to the pair.
# The server application is the real Async::WebSocket::Adapters::HTTP gateway
# with `handler: Async::WebSocket::Handoff`; the client uses the library's own
# UpgradeRequest/ConnectRequest handshake and masked WebSocket connection.
#
# The scenario interleaves, while the handler is paused loading configuration:
#
#   early ping  -> answered by the protocol immediately (pong)
#   early text/binary business messages -> buffered, never delivered pre-accept
#   peer normal close (1000 + reason) -> recorded and echoed by the protocol
#
# It then covers a successful takeover control path, two admission failures
# (policy rejection 1008 and configuration-load failure 1011), and isolation
# between a rejected connection and another connection that already completed
# its handoff.
#
# Run:
#   sh .feedback/ruby-env.sh ruby -Ilib test/handoff_acceptance.rb
#
# Exits 0 when every assertion passes, 1 otherwise. This file is also safe to
# load under `sus` (the executable section only runs when executed directly).

require_relative "../lib/async/websocket"
require_relative "../lib/async/websocket/request"
require_relative "../lib/async/websocket/adapters/http"

require "socket"
require "async"
require "async/http/protocol/http1"
require "async/http/protocol/http2"
require "protocol/http/headers"
require "protocol/websocket/framer"

module HandoffAcceptance
	CHECKS = []
	FAILURES = []
	
	def self.check(name, condition, detail = nil)
		ok = !!condition
		CHECKS << [name, ok]
		FAILURES << [name, detail] unless ok
		puts "#{ok ? "PASS" : "FAIL"}  #{name}#{detail && !ok ? "  -- #{detail.inspect}" : ""}"
		$stdout.flush
	end
	
	def self.summary
		passed = CHECKS.count { |_, ok| ok }
		puts
		puts "ACCEPTANCE_RESULT pass=#{passed} fail=#{FAILURES.size} total=#{CHECKS.size}"
		if FAILURES.any?
			puts "Failures:"
			FAILURES.each { |name, detail| puts "  - #{name}#{detail ? " (#{detail.inspect})" : ""}" }
		end
		FAILURES.empty?
	end
	
	# Poll a predicate cooperatively on the Async reactor.
	def self.wait_until(timeout: 8, &predicate)
		deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
		until predicate.call
			return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
			sleep(0.02)
		end
		true
	end
	
	# A server-side session for one driven connection.
	class Session
		attr_reader :transport, :version, :path, :id
		attr_accessor :handoff, :decision, :handler_started, :handler_eof,
			:load_error, :rejected, :app_events
		attr_reader :handler_messages, :close_callbacks
		
		def initialize(id, transport, version, path)
			@id = id
			@transport = transport
			@version = version
			@path = path
			
			@gate = Async::Variable.new
			@decision = nil
			@released = false
			
			@handler_messages = []
			@close_callbacks = []
			@app_events = []
			
			@handoff = nil
			@handler_started = false
			@handler_eof = false
			@load_error = nil
			@rejected = false
		end
		
		def release!(decision)
			@decision = decision
			return if @released
			
			@released = true
			@gate.resolve(nil)
		end
		
		def await_gate
			@gate.value
		end
	end
	
	# Shared gateway state: one application for every driven connection.
	class Gateway
		attr_reader :sessions, :config_loads
		
		def initialize
			@sessions = []
			@config_loads = 0
			@next_id = 0
		end

		attr_reader :next_id

		def next_id!
			@next_id += 1
		end
		
		def session_for(path)
			@sessions.find { |session| session.path == path }
		end
		
		# Simulate the upper layer loading project configuration. A project marked
		# as broken fails to load; everything else succeeds.
		def load_config!(session)
			@config_loads += 1
			
			if session.path.include?("/reject-load")
				raise RuntimeError, "project configuration parse error (missing projects.yml)"
			end
			
			{project: session.path, loaded: true}
		end
		
		def app
			gateway = self

			Protocol::HTTP::Middleware.for do |request|
				transport = request.version.to_s =~ /http\/2/i ? :connect : :upgrade

				session = Session.new(gateway.next_id!, transport, request.version, request.path)
				gateway.sessions << session
				
				Async::WebSocket::Adapters::HTTP.open(request, handler: Async::WebSocket::Handoff) do |handoff|
					session.handoff = handoff
					handoff.on_close = lambda do |code, reason|
						session.close_callbacks << [code, reason]
					end
					
					# The handler pauses here while project configuration is loaded.
					session.await_gate
					
					case session.decision
					when :observe_close
						session.app_events << [:released_pending, handoff.state, handoff.buffered_count]
					when :accept_echo
						session.handler_started = true
						handoff.accept do |connection|
							while message = connection.read
								session.handler_messages << [message.class.name.split("::").last, message.to_str]
								connection.write(message)
							end
							session.handler_eof = true
						end
					when :reject_policy
						session.rejected = true
						handoff.reject(Async::WebSocket::Error::POLICY_VIOLATION, "project access denied")
					when :reject_load
						begin
							gateway.load_config!(session)
						rescue => error
							session.load_error = error
							handoff.reject(
								Async::WebSocket::Error::INTERNAL_ERROR,
								"configuration load failed: #{error.class}: #{error.message}"
							)
						end
						session.rejected = true
					else
						session.app_events << [:unknown_decision, session.decision]
					end
				end or Protocol::HTTP::Response[404, {}, ["websocket gateway: no upgrade"]]
			end
		end
	end
	
	# Client side of one driven connection: library handshake + a background frame
	# recorder that captures every received frame before protocol application.
	class Client
		attr_reader :ws, :info, :frames, :reader_error
		
		def initialize(ws, **info)
			@ws = ws
			@info = info
			@frames = []
			@reader_error = nil
			
			@reader = Async::Task.current.async do
				begin
					loop do
						frame = @ws.read_frame do |received|
							record(received)
						end
						break if frame.nil?

						# `Connection#read_frame` applies data frames into `Connection#frames`
						# for message assembly; the high-level `read` resets that buffer after
						# a complete message. This recorder inspects raw frames and drives only
						# unfragmented messages, so reset it here to keep subsequent frames
						# from being misread as continuations.
						if frame.data? && frame.finished?
							@ws.frames = []
						end
					end
				rescue => error
					@reader_error = error
					@frames << [:reader_error, error.class.name, error.message]
				end
			end
		end
		
		def record(frame)
			case frame.opcode
			when 0x1 then @frames << [:text, frame.unpack.dup]
			when 0x2 then @frames << [:binary, frame.unpack.dup]
			when 0x9 then @frames << [:ping, frame.unpack.dup]
			when 0xA then @frames << [:pong, frame.unpack.dup]
			when 0x8 then @frames << [:close, *frame.unpack]
			else @frames << [:other, frame.opcode]
			end
		end
		
		def send_ping(data)
			@ws.send_ping(data)
			@ws.flush
		end
		
		def send_text(data)
			@ws.send_text(data)
			@ws.flush
		end
		
		def send_binary(data)
			@ws.send_binary(data)
			@ws.flush
		end
		
		def send_close(code, reason)
			@ws.send_close(code, reason)
		end
		
		def frame_kinds
			@frames.map(&:first)
		end
		
		def pong_for?(payload)
			@frames.any? { |frame| frame[0] == :pong && frame[1] == payload }
		end
		
		def data_payloads(kind = nil)
			@frames.select { |frame| frame[0] == :text || frame[0] == :binary }
				.select { |frame| kind.nil? || frame[0] == kind }
				.map { |frame| frame[1] }
		end
		
		def close_frame
			@frames.reverse.find { |frame| frame[0] == :close }
		end
		
		def close_error_code
			error = @reader_error
			error.respond_to?(:code) ? error.code : nil
		end
		
		def close
			@ws.close rescue nil
			@reader.stop rescue nil
		end
	end
	
	# A live socket-pair connection plus its server protocol task and teardown.
	class Connection
		attr_reader :client, :session, :path, :transport
		
		def initialize(transport, path, client, server_task, server_conn, client_conn, server_io, client_io)
			@transport = transport
			@path = path
			@client = client
			@server_task = server_task
			@server_conn = server_conn
			@client_conn = client_conn
			@server_io = server_io
			@client_io = client_io
		end
		
		def session=(session)
			@session = session
		end
		
		def teardown
			@client.close
			@server_task.stop rescue nil
			@server_conn.close rescue nil
			@client_conn.close rescue nil
			@server_io.close rescue nil
			@client_io.close rescue nil
		end
	end
	
	class Harness
		def initialize(gateway)
			@gateway = gateway
			@counter = 0
		end
		
		attr_reader :gateway
		
		def connect(transport, scenario)
			@counter += 1
			nonce = "#{Process.pid}-#{@counter}-#{object_id}"
			path = "/#{scenario}/#{nonce}"
			proto = transport == :upgrade ? Async::HTTP::Protocol::HTTP1 : Async::HTTP::Protocol::HTTP2
			
			server_io, client_io = Socket.pair(Socket::AF_UNIX, Socket::SOCK_STREAM, 0)
			server_io.nonblock = true
			client_io.nonblock = true
			
			server_ready = Async::Variable.new
			server_task = Async::Task.current.async do
				begin
					server_conn = proto.server(server_io)
					server_ready.resolve(server_conn)
					server_conn.each do |request|
						@gateway.app.call(request)
					end
				rescue => error
					server_ready.reject(error) unless server_ready.resolved?
					warn("server task failure (#{transport}/#{scenario}): #{error.class}: #{error.message}")
					warn(error.backtrace.first(8).join("\n")) if error.backtrace
				end
			end
			
			# The client side performs the HTTP/2 preface (or wraps the HTTP/1 socket).
			client_conn = proto.client(client_io)
			server_conn = server_ready.value
			
			headers = Protocol::HTTP::Headers[{}]
			request = Async::WebSocket::Request.new("http", "localhost", path, headers)
			wrapper = request.call(client_conn)
			raise "WebSocket handshake failed for #{transport}/#{scenario}: status=#{wrapper.status}" unless wrapper.stream?
			
			framer = Protocol::WebSocket::Framer.new(wrapper.stream)
			ws = Async::WebSocket::Connection.call(framer, nil, nil, mask: true)
			client = Client.new(ws, status: wrapper.status, headers: wrapper.headers.to_h)

			connection = Connection.new(transport, path, client, server_task, server_conn, client_conn, server_io, client_io)

			session = HandoffAcceptance.wait_until(timeout: 5) do
				@gateway.session_for(path)
			end ? @gateway.session_for(path) : nil
			connection.session = session

			connection
		end
	end
	
	module Scenarios
		module_function
		
		def run_early_close(harness, transport)
			label = "[#{transport}] early ping+messages+normal-close during pause"
			conn = harness.connect(transport, "early-close")
			client = conn.client
			session = conn.session
			begin
				HandoffAcceptance.check("#{label}: handshake response is 101/200",
					client.info[:status] == (transport == :upgrade ? 101 : 200),
					"status=#{client.info[:status]} headers=#{client.info[:headers].keys.inspect}")
				HandoffAcceptance.check("#{label}: upgrade returns accept digest header",
					transport != :upgrade || client.info[:headers].key?("sec-websocket-accept"),
					client.info[:headers].keys.inspect)
				
				ping_payload = "early-ping-#{transport}"
				text_payload = "early-text-#{transport}"
				binary_payload = "early-binary-#{transport}"
				close_reason = "peer-normal-#{transport}"
				
				client.send_ping(ping_payload)
				client.send_text(text_payload)
				client.send_binary(binary_payload)
				client.send_close(1000, close_reason)
				
				observed = HandoffAcceptance.wait_until do
					session&.handoff&.close_code == 1000 && client.pong_for?(ping_payload)
				end
				HandoffAcceptance.check("#{label}: pump processed peer close and pong", observed,
					"handoff=#{session&.handoff&.inspect} frames=#{client.frames.inspect[0, 300]}")
				
				HandoffAcceptance.check("#{label}: recorded close code/reason",
					session.handoff.close_code == 1000 && session.handoff.close_reason == close_reason,
					"code=#{session.handoff&.close_code} reason=#{session.handoff&.close_reason.inspect}")
				HandoffAcceptance.check("#{label}: close callback fired with code/reason",
					session.close_callbacks == [[1000, close_reason]],
					session.close_callbacks.inspect)
				HandoffAcceptance.check("#{label}: control ping answered with matching pong",
					client.pong_for?(ping_payload), client.frames.inspect)
				HandoffAcceptance.check("#{label}: business messages buffered (2) before takeover",
					session.handoff.buffered_count == 2,
					"buffered=#{session.handoff&.buffered_count}")
				HandoffAcceptance.check("#{label}: no handler callback before accept",
					session.handler_messages.empty? && session.handler_started == false)
				HandoffAcceptance.check("#{label}: handoff still pending (never accepted)",
					session.handoff.pending? && !session.handoff.accepted? && !session.handoff.rejected?)
				
				session.release!(:observe_close)
				HandoffAcceptance.wait_until(timeout: 3) { session.app_events.any? }
				sleep(0.3)
				
				close_frame = client.close_frame
				HandoffAcceptance.check("#{label}: peer received echoed normal close 1000/reason",
					close_frame && close_frame[1] == 1000 && close_frame[2] == close_reason,
					close_frame.inspect)
				HandoffAcceptance.check("#{label}: early business data never echoed to client",
					client.data_payloads.empty?, client.data_payloads.inspect)
			ensure
				conn.teardown
			end
		end
		
		def run_accept_takeover(harness, transport)
			label = "[#{transport}] successful takeover control path"
			conn = harness.connect(transport, "accept-echo")
			client = conn.client
			session = conn.session
			begin
				early_ping = "pre-takeover-ping-#{transport}"
				early_text = "early-one-#{transport}"
				early_binary = "early-two-#{transport}"
				late_text = "late-three-#{transport}"
				post_ping = "post-takeover-ping-#{transport}"
				client_close_reason = "client-done-#{transport}"
				
				client.send_ping(early_ping)
				client.send_text(early_text)
				client.send_binary(early_binary)
				
				buffered = HandoffAcceptance.wait_until do
					session&.handoff&.buffered_count == 2 && client.pong_for?(early_ping)
				end
				HandoffAcceptance.check("#{label}: early frames buffered and ping answered during pause",
					buffered, "handoff=#{session&.handoff&.inspect}")
				HandoffAcceptance.check("#{label}: handler has not run while paused",
					session.handler_messages.empty? && !session.handler_started)
				
				session.release!(:accept_echo)
				
				delivered = HandoffAcceptance.wait_until do
					session.handler_messages.size == 2 &&
						client.data_payloads.include?(early_text) &&
						client.data_payloads.include?(early_binary)
				end
				HandoffAcceptance.check("#{label}: buffered messages delivered once in order after accept",
					delivered && session.handler_messages == [["TextMessage", early_text], ["BinaryMessage", early_binary]],
					session.handler_messages.inspect)
				HandoffAcceptance.check("#{label}: buffered messages echoed with correct types",
					client.frames.any? { |f| f[0] == :text && f[1] == early_text } &&
						client.frames.any? { |f| f[0] == :binary && f[1] == early_binary },
					client.frames.inspect[0, 400])
				
				client.send_text(late_text)
				client.send_ping(post_ping)
				
				live = HandoffAcceptance.wait_until do
					session.handler_messages.size == 3 &&
						client.data_payloads.include?(late_text) &&
						client.pong_for?(post_ping)
				end
				HandoffAcceptance.check("#{label}: post-accept message delivered and echoed once",
					live && session.handler_messages.count { |_, payload| payload == late_text } == 1,
					session.handler_messages.inspect)
				HandoffAcceptance.check("#{label}: post-accept ping answered by pump",
					client.pong_for?(post_ping), client.frames.inspect)
				HandoffAcceptance.check("#{label}: full handler delivery order/types",
					session.handler_messages == [
						["TextMessage", early_text],
						["BinaryMessage", early_binary],
						["TextMessage", late_text],
					], session.handler_messages.inspect)
				HandoffAcceptance.check("#{label}: each echoed payload appears exactly once",
					client.data_payloads.count(early_text) == 1 &&
						client.data_payloads.count(early_binary) == 1 &&
						client.data_payloads.count(late_text) == 1,
					client.data_payloads.inspect)
				
				client.send_close(1000, client_close_reason)
				closed = HandoffAcceptance.wait_until do
					session.handler_eof && client.close_frame &&
						client.close_frame[1] == 1000 && client.close_frame[2] == client_close_reason
				end
				HandoffAcceptance.check("#{label}: graceful close after takeover (1000/reason both sides)",
					closed && session.handoff.close_code == 1000 &&
						session.handoff.close_reason == client_close_reason &&
						session.close_callbacks == [[1000, client_close_reason]],
					"handler_eof=#{session.handler_eof} peer=#{session.handoff&.close_code}/#{session.handoff&.close_reason} cb=#{session.close_callbacks.inspect} client_close=#{client.close_frame.inspect}")
			ensure
				conn.teardown
			end
		end
		
		def run_reject(harness, transport, kind)
			label = "[#{transport}] admission failure (#{kind}) discards early data"
			scenario = kind == :policy ? "reject-policy" : "reject-load"
			conn = harness.connect(transport, scenario)
			client = conn.client
			session = conn.session
			begin
				ping_payload = "reject-ping-#{transport}-#{kind}"
				secret = "must-never-reach-handler-#{transport}-#{kind}"
				
				client.send_ping(ping_payload)
				client.send_text(secret)
				
				buffered = HandoffAcceptance.wait_until do
					session&.handoff&.buffered_count == 1 && client.pong_for?(ping_payload)
				end
				HandoffAcceptance.check("#{label}: control handled and data buffered before decision",
					buffered, "handoff=#{session&.handoff&.inspect}")
				HandoffAcceptance.check("#{label}: handler never invoked while pending",
					session.handler_messages.empty? && !session.handler_started)
				
				session.release!(kind == :policy ? :reject_policy : :reject_load)
				
				expected_code = kind == :policy ? 1008 : 1011
				expected_reason_prefix = kind == :policy ? "project access denied" : "configuration load failed"
				closed = HandoffAcceptance.wait_until(timeout: 6) do
					client.close_frame && client.close_frame[1] == expected_code
				end
				
				close_frame = client.close_frame
				HandoffAcceptance.check("#{label}: peer receives #{expected_code} close with reason",
					closed && close_frame[1] == expected_code && close_frame[2].to_s.start_with?(expected_reason_prefix),
					close_frame.inspect)
				HandoffAcceptance.check("#{label}: client protocol surfaces close code",
					client.close_error_code == expected_code,
					"error=#{client.reader_error&.class} code=#{client.close_error_code.inspect}")
				HandoffAcceptance.check("#{label}: handoff marked rejected and buffer discarded",
					session.handoff.rejected? && session.handoff.buffered_count == 0,
					session.handoff.inspect)
				HandoffAcceptance.check("#{label}: early data never delivered to a handler",
					session.handler_messages.empty? && !session.handler_started &&
						!client.data_payloads.include?(secret),
					"handler=#{session.handler_messages.inspect} client_data=#{client.data_payloads.inspect}")
				if kind == :load
					HandoffAcceptance.check("#{label}: configuration load failure was recorded",
						session.load_error.is_a?(RuntimeError) && session.load_error.message.include?("configuration parse error"),
						session.load_error.inspect)
				end
			ensure
				conn.teardown
			end
		end
		
		def run_isolation(harness, transport)
			label = "[#{transport}] failure isolation across connections"
			
			# Connection A completes its handoff and is actively serving.
			conn_a = harness.connect(transport, "isolation-accept")
			client_a = conn_a.client
			session_a = conn_a.session
			
			# Connection B is rejected (policy) while A is live.
			conn_b = harness.connect(transport, "reject-policy")
			client_b = conn_b.client
			session_b = conn_b.session
			
			begin
				session_a.release!(:accept_echo)
				a_ready = HandoffAcceptance.wait_until do
					session_a.handler_started && session_a.handler_messages.size >= 0
				end
				HandoffAcceptance.check("#{label}: connection A handoff accepted", a_ready && session_a.handoff.accepted?)
				
				a_before = "A-before-failure-#{transport}"
				client_a.send_text(a_before)
				a_echoed = HandoffAcceptance.wait_until { client_a.data_payloads.include?(a_before) }
				HandoffAcceptance.check("#{label}: A serves traffic before B fails", a_echoed, client_a.frames.inspect[0, 300])
				
				b_ping = "B-ping-#{transport}"
				b_secret = "B-secret-#{transport}"
				client_b.send_ping(b_ping)
				client_b.send_text(b_secret)
				HandoffAcceptance.wait_until do
					session_b&.handoff&.buffered_count == 1 && client_b.pong_for?(b_ping)
				end
				session_b.release!(:reject_policy)
				b_rejected = HandoffAcceptance.wait_until(timeout: 6) do
					client_b.close_frame && client_b.close_frame[1] == 1008
				end
				HandoffAcceptance.check("#{label}: B is rejected with 1008",
					b_rejected && session_b.handoff.rejected? &&
						client_b.close_frame[2] == "project access denied",
					client_b.close_frame.inspect)
				HandoffAcceptance.check("#{label}: B early data never reached a handler",
					session_b.handler_messages.empty? && !client_b.data_payloads.include?(b_secret))
				
				# A must still be fully functional after B's admission failure.
				a_after = "A-after-failure-#{transport}"
				a_ping = "A-ping-#{transport}"
				client_a.send_text(a_after)
				client_a.send_ping(a_ping)
				a_still_ok = HandoffAcceptance.wait_until do
					client_a.data_payloads.include?(a_after) && client_a.pong_for?(a_ping)
				end
				HandoffAcceptance.check("#{label}: A still echoes messages after B failure",
					a_still_ok && session_a.handler_messages.map(&:last).include?(a_after),
					"handler=#{session_a.handler_messages.inspect} frames=#{client_a.frames.inspect[0, 400]}")
				HandoffAcceptance.check("#{label}: A still answers pings after B failure",
					client_a.pong_for?(a_ping))
				HandoffAcceptance.check("#{label}: A remains accepted/open",
					session_a.handoff.accepted? && !session_a.handoff.rejected? && !session_a.handoff.closed?)
				HandoffAcceptance.check("#{label}: A delivered both messages in order",
					session_a.handler_messages.map(&:last) == [a_before, a_after],
					session_a.handler_messages.inspect)
				
				client_a.send_close(1000, "A-normal-done")
				a_closed = HandoffAcceptance.wait_until do
					session_a.handler_eof && client_a.close_frame && client_a.close_frame[1] == 1000
				end
				HandoffAcceptance.check("#{label}: A closes normally with 1000 after isolation test",
					a_closed && session_a.handoff.close_code == 1000,
					"eof=#{session_a.handler_eof} close=#{session_a.handoff&.close_code} client=#{client_a.close_frame.inspect}")
			ensure
				conn_a.teardown
				conn_b.teardown
			end
		end
	end
	
	def self.run_contract_unit_checks
		label = "[unit] Handoff state contract"
		stub_connection = Class.new do
			attr_accessor :closed_calls, :frames, :reader
			def initialize
				@closed_calls = []
				@frames = []
				@reader = self
			end
			def read_frame
				nil
			end
			def flush; end
			def close(code = nil, reason = "")
				@closed_calls << [code, reason]
			end
			def closed?
				false
			end
			def protocol
				"test-protocol"
			end
			def unpack_frames(frames)
				""
			end
		end.new
		
		Sync do
			handoff = Async::WebSocket::Handoff.new(stub_connection)
			check("#{label}: starts pending with no buffer", handoff.pending? && handoff.buffered_count == 0)
			
			raised = begin
				handoff.read
				false
			rescue Async::WebSocket::HandoffError
				true
			end
			check("#{label}: read before accept raises HandoffError", raised)
			
			handoff.reject(Async::WebSocket::Error::POLICY_VIOLATION, "nope")
			check("#{label}: reject transitions and closes with 1008/reason",
				handoff.rejected? && stub_connection.closed_calls.include?([1008, "nope"]),
				stub_connection.closed_calls.inspect)
			
			double_reject = begin
				handoff.reject; false
			rescue Async::WebSocket::HandoffError
				true
			end
			check("#{label}: double reject raises HandoffError", double_reject)
			
			double_accept = begin
				handoff.accept; false
			rescue Async::WebSocket::HandoffError
				true
			end
			check("#{label}: accept after reject raises HandoffError", double_accept)
		end
	end
	
	def self.run_legacy_echo_check
		label = "[legacy] default Connection handler still works over pair"
		server_io, client_io = Socket.pair(Socket::AF_UNIX, Socket::SOCK_STREAM, 0)
		server_io.nonblock = true
		client_io.nonblock = true
		
		app = Protocol::HTTP::Middleware.for do |request|
			Async::WebSocket::Adapters::HTTP.open(request) do |connection|
				while message = connection.read
					connection.write(message)
				end
			end or Protocol::HTTP::Response[404, {}, []]
		end
		
		server_task = Async::Task.current.async do
			server_conn = Async::HTTP::Protocol::HTTP1.server(server_io)
			server_conn.each { |request| app.call(request) }
		end
		client_conn = Async::HTTP::Protocol::HTTP1.client(client_io)
		
		Sync do
			request = Async::WebSocket::Request.new("http", "localhost", "/echo", Protocol::HTTP::Headers[{}])
			wrapper = request.call(client_conn)
			raise "legacy handshake failed" unless wrapper.stream?
			ws = Async::WebSocket::Connection.call(Protocol::WebSocket::Framer.new(wrapper.stream), nil, nil, mask: true)
			ws.send_text("legacy-echo"); ws.flush
			message = ws.read
			check("#{label}: echo round trip", message.to_str == "legacy-echo", message.inspect)
			ws.close
		end
		server_task.stop rescue nil
		server_io.close rescue nil
		client_io.close rescue nil
	end
end

if __FILE__ == File.expand_path($0) || $PROGRAM_NAME == __FILE__
	# Hard safety net: a wedged driver must fail loudly instead of hanging the harness.
	watchdog = Thread.new do
		sleep(120)
		warn "handoff_acceptance: watchdog timeout after 120s"
		exit(3)
	end
	watchdog.abort_on_exception = true
	
	Sync do
		HandoffAcceptance.run_contract_unit_checks
		HandoffAcceptance.run_legacy_echo_check

		gateway = HandoffAcceptance::Gateway.new
		harness = HandoffAcceptance::Harness.new(gateway)

		run_case = lambda do |label, &case_block|
			begin
				case_block.call
			rescue => error
				HandoffAcceptance.check("#{label}: scenario completed without raised error", false,
					"#{error.class}: #{error.message}\n#{error.backtrace.first(10).join("\n")}")
			end
		end

		[:upgrade, :connect].each do |transport|
			run_case.call("#{transport} early-close") do
				HandoffAcceptance::Scenarios.run_early_close(harness, transport)
			end
			run_case.call("#{transport} accept-takeover") do
				HandoffAcceptance::Scenarios.run_accept_takeover(harness, transport)
			end
			run_case.call("#{transport} reject-policy") do
				HandoffAcceptance::Scenarios.run_reject(harness, transport, :policy)
			end
			run_case.call("#{transport} reject-load") do
				HandoffAcceptance::Scenarios.run_reject(harness, transport, :load)
			end
			run_case.call("#{transport} isolation") do
				HandoffAcceptance::Scenarios.run_isolation(harness, transport)
			end
		end

		success = HandoffAcceptance.summary
		exit(success ? 0 : 1)
	end
end
