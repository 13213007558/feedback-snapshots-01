# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "protocol/http2/approval"
require "protocol/http2/connection_context"

describe Protocol::HTTP2::Approval do
	let(:settings) {Protocol::HTTP2::Settings.new}
	let(:approval) {subject.new}
	
	it "is pending until it is frozen" do
		expect(approval.state).to be == :pending
		expect(approval.capabilities).to be_nil
		expect(approval.reason).to be_nil
		expect(approval).not.to be(:required?)
		expect(approval).not.to be(:decided?)
	end
	
	it "requires an approval when a policy is configured" do
		approval = subject.new(->(capabilities){true})
		
		expect(approval).to be(:required?)
		expect(approval).to be(:pending?)
		expect(approval.reason).to be == Protocol::HTTP2::Approval::PENDING_REASON
	end
	
	it "freezes an approved result" do
		approval = subject.new(->(capabilities){capabilities.maximum_concurrent_streams >= 10})
		remote = Protocol::HTTP2::Settings.new
		
		local = Protocol::HTTP2::Settings.new
		local.maximum_concurrent_streams = 10
		
		expect(approval.freeze!(local, remote)).to be == approval
		expect(approval.state).to be == :approved
		expect(approval).to be(:approved?)
		expect(approval).to be(:decided?)
		expect(approval).not.to be(:pending?)
		expect(approval.reason).to be_nil
		
		expect(approval.capabilities.maximum_concurrent_streams).to be == 10
		expect(approval.capabilities.local.maximum_concurrent_streams).to be == 10
	end
	
	it "freezes a rejected result with the reason from the policy" do
		approval = subject.new(->(capabilities){"maximum concurrent streams must be at least 10"})
		
		approval.freeze!(settings, settings)
		
		expect(approval.state).to be == :rejected
		expect(approval).to be(:rejected?)
		expect(approval.reason).to be == "maximum concurrent streams must be at least 10"
	end
	
	it "uses the default reason when the policy rejects without one" do
		approval = subject.new(->(capabilities){false})
		
		approval.freeze!(settings, settings)
		
		expect(approval.state).to be == :rejected
		expect(approval.reason).to be == Protocol::HTTP2::Approval::REJECTED_REASON
	end
	
	it "rejects when the policy raises an error" do
		approval = subject.new(->(capabilities){raise "failure"})
		
		approval.freeze!(settings, settings)
		
		expect(approval.state).to be == :rejected
		expect(approval.reason).to be =~ /Approval policy failed: failure/
	end
	
	it "cannot be frozen twice" do
		approval = subject.new
		
		approval.freeze!(settings, settings)
		
		expect(approval.state).to be == :approved
	end
	
	it "does not change the frozen result when the policy changes afterwards" do
		approval = subject.new(->(capabilities){true})
		approval.freeze!(settings, settings)
		
		expect(approval).to be(:approved?)
		
		approval.policy = ->(capabilities){false}
		
		expect(approval).to be(:approved?)
		expect(approval.reason).to be_nil
	end
	
	it "uses the policy which is current when it is frozen" do
		approval = subject.new(->(capabilities){false})
		
		approval.policy = ->(capabilities){true}
		approval.freeze!(settings, settings)
		
		expect(approval).to be(:approved?)
	end
	
	it "can be inspected as a hash" do
		approval = subject.new(->(capabilities){true})
		
		approval.freeze!(settings, settings)
		
		expect(approval.to_h).to have_keys(
			state: be == :approved,
			reason: be_nil,
			capabilities: be_a(Hash),
		)
	end
end
with "client and server startup approval" do
	include_context Protocol::HTTP2::ConnectionContext
	
	let(:request_headers) {[[":method", "GET"], [":path", "/"], [":authority", "localhost"]]}
	
	it "does not require approval by default" do
		client.send_connection_preface do
			server.read_connection_preface([])
		end
		
		client.read_frame
		server.read_frame
		
		expect(client).to have_attributes(state: be == :open)
		expect(server).to have_attributes(state: be == :open)
		expect(server).to be(:application_streams_approved?)
		
		stream = client.create_stream
		stream.send_headers(request_headers, Protocol::HTTP2::END_STREAM)
		
		server.read_frame
		
		expect(server.streams.keys).to be == [stream.id]
	end
	
	it "refuses application streams while waiting for the initial acknowledgement" do
		server.approval_policy = ->(capabilities){capabilities.maximum_concurrent_streams >= 10}
		
		# The client acknowledges the server's settings, but the server deliberately does not read that acknowledgement yet:
		client.send_connection_preface do
			server.read_connection_preface([[
				Protocol::HTTP2::Settings::MAXIMUM_CONCURRENT_STREAMS, 10
			]])
		end
		
		client.read_frame
		
		expect(server).to be(:application_streams_pending?)
		expect(server).not.to be(:application_streams_approved?)
		expect(server.application_stream_rejection_reason).to be == Protocol::HTTP2::Approval::PENDING_REASON
		
		stream = client.create_stream
		
		headers = Protocol::HTTP2::HeadersFrame.new(stream.id, Protocol::HTTP2::END_STREAM)
		headers.pack(client.encode_headers(request_headers), maximum_size: client.maximum_frame_size)
		
		server.receive_headers(headers)
		
		expect(server.streams).to be(:empty?)
		expect(server.last_refused_stream).to have_keys(
			stream_id: be == stream.id,
			reason: be == Protocol::HTTP2::Approval::PENDING_REASON,
		)
		
		frame = client.framer.read_frame
		expect(frame).to be_a(Protocol::HTTP2::ResetStreamFrame)
		expect(frame.stream_id).to be == stream.id
		expect(frame.unpack).to be == Protocol::HTTP2::REFUSED_STREAM
	end
	
	it "accepts application streams once the initial acknowledgement approves them" do
		server.approval_policy = ->(capabilities){capabilities.maximum_concurrent_streams >= 10}
		
		client.send_connection_preface do
			server.read_connection_preface([[
				Protocol::HTTP2::Settings::MAXIMUM_CONCURRENT_STREAMS, 10
			]])
		end
		
		client.read_frame
		server.read_frame
		
		expect(server).to be(:application_streams_approved?)
		expect(server.approval).to be(:approved?)
		expect(server.approval.capabilities.maximum_concurrent_streams).to be == 10
		
		stream = client.create_stream
		stream.send_headers(request_headers, Protocol::HTTP2::END_STREAM)
		
		server.read_frame
		
		expect(server.streams.keys).to be == [stream.id]
	end
	
	it "refuses application streams when the confirmed capabilities are rejected" do
		server.approval_policy = ->(capabilities){capabilities.maximum_concurrent_streams == 100 ? true : "maximum concurrent streams must be 100"}
		
		client.send_connection_preface do
			server.read_connection_preface([[
				Protocol::HTTP2::Settings::MAXIMUM_CONCURRENT_STREAMS, 10
			]])
		end
		
		client.read_frame
		server.read_frame
		
		expect(server.approval).to be(:rejected?)
		expect(server.application_stream_rejection_reason).to be == "maximum concurrent streams must be 100"
		
		stream = client.create_stream
		stream.send_headers(request_headers, Protocol::HTTP2::END_STREAM)
		
		server.read_frame
		
		expect(server.streams).to be(:empty?)
		expect(server.last_refused_stream).to have_keys(
			stream_id: be == stream.id,
			reason: be == "maximum concurrent streams must be 100",
		)
		
		frame = client.framer.read_frame
		expect(frame).to be_a(Protocol::HTTP2::ResetStreamFrame)
		expect(frame.stream_id).to be == stream.id
		expect(frame.unpack).to be == Protocol::HTTP2::REFUSED_STREAM
	end
	
	it "uses the approval conditions which are current when the acknowledgement arrives" do
		# The deployment initially accepts anything, but the business conditions are tightened while the acknowledgement is in flight:
		server.approval_policy = ->(capabilities){true}
		
		client.send_connection_preface do
			server.read_connection_preface([[
				Protocol::HTTP2::Settings::MAXIMUM_CONCURRENT_STREAMS, 10
			]])
		end
		
		client.read_frame
		
		expect(server).to be(:application_streams_pending?)
		
		server.approval_policy = ->(capabilities){capabilities.maximum_concurrent_streams >= 100}
		
		# The delayed acknowledgement now arrives:
		server.read_frame
		
		expect(server.approval).to be(:rejected?)
		expect(server.application_stream_rejection_reason).to be == Protocol::HTTP2::Approval::REJECTED_REASON
		
		stream = client.create_stream
		stream.send_headers(request_headers, Protocol::HTTP2::END_STREAM)
		
		server.read_frame
		
		expect(server.streams).to be(:empty?)
	end
	
	it "accepts application streams when the approval conditions are withdrawn while pending" do
		server.approval_policy = ->(capabilities){false}
		
		client.send_connection_preface do
			server.read_connection_preface([[
				Protocol::HTTP2::Settings::MAXIMUM_CONCURRENT_STREAMS, 10
			]])
		end
		
		client.read_frame
		
		expect(server).to be(:application_streams_pending?)
		
		# No approval is required any more, so the usual behaviour applies:
		server.approval_policy = nil
		
		expect(server).to be(:application_streams_approved?)
		
		# Consume the acknowledgement which was already in flight:
		server.read_frame
		
		stream = client.create_stream
		stream.send_headers(request_headers, Protocol::HTTP2::END_STREAM)
		
		server.read_frame
		
		expect(server.streams.keys).to be == [stream.id]
	end
	
	it "keeps a frozen approval when later settings arrive" do
		server.approval_policy = ->(capabilities){capabilities.maximum_concurrent_streams >= 10}
		
		client.send_connection_preface do
			server.read_connection_preface([[
				Protocol::HTTP2::Settings::MAXIMUM_CONCURRENT_STREAMS, 10
			]])
		end
		
		client.read_frame
		server.read_frame
		
		expect(server.approval.capabilities.maximum_concurrent_streams).to be == 10
		
		# A later, normal SETTINGS update must be processed in the usual way:
		client.send_settings([[
			Protocol::HTTP2::Settings::MAXIMUM_CONCURRENT_STREAMS, 100
		]])
		
		server.read_frame
		
		expect(server.remote_settings.maximum_concurrent_streams).to be == 100
		expect(server.approval.capabilities.maximum_concurrent_streams).to be == 10
	end
	
	it "keeps the original approval after the business approval conditions change" do
		server.approval_policy = ->(capabilities){capabilities.maximum_concurrent_streams >= 10}
		
		client.send_connection_preface do
			server.read_connection_preface([[
				Protocol::HTTP2::Settings::MAXIMUM_CONCURRENT_STREAMS, 10
			]])
		end
		
		client.read_frame
		server.read_frame
		
		# This connection has already been approved, so changing the policy must not revoke it:
		server.approval_policy = ->(capabilities){false}
		
		stream = client.create_stream
		stream.send_headers(request_headers, Protocol::HTTP2::END_STREAM)
		
		server.read_frame
		
		expect(server.streams.keys).to be == [stream.id]
	end
end

with "client push promises" do
	include_context Protocol::HTTP2::ConnectionContext
	
	let(:request_headers) {[[":method", "GET"], [":path", "/"], [":authority", "localhost"]]}
	let(:push_promise_headers) {[[":method", "GET"], [":path", "/style.css"], [":authority", "localhost"]]}
	
	it "are accepted even when the client is not yet approved" do
		client.approval_policy = ->(capabilities){false}
		
		client.send_connection_preface do
			server.read_connection_preface([])
		end
		
		client.read_frame
		server.read_frame
		
		expect(client).not.to be(:application_streams_pending?)
		expect(client.approval).to be(:rejected?)
		
		stream = client.create_stream
		stream.send_headers(request_headers, Protocol::HTTP2::END_STREAM)
		
		server.read_frame
		expect(server.streams.keys).to be == [stream.id]
		
		promised_stream = server.streams[stream.id].send_push_promise(push_promise_headers)
		
		frame = client.read_frame
		expect(frame).to be_a(Protocol::HTTP2::PushPromiseFrame)
		expect(client.streams.keys).to be == [stream.id, promised_stream.id]
	end
end

