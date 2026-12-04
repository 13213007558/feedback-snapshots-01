# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "json"

require "async/websocket/handshake_policy"

describe Async::WebSocket::HandshakePolicy do
	let(:policy) {subject.new(["server"], entry: "http")}

	with "#authorize" do
		it "approves when every required source is attested" do
			ticket = policy.authorize({"server" => "edge-gateway-7"}, ["x-business-field"])

			expect(ticket).to be(:approved?)
			expect(ticket).not.to be(:rejected?)
			expect(ticket.reason).to be_nil
			expect(ticket.trusted_sources).to be == {"server" => "edge-gateway-7"}
			expect(ticket.entry).to be == "http"
		end

		it "rejects when a required source is missing" do
			ticket = policy.authorize({}, ["x-business-field"])

			expect(ticket).to be(:rejected?)
			expect(ticket.required_sources).to be == ["server"]
			expect(ticket.missing_sources).to be == ["server"]
			expect(ticket.to_h[:missing_sources]).to be == ["server"]
		end

		it "explains that application fields cannot attest a source" do
			ticket = policy.authorize({}, ["x-business-field"])

			expect(ticket.reason).to be =~ /missing required trusted source/
			expect(ticket.reason).to be =~ /x-business-field/
			expect(ticket.application_fields).to be == ["x-business-field"]
		end

		it "ignores application fields that merely share a source name" do
			ticket = policy.authorize({}, ["server"])

			expect(ticket).to be(:rejected?)
			expect(ticket.trusted_sources).to be == {}
		end

		it "reports which attested sources were present but insufficient" do
			ticket = subject.new(["server", "tenant"], entry: "rack").authorize(
				{"tenant" => "tenant-42"}, []
			)

			expect(ticket).to be(:rejected?)
			expect(ticket.missing_sources).to be == ["server"]
			expect(ticket.trusted_sources).to be == {"tenant" => "tenant-42"}
			expect(ticket.reason).to be =~ /rack entry attested/
		end

		it "drops empty attestation values" do
			ticket = policy.authorize({"server" => ""}, [])

			expect(ticket).to be(:rejected?)
			expect(ticket.trusted_sources).to be == {}
			expect(ticket.missing_sources).to be == ["server"]
		end
	end

	with ".coerce" do
		it "passes an existing policy through unchanged" do
			expect(subject.coerce(policy)).to be_equal(policy)
		end

		it "builds a policy from a list of required sources" do
			coerced = subject.coerce(["server"], entry: "rack")

			expect(coerced).to be_a(subject)
			expect(coerced.required_sources).to be == ["server"]
			expect(coerced.entry).to be == "rack"
		end

		it "returns nil when no policy is supplied" do
			expect(subject.coerce(nil)).to be_nil
		end
	end

	with "Ticket#to_json" do
		it "serializes a stable, machine-readable explanation" do
			ticket = policy.authorize({}, ["x-business-field"])
			payload = JSON.parse(ticket.to_json)

			expect(payload).to have_keys(
				"entry", "approved", "required_sources", "missing_sources",
				"trusted_sources", "application_fields", "reason"
			)
			expect(payload["approved"]).to be == false
			expect(payload["missing_sources"]).to be == ["server"]
			expect(payload["entry"]).to be == "http"
		end

		it "renders an approved ticket as text" do
			ticket = policy.authorize({"server" => "edge-gateway-7"}, [])

			expect(ticket.to_s).to be =~ /approved/
			expect(ticket.to_s).to be =~ /edge-gateway-7/
		end
	end
end
