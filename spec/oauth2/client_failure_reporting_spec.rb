# frozen_string_literal: true

RSpec.describe OAuth2::Client, "token failure reporting" do
  let(:provider_code) { "acme" }
  let(:policy) { "retry-aware" }

  # Placeholder secrets that must never reach the external collector.
  let(:client_id) { "client-id-123" }
  let(:client_secret) { "super-secret-client-credential" }
  let(:bogus_password) { "hunter2-bogus-password" }
  let(:live_token) { "tok_live_9f8e7d6c5b4a" }
  let(:token_url_string) { "https://acme.example/oauth/token" }

  let(:events) { [] }
  let(:subscriber) { ->(event) { events << event } }

  # Records how many times the fake transport is actually invoked.
  let(:transport_calls) { [] }
  let(:transport_mutex) { Mutex.new }

  let(:client_options) do
    {
      site: "https://acme.example",
      failure_provider_code: provider_code,
    }
  end

  before do
    OAuth2::FailureReporter.register(provider_code, policy: policy, subscribers: [subscriber])
  end

  after do
    OAuth2::FailureReporter.reset!
  end

  def build_client(&stub_block)
    OAuth2::Client.new(client_id, client_secret, client_options) do |builder|
      builder.adapter :test do |stub|
        stub_block.call(stub)
      end
    end
  end

  def track_transport!(label)
    transport_mutex.synchronize { transport_calls << label }
  end

  describe "restricted reporting contract" do
    it "reports a request that fails before it is sent as a local_failure" do
      client = build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:local)
          raise Faraday::ConnectionFailed, "connection refused for #{token_url_string} token=#{live_token}"
        end
      end

      expect { client.client_credentials.get_token }.to raise_error do |error|
        expect(error).to be_a(OAuth2::ConnectionError)
        expect(error.message).to include("connection refused")
        expect(error.message).to include(live_token)
      end

      expect(transport_calls).to eq([:local])
      expect(events.size).to eq(1)
      expect(events.first.to_h).to eq(
        correlation_id: events.first.correlation_id,
        policy: policy,
        failure_stage: :request,
        failure_category: :local_failure
      )
    end

    it "reports a standard endpoint rejection as endpoint_rejected while keeping the OAuth2 error" do
      rejection_body = JSON.dump(
        "error" => "invalid_client",
        "error_description" => "bogus credential #{bogus_password} / token #{live_token} refused at #{token_url_string}"
      )

      client = build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:rejected)
          [401, {"Content-Type" => "application/json"}, rejection_body]
        end
      end

      expect { client.client_credentials.get_token }.to raise_error do |error|
        expect(error).to be_a(OAuth2::Error)
        expect(error.code).to eq("invalid_client")
        # The caller keeps the full, readable error including body and description.
        expect(error.message).to include("invalid_client")
        expect(error.message).to include(bogus_password)
        expect(error.message).to include(live_token)
        expect(error.body).to include(bogus_password)
      end

      expect(transport_calls).to eq([:rejected])
      expect(events.size).to eq(1)
      expect(events.first.failure_stage).to eq(:token_response)
      expect(events.first.failure_category).to eq(:endpoint_rejected)
      expect(events.first.policy).to eq(policy)
    end

    it "reports a delivered but unparseable 200 response as unparseable_response" do
      client = build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:unparseable)
          [200, {"Content-Type" => "application/json"}, "<<<not-json token=#{live_token} url=#{token_url_string}>>>"]
        end
      end

      expect { client.client_credentials.get_token }.to raise_error do |error|
        expect(error).to be_a(JSON::ParserError)
        expect(error.message).to include("not-json")
      end

      expect(transport_calls).to eq([:unparseable])
      expect(events.size).to eq(1)
      expect(events.first.failure_stage).to eq(:response_parsing)
      expect(events.first.failure_category).to eq(:unparseable_response)
    end

    it "never places response bodies, urls, credentials or tokens on the event" do
      rejection_body = JSON.dump(
        "error" => "invalid_grant",
        "error_description" => "#{client_secret} #{bogus_password} #{live_token} #{token_url_string}"
      )
      client = build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:rejected)
          [400, {"Content-Type" => "application/json"}, rejection_body]
        end
      end

      expect { client.client_credentials.get_token }.to raise_error(OAuth2::Error)

      serialized = events.map(&:to_h).inspect
      expect(serialized).not_to include(client_secret)
      expect(serialized).not_to include(bogus_password)
      expect(serialized).not_to include(live_token)
      expect(serialized).not_to include(token_url_string)
      expect(serialized).not_to include("invalid_grant")
      expect(events.first.to_h.keys).to contain_exactly(
        :correlation_id, :policy, :failure_stage, :failure_category
      )
    end
  end

  describe "two parallel local calls sharing one provider code" do
    let(:local_client) do
      build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:local)
          raise Faraday::ConnectionFailed, "refused #{token_url_string} secret=#{client_secret}"
        end
      end
    end

    let(:rejected_client) do
      rejection = JSON.dump(
        "error" => "invalid_client",
        "error_description" => "bogus credential #{bogus_password}, token #{live_token}, url #{token_url_string}"
      )
      build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:rejected)
          [401, {"Content-Type" => "application/json"}, rejection]
        end
      end
    end

    let(:outcomes) { {} }

    def run_in_thread(name, client)
      Thread.new do
        Thread.current[:result] =
          begin
            client.client_credentials.get_token
            :no_error
          rescue StandardError => exception
            exception
          end
        Thread.current[:name] = name
      end
    end

    it "delivers one event per actual transport call, matched one-to-one" do
      threads = [run_in_thread(:local, local_client), run_in_thread(:rejected, rejected_client)]
      threads.each(&:join)
      results = threads.each_with_object({}) { |thread, memo| memo[thread[:name]] = thread[:result] }

      # Both fake transports were invoked exactly once.
      expect(transport_calls).to contain_exactly(:local, :rejected)
      # Each call produced exactly one terminal event.
      expect(events.size).to eq(2)
      expect(events.map(&:failure_category)).to contain_exactly(:local_failure, :endpoint_rejected)
      # Events are distinct exchanges with unique correlation ids.
      correlation_ids = events.map(&:correlation_id)
      expect(correlation_ids.uniq.size).to eq(2)
      expect(correlation_ids).to all(be_a(String))
      expect(correlation_ids.none?(&:empty?)).to be(true)

      # Each thread still receives its own original exception.
      expect(results[:local]).to be_a(OAuth2::ConnectionError)
      expect(results[:local].message).to include("refused")
      expect(results[:rejected]).to be_a(OAuth2::Error)
      expect(results[:rejected].code).to eq("invalid_client")
      expect(results[:rejected].message).to include(bogus_password)

      # The collector never sees any of the placeholder secrets, in either event.
      serialized = events.map(&:to_h).inspect
      [client_secret, bogus_password, live_token, token_url_string].each do |placeholder|
        expect(serialized).not_to include(placeholder)
      end
    end

    it "then reports a subsequent unparseable delivered response as its own terminal event" do
      # First exercise the two parallel calls.
      [run_in_thread(:local, local_client), run_in_thread(:rejected, rejected_client)].each(&:join)

      unparseable_client = build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:unparseable)
          [200, {"Content-Type" => "application/json"}, "BROKEN{ token=#{live_token}"]
        end
      end

      expect { unparseable_client.client_credentials.get_token }.to raise_error(JSON::ParserError)

      # Three transport calls, three terminal events, one-to-one across the sequence.
      expect(transport_calls).to contain_exactly(:local, :rejected, :unparseable)
      expect(events.size).to eq(3)
      expect(events.map(&:failure_category)).to contain_exactly(
        :local_failure, :endpoint_rejected, :unparseable_response
      )
      expect(events.map(&:correlation_id).uniq.size).to eq(3)

      serialized = events.map(&:to_h).inspect
      [client_secret, bogus_password, live_token, token_url_string].each do |placeholder|
        expect(serialized).not_to include(placeholder)
      end
    end
  end

  describe "robustness" do
    it "does not emit an event when the exchange succeeds" do
      client = build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:success)
          [200, {"Content-Type" => "application/json"}, JSON.dump("access_token" => live_token)]
        end
      end

      token = client.client_credentials.get_token
      expect(token.token).to eq(live_token)
      expect(transport_calls).to eq([:success])
      expect(events).to be_empty
    end

    it "swallows a failing subscriber and still re-raises the original exception" do
      raising = ->(_event) { raise "collector is down" }
      OAuth2::FailureReporter.register(provider_code, policy: policy, subscribers: [raising, subscriber])

      client = build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:rejected)
          body = JSON.dump("error" => "invalid_client", "error_description" => bogus_password)
          [401, {"Content-Type" => "application/json"}, body]
        end
      end

      expect { client.client_credentials.get_token }.to raise_error do |error|
        expect(error).to be_a(OAuth2::Error)
        expect(error.message).to include(bogus_password)
      end
      # The healthy subscriber still received the single restricted event.
      expect(events.size).to eq(1)
      expect(events.first.failure_category).to eq(:endpoint_rejected)
    end

    it "delivers only one terminal event even if two failure points are hit" do
      # A 200 with unparseable body: only the parsing failure should be reported once.
      client = build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:unparseable)
          [200, {"Content-Type" => "application/json"}, "not-json"]
        end
      end

      expect { client.client_credentials.get_token }.to raise_error(JSON::ParserError)
      expect(transport_calls).to eq([:unparseable])
      expect(events.size).to eq(1)
    end

    it "behaves exactly as before when no collector is registered for the code" do
      OAuth2::FailureReporter.reset!
      client = build_client do |stub|
        stub.post("/oauth/token") do
          track_transport!(:rejected)
          [401, {"Content-Type" => "application/json"}, JSON.dump("error" => "invalid_client")]
        end
      end

      expect { client.client_credentials.get_token }.to raise_error(OAuth2::Error)
      expect(transport_calls).to eq([:rejected])
      expect(events).to be_empty
    end
  end
end
