# frozen_string_literal: true

RSpec.describe OAuth2::FailureReporter do
  # A collector that records every event it receives.
  let(:collector) { ->(event) { received << event } }
  let(:received) { [] }

  after { described_class.reset! }

  describe "OAuth2::FailureReporter::Event" do
    subject(:event) do
      described_class::Event.new(
        correlation_id: "corr-123",
        policy: "retry-aware",
        failure_stage: :request,
        failure_category: :local_failure
      )
    end

    it "exposes only the four permitted attributes" do
      expect(event.to_h).to eq(
        correlation_id: "corr-123",
        policy: "retry-aware",
        failure_stage: :request,
        failure_category: :local_failure
      )
    end

    it "does not expose response, body, url, credential or token accessors" do
      expect(event).not_to respond_to(:response)
      expect(event).not_to respond_to(:body)
      expect(event).not_to respond_to(:url)
      expect(event).not_to respond_to(:secret)
      expect(event).not_to respond_to(:token)
      expect(event).not_to respond_to(:exception)
    end

    it "is frozen so subscribers cannot mutate the descriptor" do
      expect(event).to be_frozen
    end

    it "coerces stage and category to symbols and scalars to strings" do
      coerced = described_class::Event.new(
        correlation_id: :corr,
        policy: :policy_x,
        failure_stage: "token_response",
        failure_category: "endpoint_rejected"
      )
      expect(coerced.correlation_id).to eq("corr")
      expect(coerced.policy).to eq("policy_x")
      expect(coerced.failure_stage).to eq(:token_response)
      expect(coerced.failure_category).to eq(:endpoint_rejected)
    end
  end

  describe ".register / .unregister / .registered?" do
    it "registers a provider code with a policy and subscriber" do
      described_class.register("acme", policy: "p1", subscribers: [collector])
      expect(described_class.registered?("acme")).to be(true)
      expect(described_class.registered?(:acme)).to be(true)
      expect(described_class.registered?("other")).to be(false)
    end

    it "rejects registration without a subscriber" do
      expect { described_class.register("acme") }.to raise_error(ArgumentError, /subscriber/)
    end

    it "unregisters a provider and reports whether anything was removed" do
      described_class.register("acme", subscribers: [collector])
      expect(described_class.unregister("acme")).to be(true)
      expect(described_class.unregister("acme")).to be(false)
      expect(described_class.registered?("acme")).to be(false)
    end

    it "replaces an existing registration on re-register" do
      first = ->(event) { first_events << event }
      first_events = []
      described_class.register("acme", policy: "old", subscribers: [first])
      described_class.register("acme", policy: "new", subscribers: [collector])

      exchange = described_class.start_exchange("acme")
      exchange.report(:request, :local_failure)

      expect(first_events).to be_empty
      expect(received.size).to eq(1)
      expect(received.first.policy).to eq("new")
    end

    it "applies the default policy when none is given" do
      described_class.register("acme", subscribers: [collector])
      described_class.start_exchange("acme").report(:request, :local_failure)
      expect(received.first.policy).to eq(described_class::DEFAULT_POLICY)
    end
  end

  describe ".start_exchange" do
    it "returns a null exchange for an unregistered provider" do
      expect(described_class.start_exchange("missing")).to be_a(described_class::NullExchange)
      expect(described_class.start_exchange(nil)).to be_a(described_class::NullExchange)
    end

    it "returns a live exchange for a registered provider" do
      described_class.register("acme", subscribers: [collector])
      expect(described_class.start_exchange("acme")).to be_a(described_class::Exchange)
    end
  end

  describe "OAuth2::FailureReporter::Exchange" do
    subject(:exchange) do
      described_class.register("acme", policy: "retry-aware", subscribers: [collector, raising_collector])
      described_class.start_exchange("acme")
    end

    let(:raising_collector) { ->(_event) { raise "subscriber blew up" } }

    it "mints a unique correlation id per exchange" do
      described_class.register("other", subscribers: [->(event) { received << event }])
      other = described_class.start_exchange("other")
      expect(exchange.correlation_id).not_to eq(other.correlation_id)
      expect(exchange.correlation_id).to be_a(String)
      expect(exchange.correlation_id).not_to be_empty
    end

    it "delivers exactly one terminal event and reports delivery state" do
      expect(exchange.delivered?).to be(false)
      expect(exchange.report(:request, :local_failure)).to be(true)
      expect(exchange.delivered?).to be(true)

      # A second terminal failure in the same exchange must be ignored.
      expect(exchange.report(:response_parsing, :unparseable_response)).to be(false)
      expect(received.size).to eq(1)
      expect(received.first.to_h).to eq(
        correlation_id: exchange.correlation_id,
        policy: "retry-aware",
        failure_stage: :request,
        failure_category: :local_failure
      )
    end

    it "contains subscriber exceptions and still notifies the other subscribers" do
      expect { exchange.report(:token_response, :endpoint_rejected) }.not_to raise_error
      expect(received.size).to eq(1)
      expect(received.first.failure_category).to eq(:endpoint_rejected)
    end

    it "fans a single event out to every registered subscriber" do
      extra = []
      described_class.register("acme", policy: "retry-aware", subscribers: [collector, ->(event) { extra << event }])
      described_class.start_exchange("acme").report(:request, :local_failure)

      expect(received.size).to eq(1)
      expect(extra.size).to eq(1)
      expect(extra.first.to_h).to eq(received.first.to_h)
    end
  end

  describe "OAuth2::FailureReporter::NullExchange" do
    subject(:null_exchange) { described_class::NullExchange.new }

    it "never delivers and has no correlation id" do
      expect(null_exchange.correlation_id).to be_nil
      expect(null_exchange.delivered?).to be(false)
      expect(null_exchange.report(:request, :local_failure)).to be(false)
      expect(received).to be_empty
    end
  end

  describe ".classify" do
    it "maps local transport failures to the request stage" do
      expect(described_class.classify(OAuth2::ConnectionError.new("boom"))).to eq([:request, :local_failure])
      expect(described_class.classify(OAuth2::TimeoutError.new("slow"))).to eq([:request, :local_failure])
      expect(described_class.classify(Faraday::ConnectionFailed.new("nope"))).to eq([:request, :local_failure])
      expect(described_class.classify(Faraday::TimeoutError.new("slow"))).to eq([:request, :local_failure])
    end

    it "maps standard endpoint rejections to the token_response stage" do
      response = double("response", parsed: {"error" => "invalid_grant"}, body: "{}")
      error = OAuth2::Error.new(response)
      expect(described_class.classify(error)).to eq([:token_response, :endpoint_rejected])
    end

    it "maps every other failure (e.g. parse errors) to response_parsing" do
      expect(described_class.classify(JSON::ParserError.new("bad json"))).to eq([:response_parsing, :unparseable_response])
      expect(described_class.classify(StandardError.new("other"))).to eq([:response_parsing, :unparseable_response])
    end

    it "classifies on class alone and never reads the message or response" do
      secret_message = "token=tok_live_secret https://acme.example/oauth/token hunter2"
      stage, category = described_class.classify(OAuth2::ConnectionError.new(secret_message))
      expect([stage, category]).to eq([:request, :local_failure])
    end
  end
end
