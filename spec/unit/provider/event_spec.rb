# frozen_string_literal: true

RSpec.describe Dry::System::Provider::Event do
  subject(:event) {
    described_class.new(
      provider: :client,
      step: :start,
      status: :started,
      components: %w[client client_ready]
    )
  }

  it "exposes stable provider, step and status" do
    expect(event.provider).to eq :client
    expect(event.step).to eq :start
    expect(event.status).to eq :started
  end

  it "exposes the resolvable component keys" do
    expect(event.components).to eq %w[client client_ready]
  end

  it "is not marked as failed" do
    expect(event).not_to be_failed
  end

  it "is frozen and copy-safe" do
    expect(event).to be_frozen
    expect(event.components).to be_frozen
  end

  it "compares by value" do
    duplicate = described_class.new(
      provider: :client,
      step: :start,
      status: :started,
      components: %w[client client_ready]
    )

    expect(event).to eq duplicate
  end

  context "with an error" do
    subject(:event) {
      described_class.new(
        provider: :client,
        step: :start,
        status: :failed,
        error: RuntimeError.new("boom")
      )
    }

    it "is marked as failed and exposes the error" do
      expect(event).to be_failed
      expect(event.error).to be_a(RuntimeError)
      expect(event.error.message).to eq "boom"
    end

    it "includes the error in the hash representation" do
      expect(event.to_h).to include(
        provider: :client,
        step: :start,
        status: :failed,
        components: [],
        error: event.error
      )
    end
  end
end
