# frozen_string_literal: true

require "dry/types/support"

RSpec.describe Dry::Types::Support do
  let(:types) do
    Module.new { include Dry.Types() }
  end

  let(:builder) do
    mod = Module.new do
      def self.build(value)
        raise "token construction exploded for #{value.inspect}" if value == "BOOM"

        value.to_s
      end
    end
    mod
  end

  let(:amount_type) do
    types::Strict::Integer.constrained(gt: 0) |
      types::String.constructor(builder.method(:build))
  end

  let(:schema) do
    types::Hash.schema(
      name: types::Strict::String,
      amount: amount_type,
      note: types::String.default("standard".freeze),
      detail: types::Hash.schema(flag: types::Bool.default(false)).default({}.freeze)
    )
  end

  let(:converter) { described_class::Converter.new(schema) }

  describe "#convert with plain defaults" do
    subject(:outcome) { converter.convert(name: "Ada", amount: 7) }

    it "succeeds and applies nested defaults" do
      expect(outcome).to be_success
      expect(outcome.tickets).to be_empty
      expect(outcome.value).to eql(
        name: "Ada", amount: 7, note: "standard", detail: {}
      )
    end

    it "serializes without any input value" do
      expect(JSON.parse(outcome.to_json)).to eql("success" => true, "tickets" => [])
    end
  end

  describe "#convert with a failing alternative constructor" do
    subject(:outcome) { converter.convert(name: "Ada", amount: "BOOM") }

    it "does not raise and reports a constructor ticket on the real path" do
      expect(outcome).to be_failure
      expect(outcome.tickets.length).to be(1)

      ticket = outcome.tickets.first
      expect(ticket.path).to eql([:amount])
      expect(ticket.stage).to be(:constructor)
      expect(ticket.error_class).to eql("RuntimeError")
      expect(ticket.branch).to include("build")
      expect(ticket.details[:constructor]).to end_with(".build")
      expect(ticket.details[:unhandled]).to be(true)
    end

    it "never serializes the raw value or the constructor message" do
      payload = outcome.to_json

      expect(payload).not_to include("BOOM")
      expect(payload).not_to include("token construction exploded")
      expect(payload).not_to include("Ada")
    end

    it "keeps the original input in-process only" do
      expect(outcome.input).to eql(name: "Ada", amount: "BOOM")
      expect(outcome.to_json).not_to include("BOOM")
    end

    it "raises a value-free error when the value is requested on failure" do
      expect { outcome.value }.to raise_error(Dry::Types::CoercionError, /see #tickets/)
    end
  end

  describe "#convert with a missing key and two rejected branches" do
    subject(:outcome) { converter.convert(amount: -5) }

    it "labels the missing field and each failing alternative" do
      expect(outcome.tickets.map(&:stage)).to include(:missing_key)
      expect(outcome.tickets.find(&:missing_key?).path).to eql([:name])

      amount_tickets = outcome.tickets.select { |ticket| ticket.path == [:amount] }
      expect(amount_tickets.map(&:branch).compact.length).to be >= 2
      expect(amount_tickets.map(&:stage)).to all(eql(:constraint))
    end

    it "redacts the rejected value from the serialized payload" do
      expect(outcome.to_json).not_to include("-5")
    end
  end

  describe "#call preserves the raising contract" do
    it "re-raises the constructor exception unchanged" do
      expect { converter.call(name: "Ada", amount: "BOOM") }
        .to raise_error(RuntimeError, /token construction exploded/)
    end

    it "raises the library MissingKeyError for absent keys" do
      expect { converter.call(amount: 1) }
        .to raise_error(Dry::Types::MissingKeyError, /:name is missing/)
    end
  end

  describe Dry::Types::Support::Ticket do
    it "rejects unknown stages" do
      expect { described_class.new(stage: :nope, error_class: RuntimeError) }
        .to raise_error(ArgumentError, /unknown stage/)
    end
  end
end
