# frozen_string_literal: true

require "time"
require "dry/monads/all"

RSpec.describe "Restricted JSON coder" do
  include Dry::Monads::Result::Mixin
  include Dry::Monads::Maybe::Mixin

  before { Dry::Monads.load_extensions(:json) }

  PaymentError = Struct.new(:code, :cardholder, :internal_note)
  StockError = Class.new(PaymentError)
  StockNote = Struct.new(:note, :secret)

  let(:allowed_fields) do
    {PaymentError => %i[code], StockNote => %i[note]}
  end

  let(:nested_input) do
    {
      "order" => Success(
        "id" => 42,
        "lines" => [
          Success("book"),
          Failure(StockError.new("declined", "Ada Lovelace", "retry queue #4"))
        ]
      ),
      "payment" => Failure(PaymentError.new("declined", "Grace Hopper", "fraud watch #9")),
      "unregistered" => Failure(RuntimeError.new("boom"))
    }
  end

  let(:full_coder) { Dry::Monads.json_coder }
  let(:restricted_coder) { Dry::Monads.restricted_json_coder(allowed_fields: allowed_fields) }

  describe "full coder" do
    let(:full_input) do
      {
        "order" => Success("lines" => [Success("book"), Failure("sku" => "BK-1")]),
        "payment" => Failure("code" => "declined", "cardholder" => "Ada Lovelace")
      }
    end

    it "round-trips nested Results including the Failure payload" do
      expect(full_coder.load(full_coder.dump(full_input))).to eql(full_input)
    end

    it "rebuilds a Result::Failure with its business object" do
      loaded = full_coder.load(full_coder.dump(full_input))

      expect(loaded["payment"]).to be_a(Dry::Monads::Result::Failure)
      expect(loaded["payment"].failure).to eql("code" => "declined", "cardholder" => "Ada Lovelace")
    end

    it "writes Success and Failure as tagged objects" do
      expect(full_coder.dump(Success(1))).to eql(
        %({"json_class":"Dry::Monads::Result::Success","value":1})
      )
      expect(full_coder.dump(Failure("x"))).to eql(
        %({"json_class":"Dry::Monads::Result::Failure","value":"x"})
      )
    end

    it "keeps the Maybe wire format working" do
      expect(full_coder.load(full_coder.dump(Some(3)))).to eql(Some(3))
    end
  end

  describe "restricted coder" do
    it "keeps the Success and container structure readable" do
      json = restricted_coder.dump(nested_input)

      expect(json).to include(%("json_class":"Dry::Monads::Result::Success"))
      expect(json).to include(%("id":42))
    end

    it "exposes only registered fields of a registered Failure payload" do
      json = restricted_coder.dump(nested_input)

      expect(json).to include(%("payload_class":"PaymentError"))
      expect(json).to include(%("public_fields":{"code":"declined"}))
    end

    it "withholds unregistered fields of a registered payload" do
      json = restricted_coder.dump(nested_input)

      expect(json).not_to include("Grace Hopper")
      expect(json).not_to include("cardholder")
      expect(json).not_to include("fraud watch")
    end

    it "matches a registered ancestor for a subclass payload" do
      json = restricted_coder.dump(nested_input)

      expect(json).to include(%("payload_class":"StockError"))
      expect(json).to include(%("public_fields":{"code":"declined"}))
      expect(json).not_to include("Ada Lovelace")
    end

    it "shares no fields for an unregistered payload, only its class name" do
      envelope = JSON.parse(restricted_coder.dump(nested_input))["unregistered"]

      expect(envelope).to eql(
        "json_class" => "Dry::Monads::RestrictedFailure",
        "payload_class" => "RuntimeError",
        "public_fields" => {},
        "redacted" => true
      )
    end

    it "reads restricted Failures back as RestrictedFailure summaries" do
      loaded = restricted_coder.load(restricted_coder.dump(nested_input))
      summary = loaded["payment"]

      expect(summary).to be_a(Dry::Monads::RestrictedFailure)
      expect(summary).not_to be_a(Dry::Monads::Result)
      expect(summary).to be_failure
      expect(summary).not_to be_success
      expect(summary).to be_redacted
      expect(summary.payload_class).to eql("PaymentError")
      expect(summary.public_fields).to eql("code" => "declined")
    end

    it "rebuilds the same summary on a second load" do
      once = restricted_coder.load(restricted_coder.dump(nested_input))
      twice = restricted_coder.load(restricted_coder.dump(once))

      expect(twice).to eql(once)
    end

    it "redacts Failures nested inside Success containers" do
      loaded = restricted_coder.load(restricted_coder.dump(nested_input))
      nested_failure = loaded["order"].value!["lines"][1]

      expect(nested_failure).to be_a(Dry::Monads::RestrictedFailure)
      expect(nested_failure.payload_class).to eql("StockError")
      expect(nested_failure.public_fields).to eql("code" => "declined")
    end

    it "supports another registered payload type" do
      note = StockNote.new("public", "hidden")
      coder = Dry::Monads.restricted_json_coder(allowed_fields: allowed_fields)

      json = coder.dump(Failure(note))
      envelope = JSON.parse(json)

      expect(envelope["payload_class"]).to eql("StockNote")
      expect(envelope["public_fields"]).to eql("note" => "public")
      expect(json).not_to include("hidden")
    end

    it "replaces a registered field that is not JSON-native with the redaction marker" do
      payload = PaymentError.new("declined", Object.new, "note")
      coder = Dry::Monads.restricted_json_coder(
        allowed_fields: {PaymentError => %i[code cardholder]}
      )

      envelope = JSON.parse(coder.dump(Failure(payload)))

      expect(envelope["public_fields"]).to eql(
        "code" => "declined",
        "cardholder" => Dry::Monads::JSONCoder::REDACTED_VALUE
      )
    end

    it "rejects a registry key that is not a class" do
      expect {
        Dry::Monads.restricted_json_coder(allowed_fields: {"PaymentError" => %i[code]})
      }.to raise_error(ArgumentError, /allowed_fields keys must be classes/)
    end
  end

  describe "cross-reading the shared file" do
    let(:restricted_json) { restricted_coder.dump(nested_input) }

    it "does not turn a restricted Failure into a full Failure under the full coder" do
      loaded = full_coder.load(restricted_json)

      expect(loaded["payment"]).to be_a(Hash)
      expect(loaded["payment"]).not_to be_a(Dry::Monads::Result)
      expect(loaded["payment"]["json_class"]).to eql("Dry::Monads::RestrictedFailure")
    end

    it "keeps nested restricted Failures as plain hashes under the full coder" do
      loaded = full_coder.load(restricted_json)
      nested = loaded["order"].value!["lines"][1]

      expect(nested).to be_a(Hash)
      expect(nested["json_class"]).to eql("Dry::Monads::RestrictedFailure")
      expect(nested["public_fields"]).to eql("code" => "declined")
    end

    it "never leaks withheld data into the shared file" do
      expect(restricted_json).not_to include("Grace Hopper")
      expect(restricted_json).not_to include("Ada Lovelace")
      expect(restricted_json).not_to include("retry queue")
      expect(restricted_json).not_to include("fraud watch")
    end

    it "still rebuilds ordinary full-mode JSON under the full coder" do
      full_input = {"payment" => Failure("code" => "declined")}

      expect(full_coder.load(full_coder.dump(full_input))).to eql(full_input)
    end
  end

  describe "user callbacks" do
    subject(:coder) do
      Dry::Monads.restricted_json_coder(
        allowed_fields: allowed_fields,
        as_json: ->(object, *) {
          object.is_a?(Time) ? {"json_class" => "Time", "value" => object.iso8601} : object
        },
        on_load: ->(value) {
          if value.is_a?(Hash) && value["json_class"] == "Time"
            Time.iso8601(value["value"])
          else
            value
          end
        }
      )
    end

    let(:time) { Time.utc(2026, 9, 11, 12, 0, 0) }

    it "round-trips a user type nested inside a Success" do
      expect(coder.load(coder.dump(Success(time)))).to eql(Success(time))
    end

    it "rejects an as_json callback given as a block" do
      expect { Dry::Monads.restricted_json_coder(allowed_fields: allowed_fields) { |object, *| object } }
        .to raise_error(ArgumentError, /as_json:/)
    end
  end
end
