# frozen_string_literal: true

require "time"

RSpec.describe "JSON portable representation" do
  # Fixture errors model the two services' registered retryable failure types.
  class PortableSpecRetryableError < StandardError
    attr_reader :ticket_code, :publish_only_internal_note

    def initialize(message, ticket_code:, internal_note: nil)
      super(message)
      @ticket_code = ticket_code
      @publish_only_internal_note = internal_note
    end

    def retryable?
      ticket_code == "TICKET_RETRYABLE"
    end
  end

  class PortableSpecBaseError < StandardError; end
  class PortableSpecChildError < PortableSpecBaseError; end
  class PortableSpecUnknownError < RuntimeError; end

  include Dry::Monads::Result::Mixin
  include Dry::Monads::Try::Mixin
  include Dry::Monads::Maybe::Mixin

  before { Dry::Monads.load_extensions(:json) }

  let(:registry) do
    Dry::Monads::JSONPortable::Registry.new.tap do |table|
      table.register(PortableSpecRetryableError, code: "TICKET_RETRYABLE", category: "retryable")
      table.register(PortableSpecBaseError, code: "BASE_FAILURE", category: "business")
    end
  end

  let(:coder) { Dry::Monads.json_coder(portable: registry) }

  # Builds the single shared exception object used by both nested branches. It
  # carries a real `cause` chain and a test-only field that must stay internal.
  def shared_caused_error
    root_cause = RuntimeError.new("root: upstream db connection refused")

    begin
      raise root_cause
    rescue RuntimeError
      begin
        raise PortableSpecRetryableError.new(
          "ticket service returned 503",
          ticket_code: "TICKET_RETRYABLE",
          internal_note: "INTERNAL-TEST-FIELD-MUST-NOT-PUBLISH-9F3A"
        )
      rescue PortableSpecRetryableError => error
        return error
      end
    end
  end

  # Walks a parsed portable document and returns `JSON Pointer => descriptor`.
  def descriptor_index(node, pointer = "", index = {})
    case node
    when Hash
      index[pointer] = node if node["portable"] == Dry::Monads::JSONCoder::Portable::FORMAT
      node.each { |key, value| descriptor_index(value, join_pointer(pointer, key), index) }
    when Array
      node.each_with_index { |value, i| descriptor_index(value, join_pointer(pointer, i.to_s), index) }
    end
    index
  end

  # Walks a Ruby report and returns `JSON Pointer => container kind` for every
  # Dry::Monads container, descending into the same payload key the encoder uses.
  def container_index(node, pointer = "", index = {})
    case node
    when Dry::Monads::Result::Success, Dry::Monads::Try::Value, Dry::Monads::Maybe::Some
      index[pointer] = "success"
      container_index(node.value!, join_pointer(pointer, "value"), index)
    when Dry::Monads::Maybe::None
      index[pointer] = "empty"
    when Dry::Monads::Result::Failure
      index[pointer] = "failure"
      payload = node.failure
      container_index(payload, join_pointer(pointer, "value"), index) unless payload.is_a?(Exception)
    when Dry::Monads::Try::Error
      index[pointer] = "failure"
    when Hash
      node.each { |key, value| container_index(value, join_pointer(pointer, key.to_s), index) }
    when Array
      node.each_with_index { |value, i| container_index(value, join_pointer(pointer, i.to_s), index) }
    end
    index
  end

  def join_pointer(pointer, segment)
    "#{pointer}/#{segment.to_s.gsub("~", "~0").gsub("/", "~1")}"
  end

  def dig_path(node, pointer)
    pointer.delete_prefix("/").split("/").map { |segment| segment.gsub("~1", "/").gsub("~0", "~") }
      .reduce(node) { |current, segment| current.is_a?(Array) ? current.fetch(segment.to_i) : current.fetch(segment) }
  end

  it "projects Success, Failure, Try and Maybe into one plain-JSON vocabulary" do
    document = JSON.parse(coder.dump({
      "success" => Success(42),
      "failure" => Failure(:not_found),
      "try_value" => Value(7),
      "try_error" => Dry::Monads::Try::Error.new(PortableSpecUnknownError.new("boom")),
      "some" => Some("x"),
      "none" => None()
    }))

    descriptors = descriptor_index(document)

    expect(descriptors["/success"]).to include(
      "kind" => "success",
      "monad" => "Dry::Monads::Result::Success",
      "path" => "/success",
      "value" => 42
    )
    expect(descriptors["/failure"]).to include(
      "kind" => "failure",
      "monad" => "Dry::Monads::Result::Failure",
      "path" => "/failure",
      "value" => "not_found"
    )
    expect(descriptors["/try_value"]).to include(
      "kind" => "success",
      "monad" => "Dry::Monads::Try::Value",
      "value" => 7
    )
    expect(descriptors["/try_error"]["kind"]).to eq("failure")
    expect(descriptors["/try_error"]["monad"]).to eq("Dry::Monads::Try::Error")
    expect(descriptors["/try_error"]["error"]["type"]).to eq("PortableSpecUnknownError")
    expect(descriptors["/some"]).to include("kind" => "success", "monad" => "Dry::Monads::Maybe::Some")
    expect(descriptors["/none"]).to include("kind" => "empty", "monad" => "Dry::Monads::Maybe::None")

    # The peer can walk the document with an ordinary JSON library and reach
    # each descriptor through its position (the `path` field agrees with it).
    descriptors.each_value do |descriptor|
      expect(dig_path(document, descriptor["path"])).to equal(descriptor)
    end
  end

  it "recursively projects monads and exceptions nested inside success values" do
    nested = {
      "outer" => Success(Some("deep")),
      "with_error" => Success(PortableSpecUnknownError.new("inside success")),
      "chain" => [Success(Failure(PortableSpecRetryableError.new(
        "nested failure", ticket_code: "TICKET_RETRYABLE"
      )))]
    }

    json = coder.dump(nested)
    document = JSON.parse(json)
    descriptors = descriptor_index(document)

    expect(descriptors["/outer"]["kind"]).to eq("success")
    inner_some = descriptors["/outer/value"]
    expect(inner_some["kind"]).to eq("success")
    expect(inner_some["monad"]).to eq("Dry::Monads::Maybe::Some")
    expect(inner_some["value"]).to eq("deep")

    inner_error = document.dig("with_error", "value")
    expect(inner_error["type"]).to eq("PortableSpecUnknownError")
    expect(inner_error["category"]).to eq("unknown")
    expect(inner_error["code"]).to be_nil

    deep_failure = descriptors["/chain/0/value"]
    expect(deep_failure["kind"]).to eq("failure")
    expect(deep_failure["path"]).to eq("/chain/0/value")
    expect(deep_failure["error"]["code"]).to eq("TICKET_RETRYABLE")

    loaded = coder.load(json)
    expect(loaded["outer"]).to be_a(Dry::Monads::Result::Success)
    expect(loaded["outer"].value!).to be_a(Dry::Monads::Maybe::Some)
    expect(loaded["outer"].value!.value!).to eq("deep")
    expect(loaded["chain"][0]).to be_a(Dry::Monads::Result::Success)
    nested_failure = loaded["chain"][0].value!
    expect(nested_failure).to be_a(Dry::Monads::Result::Failure)
    expect(nested_failure.failure.code).to eq("TICKET_RETRYABLE")
  end

  context "the reused caused exception across two nested branches" do
    let(:shared_error) { shared_caused_error }
    let(:root_cause) { shared_error.cause }

    let(:recovered_branch) do
      # The same exception object first fails a Try attempt, then the branch
      # recovers. At report time the branch is a plain Success.
      attempt = Dry::Monads::Try::Error.new(shared_error)
      attempt.recover(PortableSpecRetryableError) { |error| "recovered:#{error.ticket_code}" }.to_result
    end

    let(:open_branch) { Failure(shared_error) }

    let(:report) do
      {
        "ticket_report" => {
          "branches" => {
            "recovered" => recovered_branch,
            "open" => open_branch
          },
          "controls" => {
            "unknown" => Dry::Monads::Try::Error.new(PortableSpecUnknownError.new("unclassified wobble")),
            "plain_success" => Success({"checked" => true, "items" => [1, 2]}),
            "missing" => None()
          }
        }
      }
    end

    it "records each error path at the container that exists at report time" do
      json = coder.dump(report)
      document = JSON.parse(json)
      descriptors = descriptor_index(document)
      originals = container_index(report)

      # The recovered branch is a Success at report time: no error descriptor.
      recovered = descriptors["/ticket_report/branches/recovered"]
      expect(recovered["kind"]).to eq("success")
      expect(recovered).not_to have_key("error")
      expect(recovered["value"]).to eq("recovered:TICKET_RETRYABLE")

      # The open branch still carries the shared caused exception.
      open_descriptor = descriptors["/ticket_report/branches/open"]
      expect(open_descriptor["kind"]).to eq("failure")
      expect(open_descriptor["monad"]).to eq("Dry::Monads::Result::Failure")
      expect(open_descriptor["path"]).to eq("/ticket_report/branches/open")

      error = open_descriptor["error"]
      expect(error["type"]).to eq("PortableSpecRetryableError")
      expect(error["code"]).to eq("TICKET_RETRYABLE")
      expect(error["category"]).to eq("retryable")
      expect(error["message"]).to include("503")
      expect(error["cause"]).to include(
        "type" => "RuntimeError",
        "message" => include("db connection refused")
      )

      # Unknown exceptions keep a stable category instead of a code.
      unknown = descriptors["/ticket_report/controls/unknown"]["error"]
      expect(unknown["category"]).to eq("unknown")
      expect(unknown["code"]).to be_nil
      expect(unknown["type"]).to eq("PortableSpecUnknownError")

      # Every failure/success/empty path in the report has exactly one
      # descriptor of the same kind at the same JSON Pointer.
      original_failures = originals.select { |_path, kind| kind == "failure" }.keys.sort
      projected_failures = descriptors.select { |_path, d| d["kind"] == "failure" }.keys.sort
      expect(projected_failures).to eq(original_failures)

      originals.each do |pointer, kind|
        descriptor = descriptors.fetch(pointer)
        expect(descriptor["kind"]).to eq(kind == "empty" ? "empty" : kind)
        expect(descriptor["path"]).to eq(pointer)
      end
    end

    it "is deterministic and never publishes exception instance state" do
      json = coder.dump(report)

      expect(coder.dump(report)).to eq(json)
      expect(json).not_to include("INTERNAL-TEST-FIELD-MUST-NOT-PUBLISH-9F3A")
      expect(json).not_to include("@publish_only_internal_note")
    end

    it "does not deduplicate the shared exception by object identity" do
      duplicated = {
        "first" => Failure(shared_error),
        "second" => Dry::Monads::Try::Error.new(shared_error)
      }

      document = JSON.parse(coder.dump(duplicated))
      descriptors = descriptor_index(document)

      expect(descriptors.keys).to contain_exactly("/first", "/second")
      expect(descriptors["/first"]["error"]["code"]).to eq("TICKET_RETRYABLE")
      expect(descriptors["/second"]["error"]["code"]).to eq("TICKET_RETRYABLE")
      expect(document.to_json).not_to include("$ref")
      expect(document.to_json).not_to include("object_id")
    end

    it "reads back containers at the same paths while leaving the live objects intact" do
      json = coder.dump(report)
      loaded = coder.load(json)

      loaded_positions = container_index(loaded)
      expect(loaded_positions["/ticket_report/branches/recovered"]).to eq("success")
      expect(loaded_positions["/ticket_report/branches/open"]).to eq("failure")
      expect(loaded_positions["/ticket_report/controls/unknown"]).to eq("failure")
      expect(loaded_positions["/ticket_report/controls/missing"]).to eq("empty")

      open_loaded = dig_path(loaded, "/ticket_report/branches/open")
      expect(open_loaded).to be_a(Dry::Monads::Result::Failure)
      projected_error = open_loaded.failure
      expect(projected_error).to be_a(Dry::Monads::JSONCoder::Portable::PortableError)
      expect(projected_error.message).to eq("ticket service returned 503")
      expect(projected_error.code).to eq("TICKET_RETRYABLE")
      expect(projected_error.category).to eq("retryable")
      expect(projected_error.error_type).to eq("PortableSpecRetryableError")
      expect(projected_error.portable_cause).to be_a(Dry::Monads::JSONCoder::Portable::PortableError)
      expect(projected_error.portable_cause.error_type).to eq("RuntimeError")

      unknown_loaded = dig_path(loaded, "/ticket_report/controls/unknown")
      expect(unknown_loaded).to be_a(Dry::Monads::Try::Error)
      expect(unknown_loaded.exception.category).to eq("unknown")
      expect(unknown_loaded.exception.code).to be_nil

      # The original Result and the exception used by the retry decision are
      # the same objects, with their cause and business state unchanged.
      expect(open_branch.failure).to equal(shared_error)
      expect(shared_error.cause).to equal(root_cause)
      expect(shared_error.publish_only_internal_note).to eq("INTERNAL-TEST-FIELD-MUST-NOT-PUBLISH-9F3A")
      expect(shared_error.retryable?).to be(true)
      expect(recovered_branch).to be_a(Dry::Monads::Result::Success)
      expect(recovered_branch.value!).to eq("recovered:TICKET_RETRYABLE")
    end
  end

  it "resolves codes through the exception superclass chain and keeps unknown categories stable" do
    child = PortableSpecChildError.new("child failure")
    registry = Dry::Monads::JSONPortable::Registry.new
    registry.register(PortableSpecBaseError, code: "BASE_FAILURE", category: "business")
    coder = Dry::Monads.json_coder(portable: registry)

    first = JSON.parse(coder.dump(Failure(child)))
    second = JSON.parse(coder.dump(Failure(child)))
    error = descriptor_index(first).values.first["error"]

    expect(error["code"]).to eq("BASE_FAILURE")
    expect(error["category"]).to eq("business")
    expect(descriptor_index(second).values.first["error"]).to eq(error)

    unknown = PortableSpecUnknownError.new("mystery")
    unknown_document = JSON.parse(coder.dump(Failure(unknown)))
    unknown_error = descriptor_index(unknown_document).values.first["error"]
    expect(unknown_error).to include(
      "category" => "unknown",
      "code" => nil,
      "type" => "PortableSpecUnknownError"
    )
  end

  it "accepts the global registry, module helpers and option aliases" do
    Dry::Monads::JSONPortable.register_error(PortableSpecUnknownError, code: "UNKNOWN_REGISTERED")
    begin
      global_coder = Dry::Monads.json_coder(portable: true)
      document = JSON.parse(global_coder.dump(Failure(PortableSpecUnknownError.new("x"))))
      expect(descriptor_index(document).values.first["error"]["code"]).to eq("UNKNOWN_REGISTERED")

      via_module = Dry::Monads::JSONPortable.coder
      expect(JSON.parse(via_module.dump(Failure(PortableSpecUnknownError.new("x"))))
        .then { |doc| descriptor_index(doc).values.first["error"]["code"] }).to eq("UNKNOWN_REGISTERED")

      portable_dump = Dry::Monads::JSONPortable.dump(Failure(PortableSpecUnknownError.new("x")))
      expect(portable_dump).to include("UNKNOWN_REGISTERED")

      expect(Dry::Monads.json_coder(representation: :portable).dump(Success(1))).to include('"kind":"success"')
      expect(Dry::Monads.json_coder(mode: "portable").dump(Success(1))).to include('"kind":"success"')

      codes_coder = Dry::Monads.json_coder(error_codes: { PortableSpecRetryableError => "HASH_CODE" })
      hash_failure = PortableSpecRetryableError.new("y", ticket_code: "TICKET_RETRYABLE")
      json = codes_coder.dump(Failure(hash_failure))
      expect(json).to include('"code":"HASH_CODE"')

      expect(Dry::Monads::JSONPortable).to equal(Dry::Monads::JSONCoder::Portable)
    ensure
      Dry::Monads::JSONPortable.registry.clear!
    end
  end

  it "composes user as_json/on_load callbacks around portable descriptors" do
    user_coder = Dry::Monads.json_coder(
      portable: registry,
      as_json: ->(object, *) {
        object.is_a?(Time) ? { "json_class" => "Time", "value" => object.iso8601 } : object
      },
      on_load: ->(value) {
        if value.is_a?(Hash) && value["json_class"] == "Time"
          Time.iso8601(value["value"])
        else
          value
        end
      }
    )

    report = Failure({ "at" => Time.utc(2026, 9, 11, 12, 0, 0) })
    json = user_coder.dump(report)
    expect(json).to include('"json_class":"Time","value":"2026-09-11T12:00:00Z"')

    loaded = user_coder.load(json)
    expect(loaded).to be_a(Dry::Monads::Result::Failure)
    expect(loaded.failure["at"]).to be_a(Time)
    expect(loaded.failure["at"].iso8601).to eq("2026-09-11T12:00:00Z")
  end

  it "keeps the default tagged serialization and plain JSON values on the old format" do
    default_coder = Dry::Monads.json_coder

    expect(default_coder.dump(Some(3))).to eq(%({"json_class":"Dry::Monads::Maybe::Some","value":3}))
    expect(default_coder.dump(None())).to eq(%({"json_class":"Dry::Monads::Maybe::None","value":null}))
    expect(default_coder.load(%({"json_class":"Dry::Monads::Maybe::Some","value":3}))).to eql(Some(3))
    expect(default_coder.dump({ "a" => [1, 2] })).to eq(%({"a":[1,2]}))
    expect(default_coder.load(%({"a":[1,2]}))).to eq({ "a" => [1, 2] })

    # Portable markers are opt-in only; the default coder still rejects Result
    # objects instead of silently switching wire structure.
    expect { default_coder.dump(Success(1)) }.to raise_error(JSON::GeneratorError)
    expect { default_coder.dump(Failure(:x)) }.to raise_error(JSON::GeneratorError)
  end

  it "escapes JSON Pointer segments for keys containing slashes and tildes" do
    document = JSON.parse(coder.dump({ "a/b" => Success(1), "c~d" => Success(2) }))
    descriptors = descriptor_index(document)

    expect(descriptors["/a~1b"]["path"]).to eq("/a~1b")
    expect(descriptors["/c~0d"]["path"]).to eq("/c~0d")
    expect(dig_path(document, "/a~1b")["value"]).to eq(1)
    expect(dig_path(document, "/c~0d")["value"]).to eq(2)
  end
end
