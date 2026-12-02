# frozen_string_literal: true

require "dry/validation/contract"
require "dry/types"

RSpec.describe "Per-rule field-read grants and read ledger" do
  let(:types) { Dry.Types() }

  let(:contract_class) do
    types_local = types
    Class.new(Dry::Validation::Contract) do
      def self.name
        "FieldReadReceiptSpecContract"
      end

      params do
        required(:ticket_type).filled(:string, included_in?: %w[billing security])
        optional(:priority).value(types_local::String.default("normal").enum("low", "normal", "high"))
        required(:tags).array(:string)
        optional(:billing).hash do
          required(:contact).filled(:string)
          optional(:sla_hours).filled(:integer)
        end
        optional(:security).hash do
          required(:clearance).filled(:string, included_in?: %w[L1 L2 L3])
        end
        required(:agent).hash do
          required(:name).filled(:string)
        end
        optional(:metadata).hash do
          required(:name).filled(:string)
        end
      end

      # Rule 1 declares dependency keys for execution gating and a separate
      # read grant list for actual Values access.
      rule(:ticket_type, reads: [
        :ticket_type,
        :priority,
        :tags,
        [:billing, :contact],
        [:billing, :sla_hours],
        [:security, :clearance]
      ]) do
        ticket_type = values[:ticket_type]
        values[:priority]
        values[:tags]

        case ticket_type
        when "billing"
          values[:billing, :contact]
          values[:billing, :sla_hours]
        when "security"
          values["security.clearance"]
        end
      end

      # Rule 2 reads the same leaf name at two paths via two access methods;
      # only agent.name is granted.
      rule(:agent, reads: [[:agent, :name]]) do
        values[[:agent, :name]]
        values.dig(:metadata, :name)
      end
    end
  end

  let(:contract) { contract_class.new }

  def call_safely(input)
    result = contract.call(input)
    [:ok, result, result.read_ledger]
  rescue Dry::Validation::ReadDeniedError => error
    [:denied, error, error.ledger]
  end

  def billing_input
    {
      ticket_type: "billing",
      tags: ["vip"],
      billing: {contact: "ada@example.test", sla_hours: "24"},
      agent: {name: "Agent Lin"},
      metadata: {name: "Template"}
    }
  end

  it "stores grants separately from declared dependency keys" do
    first_rule, second_rule = contract_class.rules

    expect(first_rule.keys).to eql([:ticket_type])
    expect(first_rule.read_grants).to include([:billing, :contact])
    expect(second_rule.keys).to eql([:agent])
    expect(second_rule.read_grants).to eql([[:agent, :name]])
  end

  it "records every actual read with resolved path, method and transformed value" do
    outcome, _error, ledger = call_safely(billing_input)

    expect(outcome).to eql(:denied)
    rule_one_reads = ledger.reads(rule_index: 1)

    expect(rule_one_reads.map(&:path)).to eql([
      [:ticket_type], [:priority], [:tags],
      [:billing, :contact], [:billing, :sla_hours]
    ])
    expect(rule_one_reads).to all(be_allowed)
    expect(rule_one_reads.to_h { |event| [event.path, event.value] }[[:priority]]).to eql("normal")
    sla_read = rule_one_reads.find { |event| event.path == [:billing, :sla_hours] }
    expect(sla_read.value).to eql(24)
    expect(sla_read.value.class).to eql(Integer)

    approved = ledger.reads(rule_index: 2).first
    expect(approved.path).to eql([:agent, :name])
    expect(approved.method).to eql(:[])
    expect(approved.value).to eql("Agent Lin")
  end

  it "rejects the unapproved same-name path and attributes the exact read to rule 2" do
    outcome, error, ledger = call_safely(billing_input)

    expect(outcome).to eql(:denied)
    expect(error).to be_a(Dry::Validation::ReadDeniedError)
    expect(error.rule_index).to eql(2)
    expect(error.path).to eql([:metadata, :name])
    expect(error.method).to eql(:dig)
    expect(error.granted_paths).to eql([[:agent, :name]])
    expect(error.location).to include("field_read_receipt_spec.rb")
    expect(ledger.denials.map(&:rule_index)).to eql([2])
    expect(ledger.rule_entries.map(&:rule_index)).to eql([1, 2])
  end

  it "does not enter the dependency-invalid rule and never blames it for the denial" do
    bad_input = {ticket_type: "urgent", tags: ["x"], agent: {name: "Lin"}}
    outcome, error, ledger = call_safely(bad_input)

    expect(outcome).to eql(:denied)
    skip = ledger.rule_skips.find { |event| event.rule_index == 1 }
    expect(skip.reason).to eql(:schema_error)
    expect(skip.rule_keys).to eql([:ticket_type])
    expect(ledger.rule_entries.map(&:rule_index)).to eql([2])
    expect(ledger.reads(rule_index: 1)).to be_empty
    expect(ledger.denials).to all(have_attributes(rule_index: 2))
    expect(error.path).to eql([:metadata, :name])
    expect(ledger.schema_error_paths).to include([:ticket_type])
  end

  it "keeps grant scope fresh per call so a later call cannot borrow earlier grants" do
    first_outcome, _first_error, first_ledger = call_safely(billing_input)
    security_input = {
      ticket_type: "security",
      tags: ["audit"],
      security: {clearance: "L2"},
      agent: {name: "Agent Chen"}
    }
    second_outcome, second_error, second_ledger = call_safely(security_input)

    expect(first_outcome).to eql(:denied)
    expect(second_outcome).to eql(:denied)
    expect(second_ledger).not_to be(first_ledger)
    expect(second_error.granted_paths).to eql([[:agent, :name]])
    expect(second_error.path).to eql([:metadata, :name])

    security_read = second_ledger.reads(rule_index: 1).find { |event| event.path == [:security, :clearance] }
    expect(security_read.method).to eql(:[])
    expect(security_read.spec).to eql("security.clearance")
    expect(security_read.value).to eql("L2")
    expect(second_ledger.reads(rule_index: 2).map(&:sequence)).to eql([1, 2])
  end

  it "supports container-prefix grants and exact leaf distinction" do
    gate = Dry::Validation::ReadGate.new(
      rule_index: 1,
      rule_keys: [:ticket],
      grants: [[:agent]],
      ledger: Dry::Validation::ReadLedger.new
    )

    expect(gate.allowed?([:agent, :name])).to be(true)
    expect(gate.allowed?([:agent, 0])).to be(true)
    expect(gate.allowed?([:metadata, :name])).to be(false)
    expect(gate.allowed?([:agent])).to be(true)

    leaf_gate = Dry::Validation::ReadGate.new(
      rule_index: 2,
      rule_keys: [:agent],
      grants: [[:agent, :name]],
      ledger: Dry::Validation::ReadLedger.new
    )
    expect(leaf_gate.allowed?([:metadata, :name])).to be(false)
    expect(leaf_gate.allowed?([:agent, :name])).to be(true)
    expect(leaf_gate.allowed?([:agent])).to be(false)
  end

  context "rules without read grants" do
    let(:legacy_class) do
      Class.new(Dry::Validation::Contract) do
        def self.name
          "ReadReceiptLegacyContract"
        end

        params do
          required(:name).filled(:string)
          required(:items).array(:hash) do
            required(:sku).filled(:string)
            required(:qty).filled(:integer)
          end
        end

        rule(:name) do
          key.failure("too short") if values[:name].length < 2
        end

        rule(:items).each do |index:|
          key([:items, index, :qty]).failure("positive only") if value[:qty] <= 0
        end
      end
    end

    it "keeps ordinary rule errors and indexed each errors working while auditing reads" do
      result = legacy_class.new.call(name: "a", items: [{sku: "s", qty: -1}])

      expect(result.errors.to_h).to eql(name: ["too short"], items: {0 => {qty: ["positive only"]}})
      expect(result.read_ledger.denials).to be_empty
      expect(result.read_ledger.reads).not_to be_empty
    end

    it "still skips each items that fail schema checks" do
      result = legacy_class.new.call(name: "ada", items: [{qty: -1}])

      expect(result.errors.to_h).to eql(items: {0 => {sku: ["is missing"]}})
    end
  end
end
