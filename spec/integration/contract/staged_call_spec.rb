# frozen_string_literal: true

require "dry/types"
require "dry/validation/contract"

RSpec.describe Dry::Validation::Contract, "staged #call" do
  subject(:contract) { contract_class.new }

  let(:contract_class) do
    Class.new(Dry::Validation::Contract) do
      def self.name
        "StagedArticleContract"
      end

      module LocalTypes
        include Dry::Types()
      end

      params do
        required(:title).filled(:string)

        optional(:audit).hash do
          optional(:status).filled(LocalTypes::String.default("draft".freeze))
          optional(:version).filled(LocalTypes::Integer.default(1))
          optional(:reviewer).filled(:string)
        end

        optional(:items).array(:hash) do
          required(:sku).filled(:string)
          optional(:qty).filled(:integer)
        end
      end

      rule(:title, name: :title_length) do
        key.failure("title must be at least 3 characters") if value.length < 3
      end

      rule(audit: [:status, :reviewer], name: :review_gate, stage: :approval) do
        audit = values[:audit] || {}
        next if audit[:status] == "draft"

        key([:audit, :reviewer]).failure("reviewer is required before approval") unless audit[:reviewer]
      end

      rule(:title, audit: :version, name: :version_title_gate, stage: :approval) do
        next unless values[:audit]

        if values[:audit][:version].to_i > 1 && value.length < 8
          key(:title).failure("revised title must be at least 8 characters")
        end
      end

      rule(:items, name: :positive_quantities).each do |index:|
        next unless value[:qty]

        key([:items, index, :qty]).failure("qty must be positive") if value[:qty] <= 0
      end

      rule(:title, name: :explosive_approval, stage: :approval) do |context:|
        raise "boom: approval publisher unavailable" if context[:force_error]
      end
    end
  end

  def find_record(result, name)
    result.rule_executions.find { |record| record.name == name }
  end

  describe "schema transformation shared by both stages" do
    it "generates nested default values before rules run" do
      result = contract.call(
        {title: "Launch plan", audit: {reviewer: "ada"}, items: []},
        stage: :approval
      )

      expect(result.to_h[:audit]).to eql(reviewer: "ada", status: "draft", version: 1)
    end
  end

  describe "explicit stage selection" do
    it "runs only the rules registered for the selected stage" do
      result = contract.call(
        {title: "Launch plan", items: []},
        request_id: "req-1", stage: :draft
      )

      outcomes = result.rule_executions.to_h { |record| [record.name, record.outcome] }

      expect(outcomes).to eql(
        title_length: :executed,
        review_gate: :skipped_for_stage,
        version_title_gate: :skipped_for_stage,
        positive_quantities: :executed,
        explosive_approval: :skipped_for_stage
      )
      expect(find_record(result, :review_gate).stage).to be(:draft)
      expect(find_record(result, :review_gate).stages).to eql([:approval])
    end

    it "records the stage on every execution record" do
      result = contract.call({title: "Launch plan"}, stage: :approval)

      expect(result.rule_executions.map(&:stage).uniq).to eql([:approval])
    end
  end

  describe "skipping because a dependency failed schema checks" do
    it "marks the rule skipped_for_dependency without running its block" do
      result = contract.call(
        {title: "Launch plan", audit: {status: "in_review", reviewer: 123}, items: []},
        stage: :approval
      )

      record = find_record(result, :review_gate)

      expect(record.outcome).to be(:skipped_for_dependency)
      expect(record.skipped_for_dependency?).to be(true)
      expect(result.errors.to_h).to eql(audit: {reviewer: ["must be a string"]})
    end

    it "keeps stage skipping distinct from dependency skipping" do
      result = contract.call(
        {title: "Launch plan", audit: {reviewer: 123}},
        stage: :draft
      )

      expect(find_record(result, :review_gate).outcome).to be(:skipped_for_stage)
    end
  end

  describe "an executed rule returning an error" do
    it "captures the produced field path on the record" do
      result = contract.call(
        {title: "ok", items: [{sku: "SKU-1", qty: -2}]},
        stage: :draft
      )

      title_record = find_record(result, :title_length)
      items_record = find_record(result, :positive_quantities)

      expect(title_record.outcome).to be(:executed)
      expect(title_record.error_paths).to eql([[:title]])
      expect(items_record.outcome).to be(:executed)
      expect(items_record.error_paths).to eql([[:items, 0, :qty]])
      expect(result.errors.to_h).to eql(
        title: ["title must be at least 3 characters"],
        items: {0 => {qty: ["qty must be positive"]}}
      )
    end

    it "records an executed rule with no failures using empty error paths" do
      result = contract.call(
        {title: "Launch plan", audit: {reviewer: "ada"}, items: []},
        stage: :approval
      )

      expect(find_record(result, :review_gate)).to be_executed
      expect(find_record(result, :review_gate).error_paths).to eql([])
      expect(result).to be_success
    end
  end

  describe "array item rules" do
    it "checks items that passed the schema and reports indexed paths" do
      result = contract.call(
        {title: "Launch plan", items: [{qty: 1}, {sku: "SKU-2", qty: 0}]},
        stage: :draft
      )

      expect(result.errors.to_h).to eql(
        items: {0 => {sku: ["is missing"]}, 1 => {qty: ["qty must be positive"]}}
      )
      expect(find_record(result, :positive_quantities).keys).to eql([:items])
    end
  end

  describe "a rule raising during execution" do
    it "records the error outcome and exception without aborting other rules" do
      result = contract.call(
        {title: "Launch plan", audit: {status: "in_review", reviewer: "ada"}, items: []},
        stage: :approval, force_error: true
      )

      record = find_record(result, :explosive_approval)

      expect(record.outcome).to be(:error)
      expect(record.error?).to be(true)
      expect(record.exception).to be_a(RuntimeError)
      expect(record.exception.message).to eql("boom: approval publisher unavailable")
      expect(find_record(result, :review_gate).outcome).to be(:executed)
    end

    it "does not leak the failure into a later call with fresh context" do
      input = {title: "Launch plan", audit: {status: "in_review", reviewer: "ada"}, items: []}

      contract.call(input, stage: :approval, force_error: true)
      clean = contract.call(input, stage: :approval)

      expect(find_record(clean, :explosive_approval).outcome).to be(:executed)
      expect(clean).to be_success
    end
  end

  describe "per-call custom context" do
    it "stays available to rule blocks within the call and excludes the stage key" do
      result = contract.call(
        {title: "Launch plan", items: []},
        stage: :draft, request_id: "req-42"
      )

      expect(result.context[:request_id]).to eql("req-42")
      expect(result.context.key?(:stage)).to be(false)
    end
  end

  describe "backward compatibility when no stage is selected" do
    let(:submittable) do
      {title: "Launch plan", audit: {reviewer: "ada"}, items: [{sku: "SKU-1", qty: 3}]}
    end

    it "keeps the legacy success/error result for stage-less callers" do
      legacy = contract.call(submittable)
      explicit = contract.call(submittable, {})

      expect(legacy.success?).to be(true)
      expect(legacy.errors.to_h).to eql({})
      expect(legacy.to_h).to eql(explicit.to_h)
      expect(legacy.errors.to_h).to eql(explicit.errors.to_h)
    end

    it "treats stage-registered rules as stage skipped while running common rules" do
      result = contract.call(submittable)

      expect(find_record(result, :title_length).outcome).to be(:executed)
      expect(find_record(result, :review_gate).outcome).to be(:skipped_for_stage)
      expect(find_record(result, :positive_quantities).outcome).to be(:executed)
    end

    it "still applies schema-driven dependency skipping without a stage" do
      result = contract.call(title: 123)

      expect(find_record(result, :title_length).outcome).to be(:skipped_for_dependency)
      expect(result.errors.to_h).to eql(title: ["must be a string"])
    end
  end
end
