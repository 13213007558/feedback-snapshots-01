# frozen_string_literal: true

RSpec.describe "Default provenance in array members" do
  let(:undefined) { Dry::Core::Constants::Undefined }

  let(:conversions) { [] }
  let(:default_evaluations) { [] }

  let(:member_construction) do
    Dry::Types["nominal.integer"].constructor do |value|
      conversions << value
      Integer(value)
    end
  end

  let(:member) do
    member_construction.default do |_type|
      default_evaluations << :evaluated
      7
    end
  end

  let(:array) { Dry::Types["array"].of(member) }

  describe "an explicit short input and a defaulted short input" do
    it "produces the same value but only evaluates the default for the missing one" do
      explicit = array.try(["7"])
      defaulted = array.try([undefined])

      expect(explicit).to be_success
      expect(defaulted).to be_success
      expect(explicit.input).to eql([7])
      expect(defaulted.input).to eql([7])
      expect(explicit.input).to eql(defaulted.input)

      expect(conversions).to eql(["7"])
      expect(default_evaluations).to eql([:evaluated])
    end

    it "converts one entry per explicit input and evaluates one default per missing entry" do
      mixed = array.try([undefined, "8"])

      expect(mixed).to be_success
      expect(mixed.input).to eql([7, 8])
      expect(conversions).to eql(["8"])
      expect(default_evaluations).to eql([:evaluated])
    end

    it "does not evaluate a default for an entirely explicit array" do
      explicit = array.try(["7", "8"])

      expect(explicit).to be_success
      expect(explicit.input).to eql([7, 8])
      expect(conversions).to eql(%w[7 8])
      expect(default_evaluations).to eql([])
    end
  end

  describe "a saved approval" do
    it "stays the object produced at the time and is not recomputed on later calls" do
      saved = array.try([undefined])
      expect(saved).to be_success
      expect(saved.input).to eql([7])
      expect(default_evaluations).to eql([:evaluated])

      replayed = array.call([undefined])
      expect(replayed).to eql([7])
      expect(default_evaluations).to eql([:evaluated, :evaluated])

      expect(saved.input).to eql([7])
      expect(saved).to be_success
    end
  end

  describe "an explicit input that fails member validation" do
    it "is rejected and never falls back to the default" do
      rejected = array.try(["not-an-integer"])

      expect(rejected).to be_failure
      expect(rejected.input).to eql(["not-an-integer"])
      expect(rejected.error).to be_a(Dry::Types::CoercionError)
      expect(rejected.error.message).to match(/invalid value for Integer/)
      expect(conversions).to eql(["not-an-integer"])
      expect(default_evaluations).to eql([])
    end

    it "reports the partial downstream object when called with a block" do
      partial = array.call(["not-an-integer"]) { |output| output }

      expect(partial).to eql(["not-an-integer"])
      expect(conversions).to eql(["not-an-integer"])
      expect(default_evaluations).to eql([])
    end
  end

  describe "a changed default declaration and an incomplete payload" do
    let(:replacement_conversions) { [] }
    let(:replacement_evaluations) { [] }

    let(:replacement_member_construction) do
      Dry::Types["nominal.integer"].constructor do |value|
        replacement_conversions << value
        Integer(value)
      end
    end

    let(:replacement_member) do
      replacement_member_construction.default do |_type|
        replacement_evaluations << :evaluated
        9
      end
    end

    let(:schema) { Dry::Types["hash"].schema(amount: array) }
    let(:replacement_array) { Dry::Types["array"].of(replacement_member) }
    let(:replacement_schema) { schema.schema(amount: replacement_array) }

    it "keeps the earlier approval attached to the declaration that produced it" do
      original = schema.try(amount: [undefined])
      expect(original).to be_success
      expect(original.input).to eql(amount: [7])
      expect(default_evaluations).to eql([:evaluated])

      replacement = replacement_schema.try(amount: [undefined])
      expect(replacement).to be_success
      expect(replacement.input).to eql(amount: [9])
      expect(replacement_evaluations).to eql([:evaluated])

      expect(original).to be_success
      expect(original.input).to eql(amount: [7])
      expect(default_evaluations).to eql([:evaluated])
      expect(replacement_evaluations).to eql([:evaluated])

      expect(schema.try(amount: [undefined]).input).to eql(amount: [7])
      expect(default_evaluations).to eql([:evaluated, :evaluated])
      expect(replacement_evaluations).to eql([:evaluated])
    end

    it "rejects a payload missing the array field without evaluating the default" do
      rejected = replacement_schema.try({})

      expect(rejected).to be_failure
      expect(rejected.input).to eql({})
      expect(replacement_evaluations).to eql([])
    end

    it "rejects an explicit invalid entry without evaluating the changed default" do
      rejected = replacement_schema.try(amount: ["not-an-integer"])

      expect(rejected).to be_failure
      expect(rejected.input).to eql(amount: ["not-an-integer"])
      expect(replacement_conversions).to eql(["not-an-integer"])
      expect(replacement_evaluations).to eql([])
    end

    it "distinguishes explicit and defaulted payloads by provenance after a change" do
      explicit = replacement_schema.try(amount: ["7"])
      defaulted = replacement_schema.try(amount: [undefined])

      expect(explicit).to be_success
      expect(defaulted).to be_success
      expect(explicit.input).to eql(amount: [7])
      expect(defaulted.input).to eql(amount: [9])
      expect(replacement_conversions).to eql(["7"])
      expect(replacement_evaluations).to eql([:evaluated])
    end
  end
end
