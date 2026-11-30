# frozen_string_literal: true

require "json"
require "digest"

require "dry/types"
require "dry/validation"

RSpec.describe "audit digest of a contract hand-off" do
  subject(:contract) { contract_class.new }

  let(:contract_class) do
    status = Dry::Types["string"].default("draft".freeze)
    zip = Dry::Types["string"].default("00000".freeze)
    decision = Dry::Types["string"].default("pending".freeze)

    Class.new(Dry::Validation::Contract) do
      schema do
        required(:title).filled(:string)
        optional(:status).filled(status)

        required(:address).schema do
          required(:city).filled(:string)
          optional(:zip).filled(zip)
        end

        optional(:approval).schema do
          required(:decision).filled(decision)
        end
      end
    end
  end

  def classify(result)
    return :failure if result.failure?

    decision = result.to_h.dig(:approval, :decision)
    decision.nil? || decision == "pending" ? :pending : :success
  end

  def fingerprint(result)
    Digest::SHA256.hexdigest(JSON.generate(result.to_h))
  end

  def record(register, point, result)
    register << {point: point, outcome: classify(result), digest: fingerprint(result)}
  end

  it "backfills defaults into a plain nested draft" do
    result = contract.call(title: "Acme", address: {city: "Berlin"})

    expect(result).to be_success
    expect(result.to_h).to eql(
      title: "Acme",
      status: "draft",
      address: {city: "Berlin", zip: "00000"}
    )
  end

  it "keeps two summaries that map to distinct results and stays traceable" do
    register = []

    first_result = contract.call(title: "Acme", address: {city: "Berlin"})
    record(register, :first_review, first_result)

    edited = first_result.to_h
    edited[:title] = "Acme (edited)"
    edited[:approval] = {decision: "approved"}
    second_result = contract.call(edited)
    record(register, :second_review, second_result)

    expect(register.map { |entry| entry[:outcome] }).to eql(%i[pending success])
    expect(register.map { |entry| entry[:digest] }).to eql(
      [fingerprint(first_result), fingerprint(second_result)]
    )
    expect(register.first[:digest]).not_to eql(register.last[:digest])

    # The original result object is untouched by the editor's mutation.
    expect(first_result.to_h[:title]).to eql("Acme")
    expect(first_result).not_to be_key(:approval)

    # The old hand-off remains traceable through its stored digest.
    found = register.find { |entry| entry[:digest] == fingerprint(first_result) }
    expect(found[:outcome]).to be(:pending)
  end

  it "registers a failed validation under the failure outcome" do
    register = []
    failed_result = contract.call({})

    record(register, :failed_review, failed_result)

    expect(failed_result).to be_failure
    expect(register.first).to match(
      point: :failed_review,
      outcome: :failure,
      digest: fingerprint(failed_result)
    )
  end

  it "produces a stable digest for the same normalized payload" do
    result = contract.call(title: "Acme", address: {city: "Berlin"})
    repeated = contract.call(title: "Acme", address: {city: "Berlin"})

    expect(fingerprint(result)).to eql(fingerprint(repeated))
  end
end
