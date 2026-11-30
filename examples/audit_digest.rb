# frozen_string_literal: true

# Audit trail for contract hand-off points.
#
# A form service validates a contract, then hands the normalized data to an
# editor. The audit must be able to reconstruct what a past approval point
# actually handed over, but it is only allowed to keep a digest of the
# normalized payload together with the class of the result: :success,
# :pending or :failure.
#
# dry-validation itself only distinguishes success from failure. The
# "pending" class is a domain decision layered on top of a successful result,
# here driven by the nested approval block that defaults to "pending".
require "json"
require "digest"

require "dry/types"
require "dry-validation"

module Audit
  module Types
    include Dry.Types()

    Status   = Dry::Types["string"].default("draft".freeze)
    Zip      = Dry::Types["string"].default("00000".freeze)
    Decision = Dry::Types["string"].default("pending".freeze)
  end

  # Plain nested draft; optional fields are backfilled with defaults.
  class FormContract < Dry::Validation::Contract
    schema do
      required(:title).filled(:string)
      optional(:status).filled(Types::Status)

      required(:address).schema do
        required(:city).filled(:string)
        optional(:zip).filled(Types::Zip)
      end

      optional(:approval).schema do
        required(:decision).filled(Types::Decision)
      end
    end
  end

  # Maps a validation result onto the three audit outcome classes.
  module Outcome
    FAILURE = :failure
    PENDING = :pending
    SUCCESS = :success

    def self.classify(result)
      return FAILURE if result.failure?

      decision = result.to_h.dig(:approval, :decision)
      decision.nil? || decision == "pending" ? PENDING : SUCCESS
    end
  end

  # Stable digest of the normalized payload. Only the digest is retained.
  module Fingerprint
    def self.call(result)
      Digest::SHA256.hexdigest(JSON.generate(result.to_h))
    end
  end

  # Append-only register of hand-off point summaries.
  #
  # Each entry stores the approval point, the outcome class and the digest of
  # the normalized payload. The full payload is never stored, so an old result
  # can only be matched again by re-validating the same data and comparing
  # fingerprints.
  class Register
    Summary = Struct.new(:point, :outcome, :digest, keyword_init: true)

    def initialize
      @entries = []
    end

    def record(point, result)
      outcome = Outcome.classify(result)
      digest = Fingerprint.call(result)
      @entries << Summary.new(point: point, outcome: outcome, digest: digest)
    end

    def summaries
      @entries.dup
    end

    def find(digest)
      @entries.find { |entry| entry.digest == digest }
    end
  end
end

contract = Audit::FormContract.new
register = Audit::Register.new

def short(summary)
  "#{summary.outcome}  #{summary.digest[0, 12]}"
end

# First hand-off: a plain nested draft. Missing optionals get default values
# and the absent approval block makes this successful but pending.
draft = {title: "Acme", address: {city: "Berlin"}}
first_result = contract.call(draft)
register.record(:first_review, first_result)
first_summary = register.summaries.last

# The editor keeps the normalized hash the form service handed over, mutates
# it, and runs a fresh validation. The original result object is untouched.
edited = first_result.to_h
edited[:title] = "Acme (edited)"
edited[:approval] = {decision: "approved"}
second_result = contract.call(edited)
register.record(:second_review, second_result)
second_summary = register.summaries.last

puts "first  -> #{short(first_summary)}  #{first_result.to_h.inspect}"
puts "second -> #{short(second_summary)}  #{second_result.to_h.inspect}"

# A failure at another approval point is kept with its own outcome class.
failed_result = contract.call({})
register.record(:failed_review, failed_result)
failed_summary = register.summaries.last
puts "failed -> #{short(failed_summary)}  #{failed_result.errors.to_h.inspect}"

# Each summary points at the actual result that produced it, and the old
# result is still traceable through its fingerprint.
first_redigest = Audit::Fingerprint.call(first_result)
puts "first summary matches first result: #{register.find(first_redigest) == first_summary}"
puts "summaries are distinct digests:     #{first_summary.digest != second_summary.digest}"
old_outcome = register.find(first_summary.digest)&.outcome
puts "old result still traceable:         #{old_outcome == :pending}"
