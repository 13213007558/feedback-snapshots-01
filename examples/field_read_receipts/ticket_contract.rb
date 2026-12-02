# frozen_string_literal: true

# Local contract for the "cross-field rule read receipt" scenario (job 57144).
#
# It demonstrates per-rule field-read grants on top of dry-validation:
#
# * The schema performs the usual normalization: params coercion, defaults and
#   array-item validation. The transformed output is what rules read.
# * Rule 1 (`route_by_type`) declares its dependency on `:ticket_type` (which
#   still gates execution through schema errors) AND a separate `reads:` grant
#   list. Under a reasonable billing/security input it only touches granted
#   paths, including normalized nested values reached via different access
#   styles.
# * Rule 2 (`same_name_routes`) is granted only `agent.name`. It reaches a
#   second field that also has the leaf name `name` but lives at
#   `metadata.name`, using a different Values access method (`dig` forwarded
#   to the underlying hash). That read is rejected by the rule's own gate.
#
# The read ledger attached to every `Result` (and carried by
# `Dry::Validation::ReadDeniedError` on rejection) records rule entry/skip
# events and every actual read with its resolved path, access method,
# transformed value and decision.

require "dry/validation"
require "dry/types"

module FieldReadReceipts
  Types = Dry.Types()

  TICKET_TYPES = %w[billing security].freeze
  PRIORITIES = %w[low normal high].freeze
  CLEARANCES = %w[L1 L2 L3].freeze
  ATTACHMENT_KINDS = %w[pdf image].freeze

  # The two-rule ticket contract used by +run_receipts.rb+.
  class TicketContract < Dry::Validation::Contract
    params do
      required(:ticket_type).filled(:string, included_in?: TICKET_TYPES)
      required(:subject).filled(:string)

      # Defaults are applied during schema normalization when the key is absent.
      optional(:priority).value(Types::String.default("normal").enum(*PRIORITIES))
      optional(:channel).value(Types::String.default("web"))

      # Array items: primitive strings.
      required(:tags).array(:string)

      # Array items: structured hash items with their own schema.
      optional(:attachments).array(:hash) do
        required(:name).filled(:string)
        required(:kind).filled(:string, included_in?: ATTACHMENT_KINDS)
      end

      # Normalized nested values selected by the ticket type.
      optional(:billing).hash do
        required(:contact).filled(:string)
        optional(:sla_hours).filled(:integer) # params coercion: "24" -> 24
      end

      optional(:security).hash do
        required(:clearance).filled(:string, included_in?: CLEARANCES)
      end

      # Same leaf name +name+ at two distinct paths.
      required(:agent).hash do
        required(:name).filled(:string) # -> agent.name (granted to rule 2)
      end

      optional(:metadata).hash do
        required(:name).filled(:string) # -> metadata.name (NOT granted to rule 2)
      end
    end

    # Rule 1: pick the field branch from the ticket type, then read the
    # normalized nested value for that branch.
    #
    # `rule(:ticket_type)` dependencies keep their original role: when the
    # schema reports an error on `:ticket_type`, this rule is not entered at
    # all. The `reads:` list is the independent per-rule read permission used
    # by the Values read gate; it is not a log of the reads below.
    rule(:ticket_type, reads: [
      :ticket_type,
      :subject,
      :priority,
      :channel,
      :tags,
      [:billing, :contact],
      [:billing, :sla_hours],
      [:security, :clearance]
    ]) do
      ticket_type = values[:ticket_type] # Values#[] with a symbol path
      priority = values[:priority]       # defaulted by the schema
      channel = values[:channel]        # defaulted by the schema
      tags = values[:tags]               # normalized array items

      case ticket_type
      when "billing"
        contact = values[:billing, :contact]  # Values#[] with positional dig args
        sla_hours = values[:billing, :sla_hours]

        key([:billing, :contact]).failure("billing ticket requires a contact") if contact.to_s.empty?
        key([:billing, :sla_hours]).failure("sla_hours must be positive") if sla_hours && sla_hours <= 0
      when "security"
        clearance = values["security.clearance"] # Values#[] with a dot-notation string path

        key([:security, :clearance]).failure("unsupported clearance level") unless CLEARANCES.include?(clearance)
      else
        key(:ticket_type).failure("unsupported ticket type")
      end

      key(:tags).failure("at least one tag is required") if tags.is_a?(Array) && tags.empty?
    end

    # Rule 2: resolve two fields that share the leaf name `name` but live at
    # different paths, using two different access methods. Only the first path
    # is granted, so the second read is rejected by this rule's own gate.
    rule(:agent, reads: [[:agent, :name]]) do
      agent_name = values[[:agent, :name]] # Values#[] with an array path spec

      metadata_name = values.dig(:metadata, :name) # Values#method_missing -> Hash#dig

      key([:agent, :name]).failure("agent name is required") if agent_name.to_s.empty?
      key([:metadata, :name]).failure("metadata name is required") if metadata_name.to_s.empty?
    end
  end
end
