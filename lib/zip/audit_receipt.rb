# frozen_string_literal: true

require 'json'

module Zip
  # An immutable, content-free record of the changes made to an archive
  # during a single open/session, together with the version of the archive
  # that was actually written out.
  #
  # A receipt is only ever produced for a write that succeeded and can be
  # reopened. It deliberately omits entry names, sizes, contents and any
  # other payload: each change is reduced to its kind (:added, :renamed or
  # :removed) and, for renamed entries, the from/to pair. Callers can use
  # {#to_h} or {#to_json} to hand the receipt to an external auditor without
  # disclosing archive contents.
  class AuditReceipt
    # Receipt schema version. Increment if the shape of a receipt changes.
    SCHEMA_VERSION = 1

    # The kinds of change a receipt can record.
    CHANGE_KINDS = %i[added renamed removed].freeze

    # One change in a receipt. +kind+ is one of CHANGE_KINDS. For
    # :renamed changes +from+ and +to+ hold the old and new entry names;
    # they are nil for :added and :removed changes.
    Change = Struct.new(:kind, :from, :to, keyword_init: true) do
      def to_h
        { kind: kind, from: from, to: to }
      end
    end

    # The schema version of this receipt.
    attr_reader :schema_version

    # An opaque, stable identifier for the archive the receipt describes.
    # It is derived from the archive name/path only, never from contents.
    attr_reader :archive_id

    # The archive version the receipt corresponds to, as recorded at the
    # successful write. This matches the value returned on reopen.
    attr_reader :version

    # The changes recorded in this receipt, in the order they were applied.
    attr_reader :changes

    # The changes as the count of each kind, e.g. `{ added: 1, renamed: 1 }`.
    attr_reader :summary

    def initialize(archive_id:, version:, changes:)
      raise ArgumentError, 'audit receipt requires a version' if version.nil?

      @schema_version = SCHEMA_VERSION
      @archive_id     = archive_id
      @version        = version
      @changes        = changes.map { |c| c.kind_of?(Change) ? c : Change.new(**c) }.freeze
      @summary        = summarize(@changes).freeze
      freeze
    end

    # True if the receipt records no changes.
    def empty?
      @changes.empty?
    end

    # A plain Hash representation of the receipt, suitable for logging or
    # handing to an auditing system.
    def to_h
      {
        schema_version: @schema_version,
        archive_id:     @archive_id,
        version:        @version,
        summary:        @summary,
        changes:        @changes.map(&:to_h)
      }
    end

    # A JSON representation of the receipt.
    def to_json(*args)
      to_h.to_json(*args)
    end

    private

    def summarize(changes)
      counts = Hash.new(0)
      changes.each { |c| counts[c.kind] += 1 }
      CHANGE_KINDS.each_with_object({}) do |kind, acc|
        acc[kind] = counts[kind] if counts[kind].positive?
      end
    end
  end
end
