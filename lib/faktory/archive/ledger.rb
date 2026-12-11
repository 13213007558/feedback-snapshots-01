# frozen_string_literal: true

require "digest"
require "json"
require "time"

module Faktory
  module Archive
    # A catalog id is not present in the ledger (never accepted here).
    class UnknownCatalog < ArchiveError
      attr_reader :catalog_id

      def initialize(catalog_id)
        @catalog_id = catalog_id
        super("unknown archive catalog: #{catalog_id.inspect}")
      end
    end

    # A page result references a page that was never admitted to that catalog.
    # This is the cross-catalog mix-up the protocol forbids: a late page from
    # catalog A must never be recorded against catalog B even when their
    # business numbers are identical.
    class ForeignPage < ArchiveError
      attr_reader :catalog_id, :page_key

      def initialize(catalog_id, page_key)
        @catalog_id = catalog_id
        @page_key = page_key
        super("page #{page_key.inspect} is not an accepted member of catalog #{catalog_id.inspect}")
      end
    end

    # New pages cannot be admitted after a catalog is closed/finalized.
    class CatalogClosed < ArchiveError
      attr_reader :catalog_id, :state

      def initialize(catalog_id, state)
        @catalog_id = catalog_id
        @state = state
        super("catalog #{catalog_id.inspect} is #{state}; no new pages can be accepted")
      end
    end

    # Finalization was requested before every accepted page had a terminal result.
    class IncompleteReceipt < ArchiveError
      attr_reader :pending

      def initialize(catalog_id, pending)
        @pending = pending
        super("catalog #{catalog_id.inspect} has #{pending.size} page(s) without a result: #{pending.first(5).join(", ")}")
      end
    end

    ##
    # Ledger is the coordination kernel for catalog archives.
    #
    # It tracks, per catalog *instance id*:
    #   state    open -> closed -> finalized
    #   members  the follow-up pages accepted for this summary (committed when
    #            the page task is enqueued, before any result can arrive)
    #   results  one terminal result per page_key (idempotent)
    #   receipt  the completion receipt reconciling members and products
    #
    # All mutations are serialized through the Store so the same ledger can be
    # shared by several production containers.
    class Ledger
      SCHEMA = "faktory-archive-ledger/1"
      RECEIPT_SCHEMA = "faktory-archive-receipt/1"
      TERMINAL_STATUSES = %w[succeeded failed].freeze

      def initialize(store = MemoryStore.new)
        @store = store
      end

      def self.empty_state
        { "schema" => SCHEMA, "catalogs" => {} }
      end

      # Register a freshly accepted catalog instance. Idempotent by catalog id.
      def register!(ref)
        @store.mutate do |state|
          record = state["catalogs"][ref.id]
          unless record
            record = new_catalog_record(ref)
            state["catalogs"][ref.id] = record
          end
          deep_copy(record)
        end
      end

      def catalog(catalog_id)
        record = @store.load["catalogs"][catalog_id]
        deep_copy(record) if record
      end

      def fetch_catalog!(catalog_id)
        record = catalog(catalog_id)
        raise UnknownCatalog.new(catalog_id) if record.nil?
        record
      end

      def all_catalogs
        @store.load["catalogs"].values.map { |record| deep_copy(record) }
      end

      # Admit a page as an accepted member of the catalog. Called when the page
      # task is enqueued. Re-admitting the same page_key is idempotent and
      # returns the existing member (filling in a missing jid).
      def admit!(catalog_id, page, jid: nil)
        @store.mutate do |state|
          record = require_record!(state, catalog_id)
          existing = record["members"].find { |member| member["page_key"] == page.page_key }
          if existing
            existing["jid"] ||= jid if jid
            deep_copy(existing)
          else
            if record["state"] != "open"
              raise CatalogClosed.new(catalog_id, record["state"])
            end
            member = {
              "page_key" => page.page_key,
              "seq" => page.seq,
              "entry_id" => page.entry_id,
              "jid" => jid,
              "admitted_at" => Time.now.utc.iso8601
            }
            record["members"] << member
            deep_copy(member)
          end
        end
      end

      # Record the unique terminal result of a page. Duplicate/late receipts for
      # the same page_key return the original result instead of creating a
      # second outcome or product. A result for a page that is not a member of
      # this catalog instance is rejected as foreign.
      def record_result!(catalog_id, page_key, status:, artifact: nil, jid: nil, detail: nil)
        status = status.to_s
        unless TERMINAL_STATUSES.include?(status)
          raise ArgumentError, "status must be one of #{TERMINAL_STATUSES.join("/")}"
        end

        @store.mutate do |state|
          record = require_record!(state, catalog_id)
          unless record["members"].any? { |member| member["page_key"] == page_key }
            raise ForeignPage.new(catalog_id, page_key)
          end

          existing = record["results"][page_key]
          if existing
            deep_copy(existing)
          else
            member = record["members"].find { |member| member["page_key"] == page_key }
            result = {
              "page_key" => page_key,
              "status" => status,
              "artifact" => artifact,
              "jid" => jid || member["jid"],
              "detail" => detail,
              "at" => Time.now.utc.iso8601
            }
            record["results"][page_key] = result
            deep_copy(result)
          end
        end
      end

      def result(catalog_id, page_key)
        record = catalog(catalog_id)
        return nil unless record
        deep_copy(record["results"][page_key])
      end

      # Freeze the accepted membership. No further pages may be admitted.
      def close!(catalog_id)
        @store.mutate do |state|
          record = require_record!(state, catalog_id)
          if record["state"] == "open"
            record["state"] = "closed"
            record["closed_at"] = Time.now.utc.iso8601
          end
          deep_copy(record)
        end
      end

      def receipt(catalog_id)
        record = catalog(catalog_id)
        return nil unless record
        deep_copy(record["receipt"])
      end

      # Build and store the completion receipt once every accepted member has a
      # terminal result. The receipt lists exactly the actual members and the
      # artifacts produced for them, plus a checksum over its contents.
      def finalize!(catalog_id)
        @store.mutate do |state|
          record = require_record!(state, catalog_id)
          if record["state"] == "finalized" && record["receipt"]
            deep_copy(record["receipt"])
          else
            pending = record["members"].map { |member| member["page_key"] }
                                     .reject { |key| record["results"].key?(key) }
            raise IncompleteReceipt.new(catalog_id, pending) unless pending.empty?

            receipt = build_receipt(record)
            record["receipt"] = receipt
            record["state"] = "finalized"
            record["finalized_at"] = Time.now.utc.iso8601
            deep_copy(receipt)
          end
        end
      end

      # Verify a stored receipt against the ledger and, optionally, the artifact
      # files on disk. Returns a report hash; +ok+ is false with +problems+
      # describing every mismatch.
      def reconcile(catalog_id, artifacts_dir: nil)
        record = fetch_catalog!(catalog_id)
        receipt = record["receipt"]
        problems = []

        if receipt.nil?
          return { "catalog_id" => catalog_id, "ok" => false, "problems" => ["receipt missing"] }
        end

        problems << "receipt checksum mismatch" if checksum_for(receipt) != receipt["checksum"]

        member_keys = record["members"].map { |member| member["page_key"] }.sort
        receipt_keys = receipt.fetch("members", []).map { |entry| entry["page_key"] }.sort
        if member_keys != receipt_keys
          problems << "receipt members #{receipt_keys.size} != accepted members #{member_keys.size}"
        end

        receipt.fetch("members", []).each do |entry|
          key = entry["page_key"]
          result = record["results"][key]
          problems << "missing ledger result for #{key}" if result.nil?
          if result && result["status"] != entry["status"]
            problems << "status mismatch for #{key}: receipt=#{entry["status"]} ledger=#{result["status"]}"
          end
          artifact = entry["artifact"]
          if artifacts_dir && artifact
            path = File.join(artifacts_dir, artifact)
            unless File.file?(path) && !File.zero?(path)
              problems << "artifact missing or empty for #{key}: #{artifact}"
            end
          end
        end

        artifact_count = receipt.fetch("members", []).count { |entry| entry["status"] == "succeeded" && entry["artifact"] }
        if receipt["succeeded"] != artifact_count
          problems << "succeeded count #{receipt["succeeded"]} != artifact entries #{artifact_count}"
        end

        {
          "catalog_id" => catalog_id,
          "catalog_number" => receipt["catalog_number"],
          "ok" => problems.empty?,
          "problems" => problems,
          "accepted_members" => member_keys.size,
          "terminal_results" => record["results"].size,
          "receipt_members" => receipt.fetch("members", []).size,
          "artifacts" => artifact_count
        }
      end

      private

      def new_catalog_record(ref)
        {
          "ref" => ref.to_h,
          "state" => "open",
          "members" => [],
          "results" => {},
          "receipt" => nil,
          "created_at" => Time.now.utc.iso8601
        }
      end

      def require_record!(state, catalog_id)
        record = state["catalogs"][catalog_id]
        raise UnknownCatalog.new(catalog_id) if record.nil?
        record
      end

      def build_receipt(record)
        ref = record["ref"]
        entries = record["members"].map do |member|
          result = record["results"][member["page_key"]]
          {
            "page_key" => member["page_key"],
            "seq" => member["seq"],
            "entry_id" => member["entry_id"],
            "jid" => result["jid"] || member["jid"],
            "status" => result["status"],
            "artifact" => result["artifact"]
          }
        end

        receipt = {
          "schema" => RECEIPT_SCHEMA,
          "catalog_id" => ref["id"],
          "catalog_number" => ref["number"],
          "source" => ref["source"],
          "side" => ref["side"],
          "generation" => ref["generation"],
          "member_count" => entries.size,
          "succeeded" => entries.count { |entry| entry["status"] == "succeeded" },
          "failed" => entries.count { |entry| entry["status"] == "failed" },
          "members" => entries,
          "generated_at" => Time.now.utc.iso8601
        }
        receipt["checksum"] = checksum_for(receipt)
        receipt
      end

      # Canonical checksum: sorted keys so the same logical receipt verifies
      # regardless of JSON key ordering from a round trip.
      def checksum_for(receipt)
        Digest::SHA256.hexdigest(canonical_json(receipt.except("checksum")))
      end

      def canonical_json(value)
        case value
        when Hash
          "{" + value.keys.sort.map { |key| "#{JSON.generate(key)}:#{canonical_json(value[key])}" }.join(",") + "}"
        when Array
          "[" + value.map { |item| canonical_json(item) }.join(",") + "]"
        when String
          JSON.generate(value)
        when nil
          "null"
        when true
          "true"
        when false
          "false"
        else
          JSON.generate(value)
        end
      end

      def deep_copy(value)
        JSON.parse(JSON.generate(value))
      end
    end
  end
end
