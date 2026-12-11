# frozen_string_literal: true

require "securerandom"

module Faktory
  module Archive
    ##
    # Catalog is the application-facing coordinator for one archival catalog
    # instance. It ties a {CatalogRef} to a {Ledger} and a Faktory client:
    #
    #   ledger = Faktory::Archive.file_ledger("/data/archive/ledger.json")
    #   client = Faktory::Client.new(url: ENV["FAKTORY_URL"])
    #   catalog = Faktory::Archive::Catalog.open(
    #     number: "0007", source: "records-a", side: "old",
    #     ledger: ledger, client: client
    #   )
    #   catalog.push_page(1, queue: "archive-pages")
    #   ...
    #   catalog.close!
    #   receipt = catalog.finalize!   # once every page result is recorded
    #
    # The numeric +number+ is never used as the aggregation key; the minted
    # catalog id is stamped into every page job and every ledger record.
    class Catalog
      DEFAULT_QUEUE = "archive-pages"
      DEFAULT_JOBTYPE = "Faktory::Archive::PageJob"

      attr_reader :ref, :ledger, :client

      def initialize(ref, ledger:, client: nil)
        @ref = ref
        @ledger = ledger
        @client = client
      end

      # Accept and register a new catalog instance.
      def self.open(number:, source:, side:, ledger:, client: nil, generation: 1, id: nil)
        ref = CatalogRef.open(number: number, source: source, side: side, generation: generation, id: id || SecureRandom.uuid)
        ledger.register!(ref)
        new(ref, ledger: ledger, client: client)
      end

      # Attach an existing accepted catalog (e.g. in another process/container
      # that only needs to report results or finalize).
      def self.attach(catalog_id, ledger:, client: nil)
        record = ledger.fetch_catalog!(catalog_id)
        ref = CatalogRef.from_h(record["ref"])
        new(ref, ledger: ledger, client: client)
      end

      # Build the PageRef for a sequence/entry without touching the ledger.
      def page(seq, entry_id: nil)
        PageRef.for(ref, seq, entry_id: entry_id)
      end

      ##
      # Admit and enqueue one follow-up page.
      #
      # Membership is committed to the ledger *before* the broker PUSH so a
      # worker that completes the page extremely quickly always finds the page
      # already accepted. The same generated jid is used in the payload and the
      # member record. Returns the {PageRef}.
      #
      # Options:
      #   queue    - Faktory queue (default archive-pages)
      #   jobtype  - worker class name (default Faktory::Archive::PageJob)
      #   entry_id - stable directory entry id for deterministic page identity
      #   args     - explicit job args (default [catalog_hash, page_hash])
      #   delay_ms - optional simulated/processing hint passed as args[2]
      #   jid      - override the generated jid
      #   custom   - extra custom metadata merged into the payload custom hash
      def push_page(seq, entry_id: nil, queue: DEFAULT_QUEUE, jobtype: DEFAULT_JOBTYPE,
                    args: nil, delay_ms: nil, jid: nil, custom: {}, client: @client)
        raise ArchiveError, "a Faktory client is required to push pages" unless client

        page_ref = page(seq, entry_id: entry_id)
        job_jid = jid || SecureRandom.hex(12)

        ledger.admit!(ref.id, page_ref, jid: job_jid)

        if args.nil?
          args = [ref.to_h, page_ref.to_h]
          args << { "delay_ms" => delay_ms } if delay_ms
        elsif delay_ms
          args = args.dup
          args << { "delay_ms" => delay_ms } if args.length < 3
        end

        payload = {
          "jid" => job_jid,
          "jobtype" => jobtype,
          "args" => args,
          "queue" => queue,
          "custom" => {}
        }
        payload["custom"].merge!(custom.transform_keys(&:to_s)) if custom
        ref.stamp(payload)
        page_ref.stamp(payload)

        result = client.push(payload)
        unless result.is_a?(String)
          raise ArchiveError, "page #{page_ref.page_key} was not accepted by Faktory: #{result.inspect}"
        end

        page_ref
      end

      # Record a page's terminal result. Idempotent per page_key.
      def record_result(page_ref_or_key, status:, artifact: nil, jid: nil, detail: nil)
        key = page_ref_or_key.is_a?(PageRef) ? page_ref_or_key.page_key : page_ref_or_key.to_s
        ledger.record_result!(ref.id, key, status: status, artifact: artifact, jid: jid, detail: detail)
      end

      def close!
        ledger.close!(ref.id)
      end

      def finalize!
        ledger.finalize!(ref.id)
      end

      def receipt
        ledger.receipt(ref.id)
      end

      def reconcile(artifacts_dir: nil)
        ledger.reconcile(ref.id, artifacts_dir: artifacts_dir)
      end

      def record
        ledger.catalog(ref.id)
      end
    end
  end
end
