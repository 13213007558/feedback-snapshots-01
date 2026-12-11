# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require "fileutils"

require "faktory"

class ArchiveTest < Minitest::Test
  class FakeClient
    attr_reader :pushed

    def initialize
      @pushed = []
    end

    def push(job)
      @pushed << job
      job["jid"]
    end
  end

  def setup
    @ledger = Faktory::Archive.memory_ledger
    @old_client = FakeClient.new
    @new_client = FakeClient.new
    @old = Faktory::Archive::Catalog.open(
      number: "0007", source: "archive-a", side: "old",
      ledger: @ledger, client: @old_client
    )
    @new = Faktory::Archive::Catalog.open(
      number: "0007", source: "archive-b", side: "new",
      ledger: @ledger, client: @new_client
    )
  end

  def test_same_number_distinct_instances_have_distinct_identity
    ref_a = Faktory::Archive::CatalogRef.open(number: "0007", source: "A", side: "old")
    ref_b = Faktory::Archive::CatalogRef.open(number: "0007", source: "B", side: "new")
    ref_c = Faktory::Archive::CatalogRef.open(number: "0007", source: "A", side: "old")

    assert_equal "0007", ref_a.number
    refute_equal ref_a.id, ref_b.id
    refute_equal ref_a.id, ref_c.id
    assert_equal [ref_a.source, ref_a.side, ref_a.number, ref_a.generation].join("|"),
                 [ref_c.source, ref_c.side, ref_c.number, ref_c.generation].join("|")
    assert ref_a.same_instance?(Faktory::Archive::CatalogRef.from_h(ref_a.to_h))
  end

  def test_catalog_ref_round_trip_and_stamp
    hash = @old.ref.to_h
    restored = Faktory::Archive::CatalogRef.from_h(JSON.parse(JSON.generate(hash)))
    assert_equal @old.ref.id, restored.id
    assert_equal @old.ref.location, restored.location

    payload = {}
    @old.ref.stamp(payload)
    assert_equal @old.ref.id, payload["custom"]["archive_catalog"]["id"]
  end

  def test_page_key_is_stable_with_entry_id
    p1 = Faktory::Archive::PageRef.for(@old.ref, 3, entry_id: "entry-009")
    p2 = Faktory::Archive::PageRef.for(@old.ref, 99, entry_id: "entry-009")
    p3 = Faktory::Archive::PageRef.for(@old.ref, 3)
    assert_equal p1.page_key, p2.page_key
    refute_equal p1.page_key, p3.page_key
    assert_equal 24, p1.stable_jid.size
    assert_match(/\A[0-9a-f]{24}\z/, p1.stable_jid)
  end

  def test_push_page_commits_membership_and_stamps_payload
    page = @old.push_page(1, entry_id: "cover-next", delay_ms: 2500)

    member = @ledger.catalog(@old.ref.id)["members"].first
    assert_equal page.page_key, member["page_key"]
    assert_equal @old_client.pushed.first["jid"], member["jid"]
    assert_equal member["jid"], @old_client.pushed.first["jid"]

    stamped_catalog = @old_client.pushed.first.dig("custom", "archive_catalog")
    stamped_page = @old_client.pushed.first.dig("custom", "archive_page")
    assert_equal @old.ref.id, stamped_catalog["id"]
    assert_equal page.page_key, stamped_page["page_key"]
    assert_equal "archive-pages", @old_client.pushed.first["queue"]
    assert_equal 3, @old_client.pushed.first["args"].length
    assert_equal 2500, @old_client.pushed.first["args"][2]["delay_ms"]
  end

  def test_identical_numbers_on_two_brokers_keep_disjoint_memberships
    old_pages = 12.times.map { |i| @old.push_page(i + 1) }
    new_pages = 12.times.map { |i| @new.push_page(i + 1) }

    old_record = @ledger.catalog(@old.ref.id)
    new_record = @ledger.catalog(@new.ref.id)
    assert_equal 12, old_record["members"].size
    assert_equal 12, new_record["members"].size
    assert_equal old_pages.map(&:page_key).sort, old_record["members"].map { |m| m["page_key"] }.sort
    assert_equal new_pages.map(&:page_key).sort, new_record["members"].map { |m| m["page_key"] }.sort

    old_keys = old_record["members"].map { |m| m["page_key"] }
    new_keys = new_record["members"].map { |m| m["page_key"] }
    assert_empty old_keys & new_keys
  end

  def test_late_result_is_unique_and_foreign_page_is_rejected
    page = @old.push_page(8)
    result = @old.record_result(page, status: "succeeded", artifact: "old-page-8.json")
    duplicate = @old.record_result(page.page_key, status: "succeeded", artifact: "old-page-8.json")

    assert_equal result, duplicate
    assert_equal 1, @ledger.catalog(@old.ref.id)["results"].size
    assert_equal "old-page-8.json", @ledger.result(@old.ref.id, page.page_key)["artifact"]

    error = assert_raises(Faktory::Archive::ForeignPage) do
      @new.record_result(page.page_key, status: "succeeded", artifact: "cross.json")
    end
    assert_includes error.message, @old.ref.id
    assert_nil @ledger.result(@new.ref.id, page.page_key)
  end

  def test_duplicate_admission_is_idempotent
    page = @old.page(1)
    first = @ledger.admit!(@old.ref.id, page, jid: "jid-1")
    second = @ledger.admit!(@old.ref.id, page, jid: "jid-2")
    assert_equal first, second
    assert_equal 1, @ledger.catalog(@old.ref.id)["members"].size
  end

  def test_finalize_waits_for_all_accepted_pages_then_builds_receipt
    pages = 3.times.map { |i| @old.push_page(i + 1) }
    @old.close!

    assert_raises(Faktory::Archive::IncompleteReceipt) { @old.finalize! }

    pages.each_with_index do |page, index|
      @old.record_result(page, status: index == 2 ? "failed" : "succeeded",
                         artifact: index == 2 ? nil : "page-#{index + 1}.json")
    end

    receipt = @old.finalize!
    assert_equal @old.ref.id, receipt["catalog_id"]
    assert_equal "0007", receipt["catalog_number"]
    assert_equal "archive-a", receipt["source"]
    assert_equal "old", receipt["side"]
    assert_equal 3, receipt["member_count"]
    assert_equal 2, receipt["succeeded"]
    assert_equal 1, receipt["failed"]
    assert_equal 3, receipt["members"].size
    assert_match(/\A[0-9a-f]{64}\z/, receipt["checksum"])

    # Finalizing again returns the same receipt.
    assert_equal receipt, @old.finalize!
    assert_equal "finalized", @ledger.catalog(@old.ref.id)["state"]

    # No new members after close.
    assert_raises(Faktory::Archive::CatalogClosed) { @old.push_page(99) }
  end

  def test_receipt_reconciles_members_and_artifacts
    Dir.mktmpdir do |dir|
      pages = 2.times.map { |i| @old.push_page(i + 1) }
      pages.each_with_index do |page, index|
        artifact = "page-#{index + 1}.json"
        File.write(File.join(dir, artifact), JSON.generate(page.to_h))
        @old.record_result(page, status: "succeeded", artifact: artifact)
      end
      @old.close!
      @old.finalize!

      report = @old.reconcile(artifacts_dir: dir)
      assert report["ok"], report["problems"].join("; ")
      assert_equal 2, report["accepted_members"]
      assert_equal 2, report["artifacts"]

      # Removing an artifact is detected.
      File.unlink(File.join(dir, "page-1.json"))
      bad = @old.reconcile(artifacts_dir: dir)
      refute bad["ok"]
      assert bad["problems"].any? { |p| p.include?("artifact missing") }
    end
  end

  def test_checksum_tampering_is_detected
    page = @old.push_page(1)
    @old.record_result(page, status: "succeeded", artifact: "a.json")
    @old.close!
    receipt = @old.finalize!
    assert_match(/\A[0-9a-f]{64}\z/, receipt["checksum"])

    # Tamper with the persisted receipt payload without recomputing checksum.
    state = @ledger.instance_variable_get(:@store).instance_variable_get(:@state)
    state["catalogs"][@old.ref.id]["receipt"]["members"][0]["artifact"] = "tampered.json"

    report = @old.reconcile
    refute report["ok"]
    assert report["problems"].any? { |problem| problem.include?("checksum mismatch") }
  end

  def test_file_store_serializes_concurrent_threads_and_round_trips
    Dir.mktmpdir do |dir|
      path = File.join(dir, "ledger.json")
      ledger = Faktory::Archive::Ledger.new(Faktory::Archive::FileStore.new(path))
      ref = Faktory::Archive::CatalogRef.open(number: "1", source: "s", side: "old")
      ledger.register!(ref)

      threads = 8.times.map do |t|
        Thread.new do
          25.times do |i|
            page = Faktory::Archive::PageRef.new(
              catalog_id: ref.id, page_key: "#{ref.id}:t#{t}-p#{i}", seq: t * 25 + i
            )
            ledger.admit!(ref.id, page)
          end
        end
      end
      threads.each(&:join)

      record = ledger.catalog(ref.id)
      assert_equal 200, record["members"].size
      assert File.file?(path)
      assert File.file?("#{path}.lock")
    end
  end

  def test_file_ledger_across_instances_shares_state
    Dir.mktmpdir do |dir|
      path = File.join(dir, "shared.json")
      ledger1 = Faktory::Archive.file_ledger(path)
      ledger2 = Faktory::Archive.file_ledger(path)
      ref = Faktory::Archive::CatalogRef.open(number: "9", source: "s", side: "new")
      ledger1.register!(ref)
      page = Faktory::Archive::PageRef.for(ref, 1)
      ledger1.admit!(ref.id, page)
      ledger2.record_result!(ref.id, page.page_key, status: "succeeded", artifact: "x")
      assert_equal "succeeded", ledger1.result(ref.id, page.page_key)["status"]
    end
  end

  def test_naive_number_aggregation_is_ambiguous_but_catalog_receipts_are_pure
    old_pages = [1, 2, 3].map { |i| @old.push_page(i) }
    new_pages = [1, 2, 3].map { |i| @new.push_page(i) }

    # New catalog finishes first.
    new_pages.each { |p| @new.record_result(p, status: "succeeded", artifact: "n") }
    @new.close!
    new_receipt = @new.finalize!

    # Old slow page returns last, after the new summary exists.
    old_pages[0..1].each { |p| @old.record_result(p, status: "succeeded", artifact: "o") }
    @old.close!
    assert_raises(Faktory::Archive::IncompleteReceipt) { @old.finalize! }
    @old.record_result(old_pages.last, status: "succeeded", artifact: "old-late")
    old_receipt = @old.finalize!

    all = @ledger.all_catalogs
    same_number = all.select { |record| record["ref"]["number"] == "0007" }
    naive_keys = same_number.flat_map { |record| record["members"].map { |m| m["page_key"] } }
    naive_catalog_ids = same_number.map { |record| record["ref"]["id"] }

    assert_equal 6, naive_keys.size
    assert_equal 2, naive_catalog_ids.uniq.size
    assert_equal 3, new_receipt["members"].size
    assert_equal 3, old_receipt["members"].size
    assert_equal "old-late", old_receipt["members"].last["artifact"]
    refute_includes new_receipt["members"].map { |m| m["artifact"] }, "old-late"
  end

  def test_client_middleware_stamps_thread_context
    payload = { "jid" => "x" * 24, "jobtype" => "J", "args" => [], "custom" => {} }
    catalog = Faktory::Archive::CatalogRef.open(number: "0007", source: "s", side: "old")
    page = Faktory::Archive::PageRef.for(catalog, 1)

    Faktory::Archive.with_context(catalog: catalog, page: page) do
      Faktory::Archive::ClientMiddleware.new.call(payload, nil) { nil }
    end

    assert_equal catalog.id, payload["custom"]["archive_catalog"]["id"]
    assert_equal page.page_key, payload["custom"]["archive_page"]["page_key"]

    untouched = { "custom" => {} }
    Faktory::Archive::ClientMiddleware.new.call(untouched, nil) { nil }
    assert_empty untouched["custom"]
  end

  def test_worker_middleware_and_page_job_mixin_expose_context
    job_class = Class.new do
      include Faktory::Job
      include Faktory::Archive::PageJob
      attr_accessor :jid, :_custom
    end
    catalog = Faktory::Archive::CatalogRef.open(number: "0007", source: "s", side: "new")
    page = Faktory::Archive::PageRef.for(catalog, 2)
    payload = { "jid" => SecureRandom.hex(12), "custom" => {
      Faktory::Archive::CATALOG_CUSTOM_KEY => catalog.to_h,
      Faktory::Archive::PAGE_CUSTOM_KEY => page.to_h
    } }

    job = job_class.new
    job.jid = payload["jid"]
    Faktory::Archive::WorkerMiddleware.new.call(job, payload) { nil }

    assert_equal catalog.id, job.archive_catalog.id
    assert_equal page.page_key, job.archive_page.page_key

    ledger = Faktory::Archive.memory_ledger
    ledger.register!(catalog)
    ledger.admit!(catalog.id, page, jid: payload["jid"])
    result = job.complete_archive_page!(ledger, artifact: "p2.json")
    assert_equal "succeeded", result["status"]
    assert_equal "p2.json", ledger.result(catalog.id, page.page_key)["artifact"]
  end

  def test_global_client_chain_includes_archive_middleware
    klasses = Faktory.client_middleware.entries.map(&:klass)
    assert_includes klasses, Faktory::Archive::ClientMiddleware
    assert_includes klasses, Faktory::Middleware::Batch::Client
  end
end
