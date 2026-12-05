# frozen-string-literal: true

require_relative "spec_helper"
require "json"
require "digest"

# Exception used to simulate an adapter execution failure on one of the
# same-named statements.  It is raised by the mock adapter and wrapped
# in Sequel::DatabaseError, exactly like a real adapter failure.
class PreparedStatementReceiptsSpecFailure < StandardError
end

describe "prepared_statement_receipts extension" do
  def instrumented_mock_db(options = {})
    db = Sequel.mock(options)
    db.extension(:prepared_statement_receipts)
    db
  end

  it "is opt-in and owns one ledger per Database" do
    db = Sequel.mock
    db.respond_to?(:prepared_statement_receipts).must_equal(false)

    db.extension(:prepared_statement_receipts)

    ledger = db.prepared_statement_receipts
    ledger.must_be_instance_of(Sequel::PreparedStatementReceipts::Ledger)
    db.prepared_statement_receipt_ledger.must_be_same_as(ledger)
    ledger.db.must_be_same_as(db)
  end

  it "records preparation provenance with the placeholder template and caller origin" do
    db = instrumented_mock_db
    prepare_line = __LINE__ + 1
    ps = db[:users].where(name: :$name).prepare(:first, :find_user)

    receipt = db.prepared_statement_receipts.current_receipt(:find_user)

    receipt.id.must_match(/\Apsr-\d+\z/)
    receipt.name.must_equal(:find_user)
    receipt.prepare_status.must_equal(:prepared)
    receipt.sql.must_include("users")
    receipt.sql.must_include("$name")
    receipt.sql.wont_include("alice")
    receipt.sql_digest.must_equal(Digest::SHA256.hexdigest(receipt.sql))
    receipt.db_token.must_equal("db-#{db.__id__}")
    receipt.database_type.must_equal(:mock)
    receipt.server.must_equal(:default)
    receipt.prepare_source.must_match(
      %r{#{Regexp.escape(__FILE__)}:#{prepare_line}:(in .+)?}
    )
    # The registry slot points at the instrumented statement instance
    # carrying the receipt, not at the pre-instrumentation clone.
    db.prepared_statements[:find_user].must_be_same_as(ps)
  end

  it "records every call as a hit correlated with the real adapter call and keeps binds internal" do
    db = instrumented_mock_db(:fetch => proc { |sql| { :id => 1, :adapter_sql => sql } })
    secret = "TOPSECRET-BIND-#{object_id}"
    ps = db[:users].where(name: :$name).prepare(:first, :find_user)

    first_row = ps.call(name: "alice")
    second_row = ps.call(name: secret)

    receipt = db.prepared_statement_receipts.current_receipt(:find_user)
    receipt.hit_count.must_equal(2)
    receipt.success_count.must_equal(2)
    receipt.failure_count.must_equal(0)
    receipt.hits.map(&:seq).must_equal([1, 2])

    hits = receipt.hits
    connection_id = hits.first.connection_id
    connection_id.must_match(/\Aconn-\d+\z/)
    hits.each { |hit| hit.connection_id.must_equal(connection_id) }
    hits.each { |hit| hit.stage.must_equal(:execute) }

    events = db.prepared_statement_receipts.adapter_calls
    events.size.must_equal(2)
    hits.each_with_index do |hit, index|
      hit.adapter_call_ids.must_equal([events[index].id])
      events[index].connection_id.must_equal(hit.connection_id)
      events[index].receipt_id.must_equal(receipt.id)
      events[index].hit_seq.must_equal(hit.seq)
    end

    # The application result echoes the real rendered adapter SQL, so
    # the app result and the adapter call reconcile exactly.
    first_row[:adapter_sql].must_equal(events[0].sql)
    second_row[:adapter_sql].must_equal(events[1].sql)
    events[1].sql.must_include(secret)

    # The public credential (and each public hit) never carries the
    # bound value or a bind/arguments field.
    public_credential = JSON.generate(receipt.to_h)
    public_credential.wont_include(secret)
    receipt.to_h.keys.wont_include(:bind_vars)
    receipt.to_h.keys.wont_include(:arguments)
    receipt.hits.each { |hit| JSON.generate(hit.to_h).wont_include(secret) }

    report = db.prepared_statement_receipts.report
    report.entries.size.must_equal(2)
    report.consistent?.must_equal(true)
    report.stage_counts.must_equal(:prepare => 0, :handoff => 0, :execute => 0)
  end

  it "traces block-yielding calls for :all prepared statements" do
    db = instrumented_mock_db(:fetch => [{ :id => 1 }, { :id => 2 }])
    ps = db[:items].where(active: :$active).prepare(:all, :all_items)

    seen = []
    ps.call(active: true) { |row| seen << row }

    seen.size.must_equal(2)
    receipt = db.prepared_statement_receipts.current_receipt(:all_items)
    receipt.hit_count.must_equal(1)
    receipt.hits.first.success?.must_equal(true)
    receipt.hits.first.result_class.must_equal("Array")
  end

  it "disambiguates same-named statements on different connections and attributes an execute failure" do
    db_a = instrumented_mock_db(:fetch => { :id => 1, :name => "alice" })
    db_b = instrumented_mock_db
    db_b.fetch = PreparedStatementReceiptsSpecFailure

    ps_a = db_a[:users].where(name: :$name).prepare(:first, :find_user)
    ps_b = db_b[:accounts].where(email: :$email).prepare(:first, :find_user)

    receipt_a = db_a.prepared_statement_receipts.current_receipt(:find_user)
    receipt_b = db_b.prepared_statement_receipts.current_receipt(:find_user)

    receipt_a.id.wont_equal(receipt_b.id)
    receipt_a.db_token.wont_equal(receipt_b.db_token)
    receipt_a.sql.must_include("users")
    receipt_b.sql.must_include("accounts")
    receipt_a.sql_digest.wont_equal(receipt_b.sql_digest)

    pairs = Sequel::PreparedStatementReceipts.receipts_for_name(:find_user)
    local_pairs = pairs.select { |_ledger, receipt| [receipt_a.id, receipt_b.id].include?(receipt.id) }
    local_pairs.size.must_equal(2)
    local_pairs.map { |ledger, _receipt| ledger.db }.sort_by(&:__id__).must_equal([db_a, db_b].sort_by(&:__id__))

    ps_a.call(name: "alice")
    ps_a.call(name: "bob")

    error = proc { ps_b.call(email: "boom@example.com") }.must_raise(Sequel::DatabaseError)
    error.wrapped_exception.must_be_instance_of(PreparedStatementReceiptsSpecFailure)

    receipt_a.hit_count.must_equal(2)
    receipt_a.failure_count.must_equal(0)
    receipt_b.hit_count.must_equal(1)
    receipt_b.failure_count.must_equal(1)

    failed_hit = receipt_b.hits.last
    failed_hit.outcome.must_equal(:failure)
    failed_hit.stage.must_equal(:execute)
    failed_hit.error_class.must_equal("Sequel::DatabaseError")
    failed_hit.connection_id.must_match(/\Aconn-\d+\z/)
    failed_hit.connection_id.wont_equal(receipt_a.hits.first.connection_id)

    b_events = db_b.prepared_statement_receipts.adapter_calls
    b_events.size.must_equal(1)
    b_events.last.connection_id.must_equal(failed_hit.connection_id)
    b_events.last.sql.must_include("accounts")
    b_events.last.sql.must_include("boom@example.com")

    report_b = db_b.prepared_statement_receipts.report
    report_b.stage_counts.must_equal(:prepare => 0, :handoff => 0, :execute => 1)
    failure = report_b.failures.first
    failure[:stage].must_equal(:execute)
    failure[:receipt_id].must_equal(receipt_b.id)
    failure[:name].must_equal(:find_user)
    failure[:connection_id].must_equal(failed_hit.connection_id)

    report_a = db_a.prepared_statement_receipts.report
    report_a.failures.must_equal([])
    report_a.consistent?.must_equal(true)

    JSON.generate(receipt_b.to_h).wont_include("boom@example.com")
  end

  it "distinguishes same-named statements on two connections of one sharded Database" do
    db = instrumented_mock_db(:servers => { :primary => {}, :replica => {} })

    primary = db[:users].where(name: :$name).server(:primary).
      with_fetch(:id => 1, :shard => "primary").prepare(:first, :find_user)
    replica = db[:accounts].where(email: :$email).server(:replica).
      with_fetch(PreparedStatementReceiptsSpecFailure).prepare(:first, :find_user)

    receipts = db.prepared_statement_receipts.receipts_named(:find_user)
    receipts.size.must_equal(2)
    receipts.map(&:server).sort.must_equal([:primary, :replica])

    primary.call(name: "alice").must_equal(:id => 1, :shard => "primary")
    error = proc { replica.call(email: "bob@example.com") }.must_raise(Sequel::DatabaseError)
    error.wrapped_exception.must_be_instance_of(PreparedStatementReceiptsSpecFailure)

    primary_receipt, replica_receipt = receipts.sort_by(&:server)
    primary_hit = primary_receipt.hits.first
    replica_hit = replica_receipt.hits.first
    primary_hit.success?.must_equal(true)
    replica_hit.failure?.must_equal(true)
    primary_hit.server.must_equal(:primary)
    replica_hit.server.must_equal(:replica)
    primary_hit.connection_id.wont_equal(replica_hit.connection_id)

    events = db.prepared_statement_receipts.adapter_calls
    events.map(&:server).sort.must_equal([:primary, :replica])
    replica_event = events.last
    replica_event.server.must_equal(:replica)
    replica_event.receipt_id.must_equal(replica_receipt.id)
    replica_event.connection_id.must_equal(replica_hit.connection_id)
    replica_event.sql.must_include("-- replica")

    report = db.prepared_statement_receipts.report
    report.stage_counts[:execute].must_equal(1)
    report.failures.first[:receipt_id].must_equal(replica_receipt.id)
  end

  it "traces Database#call handoff and classifies a missing name as a handoff failure" do
    db = instrumented_mock_db(:fetch => { :id => 1 })
    db[:users].where(id: :$id).prepare(:first, :by_id)

    row = db.call(:by_id, :id => 1)
    row.must_equal(:id => 1)

    ledger = db.prepared_statement_receipts
    handoffs = ledger.handoff_events
    handoffs.size.must_equal(1)
    resolved = handoffs.first
    resolved.resolved?.must_equal(true)
    resolved.name.must_equal(:by_id)
    resolved.receipt_id.must_equal(ledger.current_receipt(:by_id).id)
    ledger.current_receipt(:by_id).hit_count.must_equal(1)

    error = proc { db.call(:never_prepared) }.must_raise(Sequel::PreparedStatementHandoffError)
    error.message.must_include("never_prepared")
    error.message.must_include(":by_id")

    failed_handoff = ledger.handoff_events.last
    failed_handoff.resolved?.must_equal(false)
    failed_handoff.name.must_equal(:never_prepared)
    failed_handoff.error_class.must_equal("Sequel::PreparedStatementHandoffError")

    ledger.receipts_named(:never_prepared).must_equal([])
    report = ledger.report
    report.stage_counts.must_equal(:prepare => 0, :handoff => 1, :execute => 0)
    report.failures.first[:stage].must_equal(:handoff)
  end

  it "classifies a failure raised while generating/preparing the statement as a prepare failure" do
    db = instrumented_mock_db
    bad_dataset = db[:things].where(id: :$id).with_extend do
      def select_sql(*)
        raise "receipt spec prepare boom"
      end
    end

    error = proc { bad_dataset.prepare(:first, :broken_prepare) }.must_raise(RuntimeError)
    error.message.must_include("prepare boom")

    ledger = db.prepared_statement_receipts
    broken = ledger.receipts_named(:broken_prepare)
    broken.size.must_equal(1)
    receipt = broken.first
    receipt.prepare_failed?.must_equal(true)
    receipt.prepared?.must_equal(false)
    receipt.failure_stage.must_equal(:prepare)
    receipt.prepare_error_class.must_equal("RuntimeError")
    receipt.prepare_error_message.must_include("prepare boom")

    db.prepared_statements[:broken_prepare].must_be_nil

    report = ledger.report
    report.stage_counts.must_equal(:prepare => 1, :handoff => 0, :execute => 0)
    report.failures.first[:stage].must_equal(:prepare)
    report.failures.first[:receipt_id].must_equal(receipt.id)
  end

  it "keeps superseded receipts for the same name and reports process-wide reconciliation" do
    db = instrumented_mock_db(:fetch => { :id => 1 })
    first = db[:users].where(id: :$id).prepare(:first, :reused_name)
    second = db[:users].where(id: :$id, :active => true).prepare(:first, :reused_name)

    first.call(id: 1)
    second.call(id: 2)

    ledger = db.prepared_statement_receipts
    named = ledger.receipts_named(:reused_name)
    named.size.must_equal(2)
    ledger.current_receipt(:reused_name).id.must_equal(named.last.id)
    db.prepared_statements[:reused_name].must_be_same_as(second)

    reports = Sequel::PreparedStatementReceipts.reconcile_all
    reports.must_be_instance_of(Array)
    reports.any? { |report| report.ledger == ledger && report.consistent? }.must_equal(true)
    JSON.generate(ledger.report.to_h).must_match(/reused_name/)
  end
end
