# frozen_string_literal: true

require "helper"
require "faktory/deadline"

# Simulates the two-worker-group cutover at the payload/ledger level:
# the same artifacts are dual-written to an "old" and a "new" broker while a
# newer worker group runs on the new side.
class DeadlineCutoverTest < Minitest::Test
  BASE = Time.utc(2026, 12, 11, 12, 0, 0).to_f

  class PageJob
    include Faktory::Job
    include Faktory::Deadline::Job

    attr_reader :produced

    def perform(*)
      @produced = true
    end
  end

  def setup
    @now = BASE
    @ledger = Faktory::Deadline::Ledger.new(
      Faktory::Deadline::MemoryStore.new,
      clock: -> { @now },
    )
    Faktory::Deadline.ledger = @ledger
    Faktory::Deadline.clock = -> { @now }
    @facade = Faktory::Deadline::API.new(ledger: @ledger)
  end

  def teardown
    Faktory::Deadline.ledger = nil
    Faktory::Deadline.clock = nil
  end

  def at(seconds)
    @now = BASE + seconds
    Faktory::Deadline.clock = -> { @now }
  end

  def job(key, deadline)
    {
      "jid" => SecureRandom.hex(12),
      "jobtype" => "DeadlineCutoverTest::PageJob",
      "queue" => "archive-pages",
      "args" => [],
      "deadline_at" => deadline,
      "custom" => {"result_key" => key}
    }
  end

  def run_on(worker_payload)
    instance = PageJob.new
    ran = false
    Faktory::Deadline::Worker.new(ledger: @ledger).call(instance, worker_payload) do
      ran = true
      instance.perform
    end
    [instance, ran]
  end

  def test_short_artifact_that_expired_is_not_retimed_by_the_new_group
    plan = @facade.plan("short-1", at: Time.at(BASE + 30))
    old_copy = plan.stamp(job("short-1", Time.at(BASE + 30)), broker_tag: "old")
    # The new worker group ships a much later default; the admitted deadline wins.
    new_copy = plan.stamp(job("short-1", Time.at(BASE + 7200)), broker_tag: "new")

    ct = Faktory::Deadline::Client.new(ledger: @ledger)
    ct.call(new_copy, nil) { true }
    assert_equal old_copy["deadline_at"], new_copy["deadline_at"]

    at(31)
    _, ran = run_on(new_copy)
    refute ran, "the expired short artifact must not run on the new side"

    refute @ledger.record("short-1")["commit"]
  end

  def test_short_artifact_still_valid_runs_once_on_either_side
    plan = @facade.plan("short-2", at: Time.at(BASE + 60))

    at(10)
    _, old_ran = run_on(plan.stamp(job("short-2", Time.at(BASE + 60)), broker_tag: "old"))
    _, new_ran = run_on(plan.stamp(job("short-2", Time.at(BASE + 60)), broker_tag: "new"))

    assert old_ran
    refute new_ran, "the duplicate copy must not produce a second result"
  end

  def test_slow_artifact_started_before_the_deadline_finishes_after_it
    plan = @facade.plan("slow-1", at: Time.at(BASE + 60))
    payload = plan.stamp(job("slow-1", Time.at(BASE + 60)), broker_tag: "old")

    at(1)
    instance = PageJob.new
    Faktory::Deadline::Worker.new(ledger: @ledger).call(instance, payload) do
      at(900)
      instance.with_result_deadline("slow-1") { {"artifact" => "slow-1.json"} }
    end

    # The old side tries to withdraw it at its own stale reservation expiry.
    withdrawal = @ledger.withdraw("slow-1")
    assert withdrawal.kept? || withdrawal.in_flight?

    commit = @ledger.record("slow-1")["commit"]
    assert_equal "succeeded", commit["status"]
    assert_equal({"artifact" => "slow-1.json"}, commit["payload"])
  end

  def test_slow_artifact_that_had_not_started_by_its_deadline_is_refused
    plan = @facade.plan("slow-2", at: Time.at(BASE + 60))

    at(61)
    _, ran = run_on(plan.stamp(job("slow-2", Time.at(BASE + 60)), broker_tag: "new"))
    refute ran
    assert_nil @ledger.record("slow-2")["commit"]
  end

  def test_old_side_withdrawal_cannot_remove_a_confirmed_result
    plan = @facade.plan("done-1", at: Time.at(BASE + 60))

    at(1)
    instance = PageJob.new
    token = nil
    Faktory::Deadline::Worker.new(ledger: @ledger).call(
      instance, plan.stamp(job("done-1", Time.at(BASE + 60)), broker_tag: "old")
    ) do
      token = instance.result_deadline.token
      instance.with_result_deadline("done-1") { {"n" => 1} }
    end
    refute_nil token

    at(120)
    decision = @ledger.withdraw("done-1")
    assert decision.kept?
    assert_equal({"n" => 1}, @ledger.record("done-1")["commit"]["payload"])
  end

  def test_receipts_reflect_one_result_per_artifact
    @facade.plan("a", at: Time.at(BASE + 60))
    @facade.plan("b", at: Time.at(BASE + 60))

    at(1)
    @ledger.claim("a", token: "w")
    @ledger.commit("a", token: "w", status: "succeeded", payload: {"v" => "a"})
    @ledger.claim("b", token: "w")
    @ledger.commit("b", token: "w", status: "failed", payload: nil, detail: "boom")

    receipts = @facade.receipts.to_h { |receipt| [receipt.key, receipt] }
    assert_equal %w[a b], receipts.keys.sort
    assert receipts["a"].committed?
    assert receipts["b"].committed?
    assert_equal "failed", receipts["b"].status
  end
end
