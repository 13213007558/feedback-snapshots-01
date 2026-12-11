# frozen_string_literal: true

require "helper"
require "faktory/deadline"

class DeadlineMiddlewareTest < Minitest::Test
  BASE = Time.utc(2026, 12, 11, 12, 0, 0).to_f

  class PageJob
    include Faktory::Job
    include Faktory::Deadline::Job

    attr_reader :ran

    def perform(*)
      @ran = true
    end
  end

  def setup
    @now = BASE
    @ledger = Faktory::Deadline::Ledger.new(
      Faktory::Deadline::MemoryStore.new,
      clock: -> { @now }
    )
    Faktory::Deadline.ledger = @ledger
    Faktory::Testing.fake!
  end

  def teardown
    Faktory::Testing.disable!
    Faktory::Queues.clear_all
    Faktory::Deadline.ledger = nil
    Faktory::Deadline.clock = nil
  end

  def at(seconds)
    @now = BASE + seconds
    Faktory::Deadline.clock = -> { @now }
  end

  def payload(jid: "copy-1", deadline: Time.at(BASE + 60), key: nil)
    job = {
      "jid" => jid,
      "jobtype" => "DeadlineMiddlewareTest::PageJob",
      "queue" => "default",
      "args" => [],
      "deadline_at" => deadline
    }
    job["custom"] = {"result_key" => key} if key
    job
  end

  def client
    Faktory::Deadline::Client.new(ledger: @ledger)
  end

  def worker
    Faktory::Deadline::Worker.new(ledger: @ledger)
  end

  def run_worker(job = payload)
    instance = PageJob.new
    ran = false
    worker.call(instance, job) do
      ran = true
      instance.perform
    end
    [instance, ran]
  end

  def test_client_stamps_the_same_deadline_on_both_copies
    at(0)
    Faktory::Deadline.clock = -> { BASE }
    plan = Faktory::Deadline::Plan.new(key: "art-1", deadline_at: Time.at(BASE + 60), ledger: @ledger)
    old_copy = plan.stamp(payload(jid: "old-jid", deadline: BASE + 60), broker_tag: "old")
    new_copy = plan.stamp(payload(jid: "new-jid", deadline: BASE + 9999), broker_tag: "new")

    assert_equal old_copy["deadline_at"], new_copy["deadline_at"]
    assert_equal old_copy["custom"]["result_key"], new_copy["custom"]["result_key"]
    assert_equal "2026-12-11T12:01:00.000000000Z", new_copy["deadline_at"]
  end

  def test_client_middleware_reuses_the_admitted_deadline
    first = payload(jid: "a", deadline: BASE + 60, key: "art-1")
    second = payload(jid: "b", deadline: BASE + 7200, key: "art-1")

    client.call(first, nil) { true }
    client.call(second, nil) { true }

    assert_equal first["deadline_at"], second["deadline_at"]
    assert_equal "2026-12-11T12:01:00.000000000Z", second["deadline_at"]
  end

  def test_client_refuses_to_push_an_expired_artifact
    at(61)
    assert_raises(Faktory::Deadline::Expired) do
      client.call(payload(deadline: Time.at(BASE + 60), key: "short"), nil) { true }
    end
  end

  def test_worker_skips_a_short_artifact_whose_deadline_passed
    at(61)
    instance, ran = run_worker(payload(deadline: Time.at(BASE + 60), key: "short"))

    refute ran, "the job body must not run once the absolute deadline has passed"
    refute instance.ran
    refute @ledger.record("short"), "an expired short artifact must not be admitted"
  end

  def test_worker_runs_a_job_that_is_still_inside_its_deadline
    at(1)
    _, ran = run_worker(payload(deadline: Time.at(BASE + 60), key: "fresh"))

    assert ran
    assert_equal "claimed", @ledger.record("fresh")["state"]
  end

  def test_worker_does_not_run_a_second_copy_already_owned_elsewhere
    at(1)
    @ledger.admit("art-1", BASE + 60)
    @ledger.claim("art-1", token: "other-worker")

    _, ran = run_worker(payload(deadline: Time.at(BASE + 60), key: "art-1"))
    refute ran
  end

  def test_slow_job_can_commit_after_its_deadline
    at(1)
    job = payload(deadline: Time.at(BASE + 60), key: "slow")
    instance = PageJob.new

    worker.call(instance, job) do
      at(600)
      result = instance.with_result_deadline("slow") do |ctx|
        {"artifact" => "slow.txt"}
      end
      assert_equal({"artifact" => "slow.txt"}, result)
    end

    commit = @ledger.record("slow")["commit"]
    assert_equal "succeeded", commit["status"]
    assert_equal({"artifact" => "slow.txt"}, commit["payload"])
  end

  def test_retry_of_the_same_artifact_keeps_one_result
    at(1)
    job = payload(deadline: Time.at(BASE + 60), key: "art-1")

    2.times do
      instance = PageJob.new
      worker.call(instance, job) do
        instance.with_result_deadline("art-1") { {"artifact" => "one.txt"} }
      end
    end

    assert_equal({"artifact" => "one.txt"}, @ledger.record("art-1")["commit"]["payload"])
  end

  def test_old_side_cannot_withdraw_a_running_slow_artifact
    at(1)
    @ledger.admit("slow", BASE + 60)
    @ledger.claim("slow", token: "slow-worker")

    at(600)
    decision = @ledger.withdraw("slow")
    assert decision.in_flight?
    assert_nil @ledger.record("slow")["commit"]
  end
end
