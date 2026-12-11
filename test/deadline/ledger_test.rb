# frozen_string_literal: true

require "helper"
require "faktory/deadline"

class DeadlineLedgerTest < Minitest::Test
  BASE = Time.utc(2026, 12, 11, 12, 0, 0).to_f

  def setup
    @now = BASE
    @store = Faktory::Deadline::MemoryStore.new
    @ledger = Faktory::Deadline::Ledger.new(@store, clock: -> { @now })
  end

  def at(seconds)
    @now = BASE + seconds
  end

  def admit(key = "art-1", deadline = BASE + 60)
    @ledger.admit(key, deadline)
  end

  def test_admit_records_absolute_deadline_once
    first = admit
    assert_equal :admitted, first.status
    assert_equal "2026-12-11T12:01:00.000000000Z", first.record["deadline_at"]

    at(10)
    second = @ledger.admit("art-1", BASE + 3600)
    assert_equal :existing, second.status
    assert_equal first.record["deadline_at"], second.record["deadline_at"],
      "a later admission must not extend the deadline"
  end

  def test_admit_refuses_an_artifact_whose_deadline_already_passed
    @now = BASE + 61
    decision = @ledger.admit("short", BASE + 60)

    assert decision.expired?
    assert_nil @ledger.record("short")
  end

  def test_claim_is_granted_before_the_deadline
    admit("art-1", BASE + 60)

    at(59)
    assert_equal :claimed, @ledger.claim("art-1", token: "w1").status
  end

  def test_claim_after_deadline_is_expired
    admit("art-1", BASE + 60)
    at(61)

    decision = @ledger.claim("art-1", token: "w1")
    assert decision.expired?
  end

  def test_slow_claim_before_deadline_stays_grandfathered_after
    admit("slow", BASE + 60)

    at(1)
    assert_equal :claimed, @ledger.claim("slow", token: "slow-worker").status

    # The slow job is still running long after the deadline.
    at(600)
    assert_equal :grandfathered, @ledger.claim("slow", token: "slow-worker").status

    decision = @ledger.commit("slow", token: "slow-worker", status: "succeeded",
      payload: {"artifact" => "slow.txt"})
    assert decision.accepted?, decision.inspect
    assert_equal "slow.txt", decision.record["commit"]["payload"]["artifact"]
  end

  def test_commit_after_deadline_without_granted_claim_is_expired
    admit("short", BASE + 60)
    at(61)

    decision = @ledger.commit("short", token: "w1", status: "succeeded",
      payload: {"artifact" => "short.txt"})
    assert decision.expired?
    assert_nil @ledger.record("short")["commit"]
  end

  def test_result_is_exactly_once
    admit("art-1", BASE + 60)
    @ledger.claim("art-1", token: "w1")

    first = @ledger.commit("art-1", token: "w1", status: "succeeded", payload: {"v" => 1})
    second = @ledger.commit("art-1", token: "w1", status: "succeeded", payload: {"v" => 1})

    assert first.accepted?
    assert second.duplicate?
    assert_equal({"v" => 1}, @ledger.record("art-1")["commit"]["payload"])
  end

  def test_a_different_result_never_overwrites_the_confirmed_one
    admit("art-1", BASE + 60)
    @ledger.claim("art-1", token: "w1")
    @ledger.commit("art-1", token: "w1", status: "succeeded", payload: {"v" => 1})

    clash = @ledger.commit("art-1", token: "w1", status: "failed", payload: {"v" => 2})
    assert clash.kept?
    assert_equal({"v" => 1}, @ledger.record("art-1")["commit"]["payload"])
  end

  def test_duplicate_copy_on_the_other_broker_cannot_produce_a_second_result
    admit("art-1", BASE + 60)

    # Old-side worker claims first.
    assert_equal :claimed, @ledger.claim("art-1", token: "old").status
    # The same artifact is fetched on the new broker while the first runs.
    assert_equal :already_running, @ledger.claim("art-1", token: "new").status

    @ledger.commit("art-1", token: "old", status: "succeeded", payload: {"v" => 1})
    late = @ledger.commit("art-1", token: "new", status: "succeeded", payload: {"v" => 1})
    assert late.kept? || late.duplicate?
  end

  def test_committed_result_cannot_be_withdrawn
    admit("art-1", BASE + 60)
    @ledger.claim("art-1", token: "w1")
    @ledger.commit("art-1", token: "w1", status: "succeeded", payload: {"v" => 1})

    decision = @ledger.withdraw("art-1")
    assert decision.kept?
    assert_equal({"v" => 1}, @ledger.record("art-1")["commit"]["payload"])
  end

  def test_live_slow_artifact_is_not_withdrawn_while_it_still_owns_the_claim
    admit("slow", BASE + 60)
    @ledger.claim("slow", token: "slow-worker")

    at(600)
    decision = @ledger.withdraw("slow")
    assert decision.in_flight?, decision.inspect
    assert_equal "slow-worker", @ledger.record("slow")["claim"]["token"]
  end

  def test_withdrawal_before_the_deadline_is_premature
    admit("short", BASE + 60)
    at(10)

    decision = @ledger.withdraw("short")
    assert decision.not_expired?
    assert_nil @ledger.record("short")["commit"]
    assert_equal "admitted", @ledger.record("short")["state"]
  end

  def test_withdrawal_after_the_deadline_removes_an_uncommitted_artifact
    admit("abandoned", BASE + 60)
    at(61)

    assert_equal :withdrawn, @ledger.withdraw("abandoned").status
  end

  def test_admission_is_serialized_across_threads
    threads = 8.times.map do |i|
      Thread.new do
        Faktory::Deadline::Ledger.new(@store, clock: -> { @now })
          .admit("race", BASE + 60 + i)
      end
    end
    decisions = threads.map(&:value)
    deadlines = decisions.map { |d| d.record["deadline_at"] }.uniq

    assert_equal 1, deadlines.size
    assert_equal 1, decisions.count { |d| d.status == :admitted }
  end

  def test_unzoned_deadlines_are_rejected
    assert_raises(ArgumentError) do
      @ledger.admit("bad", "2026-12-11T12:00:00")
    end
  end

  def test_file_store_shares_state_across_instances
    Dir.mktmpdir do |dir|
      path = File.join(dir, "ledger.json")
      deadline = Time.now + 60
      first = Faktory::Deadline::Ledger.new(Faktory::Deadline::FileStore.new(path))
      first.admit("shared", deadline)

      second = Faktory::Deadline::Ledger.new(Faktory::Deadline::FileStore.new(path))
      record = second.record("shared")
      assert_equal Faktory::Deadline.iso8601(deadline), record["deadline_at"]
    end
  end
end

class DeadlineRetryReleaseTest < Minitest::Test
  BASE = Time.utc(2026, 12, 11, 12, 0, 0).to_f

  def setup
    @now = BASE
    @ledger = Faktory::Deadline::Ledger.new(Faktory::Deadline::MemoryStore.new, clock: -> { @now })
  end

  def test_release_allows_a_retry_while_the_deadline_is_valid
    @ledger.admit("art-1", BASE + 60)
    assert_equal :claimed, @ledger.claim("art-1", token: "first").status
    assert_equal :already_running, @ledger.claim("art-1", token: "retry").status

    @ledger.release("art-1", token: "first")

    @now = BASE + 10
    assert_equal :claimed, @ledger.claim("art-1", token: "retry").status
    result = @ledger.commit("art-1", token: "retry", status: "succeeded", payload: {"v" => 1})
    assert result.accepted?
  end

  def test_release_never_removes_a_committed_result
    @ledger.admit("art-1", BASE + 60)
    @ledger.claim("art-1", token: "w")
    @ledger.commit("art-1", token: "w", status: "succeeded", payload: {"v" => 1})

    assert_equal :kept, @ledger.release("art-1", token: "w").status
    assert_equal({"v" => 1}, @ledger.record("art-1")["commit"]["payload"])
  end

  def test_a_released_claim_does_not_grandfather_a_late_commit
    @ledger.admit("art-1", BASE + 60)
    @ledger.claim("art-1", token: "first")
    @ledger.release("art-1", token: "first")

    @now = BASE + 61
    assert_equal :expired, @ledger.claim("art-1", token: "retry").status
  end
end
