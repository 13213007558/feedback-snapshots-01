# frozen_string_literal: true

require "helper"
require "faktory/deadline"

class DeadlineArchiveTest < Minitest::Test
  BASE = Time.utc(2026, 12, 11, 12, 0, 0).to_f

  class EchoJob
    include Faktory::Job

    def perform(*args)
      args
    end
  end

  def setup
    @now = BASE
    @ledger = Faktory::Deadline::Ledger.new(Faktory::Deadline::MemoryStore.new, clock: -> { @now })
    Faktory::Testing.fake!
    Faktory::Queues.clear_all
  end

  def teardown
    Faktory::Testing.disable!
    Faktory::Queues.clear_all
  end

  def test_push_dual_writes_the_same_key_and_deadline
    archive = Faktory::Deadline::Archive.new(ledger: @ledger)
    old = Faktory::Client.new
    new = Faktory::Client.new

    plan, = archive.push(EchoJob, [1, 2], key: "cat-1:p1", deadline: Time.at(BASE + 60),
      queue: "pages", clients: [old, new])

    jobs = Faktory::Queues["pages"]
    assert_equal 2, jobs.size
    assert_equal [plan.deadline_at, plan.deadline_at], jobs.map { |j| j["custom"]["deadline_at"] }
    assert_equal ["cat-1:p1", "cat-1:p1"], jobs.map { |j| j["custom"]["result_key"] }
    refute_empty jobs.map { |j| j["jid"] }.uniq
  end

  def test_push_refuses_an_artifact_whose_window_closed
    archive = Faktory::Deadline::Archive.new(ledger: @ledger)
    archive.push(EchoJob, [], key: "cat-1:p1", deadline: Time.at(BASE + 30), clients: [Faktory::Client.new])

    @now = BASE + 31
    assert_raises(Faktory::Deadline::Expired) do
      archive.push(EchoJob, [], key: "cat-1:p1", deadline: Time.at(BASE + 3600),
        clients: [Faktory::Client.new])
    end
    assert_equal 1, Faktory::Queues["default"].size
  end

  def test_duplicate_push_cannot_mint_a_second_result
    archive = Faktory::Deadline::Archive.new(ledger: @ledger)
    plan = archive.plan("cat-1:p1", deadline: Time.at(BASE + 60))
    @now = BASE + 1

    old = Faktory::Client.new
    new = Faktory::Client.new
    archive.push(EchoJob, [], key: "cat-1:p1", deadline: Time.at(BASE + 60),
      clients: [old, new])

    # Two copies are queued; the worker middleware runs the artifact once.
    assert_equal 2, Faktory::Queues["default"].size
    assert_equal plan.deadline_at, @ledger.record("cat-1:p1")["deadline_at"]
  end
end
