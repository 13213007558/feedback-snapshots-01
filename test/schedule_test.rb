# frozen_string_literal: true

require "helper"

class ScheduleTest < LiveTest
  class ScheduledJob
    include Faktory::Job

    def perform(*)
    end
  end

  describe "Faktory::Job::Schedule" do
    it "canonicalizes the same instant across timezone representations" do
      target = Time.now.to_f + 3600
      cst = Time.at(target).getlocal("+08:00")
      utc = Time.at(target).utc
      representations = [
        cst,
        utc,
        cst.to_datetime.rfc3339(9),
        utc.to_datetime.rfc3339(9),
        utc.strftime("%Y-%m-%dT%H:%M:%S.%9NZ"),
      ]

      epochs = representations.map { |value| Faktory::Job::Schedule.epoch(value) }
      epochs.each do |epoch|
        assert_in_delta target, epoch, 0.001
      end
    end

    it "resolves offset and zulu strings to the agreed absolute epoch" do
      assert_in_delta 1_797_004_800.0,
                      Faktory::Job::Schedule.epoch("2026-12-12T00:00:00+08:00"), 0.001
      assert_in_delta 1_797_004_800.0,
                      Faktory::Job::Schedule.epoch("2026-12-11T16:00:00Z"), 0.001
      assert_equal Faktory::Job::Schedule.epoch("2026-12-12T00:00:00+08:00"),
                   Faktory::Job::Schedule.epoch("2026-12-11T16:00:00Z")
    end

    it "converts DateTime values while honoring their offset" do
      with_offset = DateTime.new(2026, 12, 12, 0, 0, 0, Rational(8, 24))
      naive = DateTime.new(2026, 12, 12, 0, 0, 0)

      assert_in_delta 1_797_004_800.0, Faktory::Job::Schedule.epoch(with_offset), 0.001
      assert_in_delta 1_797_033_600.0, Faktory::Job::Schedule.epoch(naive), 0.001
    end

    it "keeps the numeric delay versus epoch heuristic" do
      now = 1_797_020_000.0

      assert_in_delta now + 10, Faktory::Job::Schedule.epoch(10, now: now), 0.001
      assert_in_delta now + 720, Faktory::Job::Schedule.epoch(720, now: now), 0.001
      assert_equal 1_797_004_800.0, Faktory::Job::Schedule.epoch(1_797_004_800, now: now)
      assert_in_delta 1_797_004_800.0,
                      Faktory::Job::Schedule.epoch(1_797_004_800_000, now: now), 0.001
      assert_equal 1_797_004_800.0,
                   Faktory::Job::Schedule.epoch("1797004800", now: now)
      assert_in_delta now + 10, Faktory::Job::Schedule.epoch("10", now: now), 0.001
    end

    it "rejects unsupported time values" do
      assert_raises(ArgumentError) do
        Faktory::Job::Schedule.epoch(Object.new)
      end
    end
  end

  describe "scheduled job serialization" do
    before do
      require "faktory/testing"
      Faktory::Testing.fake!
    end

    after do
      Faktory::Testing.disable!
      Faktory::Queues.clear_all
    end

    it "stores one UTC at for equivalent zone representations of a future point" do
      target = Time.now.to_f + 120
      cst_string = Time.at(target).getlocal("+08:00").to_datetime.rfc3339(9)
      utc_string = Time.at(target).utc.to_datetime.rfc3339(9)

      ScheduledJob.perform_at(cst_string, "client-cst")
      cst_at = Faktory::Queues["default"].last["at"]
      ScheduledJob.perform_at(utc_string, "client-utc")
      utc_at = Faktory::Queues["default"].last["at"]

      assert_equal cst_at, utc_at
      assert_in_delta target, Time.parse(cst_at).to_f, 0.001
    end

    it "preserves perform_at with a small numeric argument as a relative delay" do
      before = Time.now.to_f

      ScheduledJob.perform_at(10, 1, 2)

      at = Time.parse(Faktory::Queues["default"].last["at"]).to_f
      assert_in_delta before + 10, at, 1.0
    end

    it "drops at for a resolved time in the past so the job enqueues immediately" do
      ScheduledJob.perform_at(Time.now.to_f - 60, "late rewrite")

      assert_nil Faktory::Queues["default"].last["at"]
    end

    it "accepts an offset DateTime through perform_at" do
      deadline = DateTime.new(2030, 1, 1, 0, 0, 0, Rational(8, 24))

      ScheduledJob.perform_at(deadline, "archive")

      at = Faktory::Queues["default"].last["at"]
      assert_equal "2029-12-31T16:00:00.000000000+00:00", at
    end
  end
end
