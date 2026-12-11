# frozen_string_literal: true

require "helper"
require "faktory/deadline"

class DeadlinePrimitiveTest < Minitest::Test
  def test_epoch_accepts_zoned_strings_time_and_epochs
    instant = Time.utc(2026, 12, 11, 16, 0, 0)
    assert_in_delta instant.to_f, Faktory::Deadline.epoch("2026-12-12T00:00:00+08:00"), 0.001
    assert_in_delta instant.to_f, Faktory::Deadline.epoch("2026-12-11T16:00:00Z"), 0.001
    assert_in_delta instant.to_f, Faktory::Deadline.epoch(instant), 0.001
    assert_in_delta instant.to_f, Faktory::Deadline.epoch(instant.to_f), 0.001
    assert_in_delta instant.to_f, Faktory::Deadline.epoch((instant.to_f * 1000).to_i), 0.001
  end

  def test_zoneless_strings_are_rejected
    assert_raises(ArgumentError) do
      Faktory::Deadline.epoch("2026-12-11T16:00:00")
    end
  end

  def test_expiry_boundary_is_inclusive
    deadline = "2026-12-11T16:00:00Z"
    assert_equal false, Faktory::Deadline.expired?(deadline, at: Time.utc(2026, 12, 11, 16, 0, 0).to_f)
    assert_equal true, Faktory::Deadline.expired?(deadline, at: Time.utc(2026, 12, 11, 16, 0, 0.000_001).to_f)
  end

  def test_iso8601_is_canonical_across_offsets
    a = Faktory::Deadline.iso8601("2026-12-11T16:00:00Z")
    b = Faktory::Deadline.iso8601("2026-12-12T00:00:00+08:00")
    assert_equal a, b
  end

  def test_artifact_key_prefers_the_explicit_result_key
    assert_equal "cat-1:p1", Faktory::Deadline.artifact_key(
      {"jid" => "abc", "custom" => {"result_key" => "cat-1:p1"}}
    )
    assert_equal "abc", Faktory::Deadline.artifact_key({"jid" => "abc"})
    assert_raises(Faktory::Deadline::MissingDeadline) do
      Faktory::Deadline.artifact_key({"jid" => ""})
    end
  end

  def test_from_payload_reads_custom_first
    payload = {
      "deadline_at" => "2026-12-11T16:00:01Z",
      "custom" => {"deadline_at" => "2026-12-11T16:00:00Z"}
    }
    assert_equal "2026-12-11T16:00:00.000000000Z", Faktory::Deadline.from_payload(payload)
    assert_nil Faktory::Deadline.from_payload({})
  end
end
