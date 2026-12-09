# frozen_string_literal: true

require_relative "outbox_helper"

# The requirement: healthy-transaction enqueue adds at most ~40ms to P99 vs
# the single-endpoint design. The outbox client performs one local database
# INSERT and never opens a Redis socket on the request path, so the added cost
# is the INSERT itself. This benchmark asserts the local insert stays well
# under the budget; Redis delivery happens asynchronously in the relay.
class OutboxLatencyTest < Minitest::Test
  include OutboxTestSetup

  ITERATIONS = 500

  def test_p99_enqueue_overhead_under_budget
    client = Sidekiq::Outbox::OutboxClient.new(pool: FakePool.new(@old_redis),
                                               config: Sidekiq.default_configuration)
    samples = Array.new(ITERATIONS) do
      start = Process.clock_gettime(Process::CLOCK_MONOTONIC, :millisecond)
      client.push("class" => "PlainJob", "args" => [SecureRandom.hex(4)], "queue" => "default")
      Process.clock_gettime(Process::CLOCK_MONOTONIC, :millisecond) - start
    end

    p99 = percentile(samples, 99)
    p50 = percentile(samples, 50)
    puts "\noutbox enqueue latency (ms): p50=#{p50} p99=#{p99} max=#{samples.max}"
    assert p99 < 40, "P99 enqueue overhead #{p99}ms exceeds the 40ms budget"
    assert_equal ITERATIONS, Sidekiq::Outbox::Entry.count
    assert_equal 0, @old_redis.queue_depth("default"),
      "request-path enqueue must not perform Redis I/O"
  end

  def test_relay_drain_throughput_with_idempotency
    ITERATIONS.times do
      Sidekiq::Outbox::Entry.create_for_job!(payload_for("PlainJob", [SecureRandom.hex(4)]), target: "old")
    end
    start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    @relay.run_once while Sidekiq::Outbox::Entry.pending.any?
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start

    assert_equal ITERATIONS, @old_redis.queue_depth("default")
    assert_equal ITERATIONS, Sidekiq::Outbox::Entry.where(status: Sidekiq::Outbox::Entry::DELIVERED).count
    puts "\nrelay drained #{ITERATIONS} jobs in #{(elapsed * 1000).round(1)}ms"
  end

  private

  def percentile(values, pct)
    sorted = values.sort
    index = (sorted.size * pct / 100.0).ceil - 1
    sorted[[index, 0].max]
  end
end
