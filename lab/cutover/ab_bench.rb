#!/usr/bin/env ruby
# frozen_string_literal: true

# Focused A/B: raw Sidekiq::Client#push_bulk vs Sidekiq::Cutover::Gateway
# against the two real lab Redis instances, with no workers and no other
# traffic. Used to isolate entry-path overhead from scenario contention.
lib_dir = File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift(lib_dir) unless $LOAD_PATH.include?(lib_dir)

require_relative "scenario"
require "sidekiq/cutover"
require "json"

old_host = ENV["LAB_OLD_HOST"] || "10.4.2.2"
old_port = Integer(ENV["LAB_OLD_PORT"] || "6379")
new_host = ENV["LAB_NEW_HOST"] || "10.4.2.3"
new_port = Integer(ENV["LAB_NEW_PORT"] || "6379")
n = Integer(ENV["AB_N"] || "8000")
rounds = Integer(ENV["AB_ROUNDS"] || "6")
run_key = "ab-#{Time.now.strftime('%H%M%S')}-#{SecureRandom.hex(2)}"

pools = {
  old: Sidekiq::RedisConnection.create(url: "redis://#{old_host}:#{old_port}/0", size: 4, timeout: 5),
  new: Sidekiq::RedisConnection.create(url: "redis://#{new_host}:#{new_port}/0", size: 4, timeout: 5)
}
chain = Sidekiq::Middleware::Chain.new
chain.add(CutoverLab::UploadFilterMiddleware)

def ms
  (Process.clock_gettime(Process::CLOCK_MONOTONIC) * 1000).round(3)
end

def build(n, run_key, batch_id)
  (0...n).map { |p| CutoverLab.build_item(run_key, "ab", batch_id, p, filtered: CutoverLab.filtered_position?(p)) }
end

def descriptor(items, queue)
  {"class" => CutoverLab::JOB_CLASS, "queue" => queue, "retry" => 0, "args" => items.map { |i| [i] }}
end

puts JSON.generate(run: run_key, n: n, rounds: rounds, old: "#{old_host}:#{old_port}", new: "#{new_host}:#{new_port}")

# warmup
warm = build(400, run_key, "warm")
Sidekiq::Client.new(pool: pools[:old], chain: chain).push_bulk(descriptor(warm, "ab-warm-#{run_key}"))

results = []
rounds.times do |r|
  side = r.even? ? :old : :new
  pool = pools[side]
  q = "abq-#{run_key}-r#{r}-#{side}"

  direct_items = build(n, run_key, "d#{r}")
  direct_client = Sidekiq::Client.new(pool: pool, chain: chain)
  t0 = ms
  dj = direct_client.push_bulk(descriptor(direct_items, q))
  direct_ms = ms - t0
  direct_accepted = dj.compact.size

  gw_items = build(n, run_key, "g#{r}")
  gw = Sidekiq::Cutover::Gateway.new(
    old_pool: pools[:old], new_pool: pools[:new], chain: chain,
    client_factory: ->(b) { Sidekiq::Client.new(config: Sidekiq.default_configuration, pool: pools[b], chain: chain) },
    backoff_seconds: 0
  )
  t0 = ms
  gr = gw.push_bulk(descriptor(gw_items, q), batch_id: "g#{r}", backend: side)
  gw_ms = ms - t0
  gw_accepted = gr.enqueued_count

  row = {round: r, side: side, direct_ms: direct_ms, gateway_ms: gw_ms,
         direct_rate: (direct_accepted / (direct_ms / 1000.0)).round(1),
         gateway_rate: (gw_accepted / (gw_ms / 1000.0)).round(1),
         ratio: (direct_ms / gw_ms).round(3), gateway_timing: gr.timing}
  results << row
  puts JSON.generate(row)
end

d_med = results.map { |r| r[:direct_ms] }.sort[results.size / 2]
g_med = results.map { |r| r[:gateway_ms] }.sort[results.size / 2]
puts JSON.generate(summary: {direct_median_ms: d_med, gateway_median_ms: g_med,
                            throughput_ratio: (d_med / g_med).round(3),
                            gateway_rate_median: (results.map { |r| r[:gateway_rate] }.sort[results.size / 2]),
                            direct_rate_median: (results.map { |r| r[:direct_rate] }.sort[results.size / 2])})
