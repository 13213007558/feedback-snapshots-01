# End-to-end ring discovery across real UDP + DRb, entirely on loopback.
#
# Scenario (mirrors the maintenance story):
#   * A directory (RingServer) runs on a fixed UDP port backed by a TupleSpace.
#   * An "old" service instance registers, is withdrawn, and a "new"
#     replacement registers.
#   * The old instance still emits a late discovery answer seconds later.
#   * Two healthy clients re-run discovery and must keep the replacement;
#     the late answer must never become discoverable and must not accumulate.
$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'drb/drb'
require 'rinda/ring'
require 'rinda/tuplespace'
require 'timeout'

PORT = 39_000 + (Process.pid % 1000)
results = []
def check(results, name, cond); results << [name, cond]; puts "#{name}=#{cond}"; end

# --- Directory: same PID serves throughout hot-swap and withdrawal ---
ts = Rinda::TupleSpace.new
rs = Rinda::RingServer.new(ts, ['127.0.0.1'], PORT)
dir_drb = DRb.start_service("druby://127.0.0.1:0", ts)

# --- Old service instance registers a named tuple, then is withdrawn ---
old_front = DRbObject.new(Struct.new(:who).new(:old), "druby://127.0.0.1:1") rescue Object.new
new_front = Object.new
entry = ts.write([:name, :svc, :OLD, 'old instance'], 30)
baseline = ts.read_all([:name, nil, nil, nil]).size
entry.cancel
after_withdraw = ts.read_all([:name, nil, nil, nil]).size
ts.write([:name, :svc, :NEW, 'replacement'], 30)
after_replace = ts.read_all([:name, nil, nil, nil]).size
check(results, 'directory_count_back_to_one', baseline == 1 && after_withdraw == 0 && after_replace == 1)

# --- Real RingFinger discovery against the live directory ---
finger = Rinda::RingFinger.new(['127.0.0.1'], PORT)
# The finger needs its own DRb service to receive the callback.
finger_drb = DRb.start_service("druby://127.0.0.1:0")

# Measure healthy discovery latency over several rounds.
latencies = []
primary = nil
5.times do
  start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  primary = finger.lookup_ring_any(0.5)
  latencies << (Process.clock_gettime(Process::CLOCK_MONOTONIC) - start)
end
sorted = latencies.sort
p99 = sorted[(sorted.size * 0.99).floor.clamp(0, sorted.size - 1)]
check(results, 'new_query_connects', !primary.nil?)
check(results, 'healthy_discovery_p99_under_150ms', (p99 * 1000.0) < 150.0)
puts "p99_ms=#{(p99 * 1000.0).round(2)} samples=#{latencies.map { |x| (x * 1000).round(1) }.inspect}"

# --- The retired instance sends a late answer after the window closes ---
sleep 0.6
finger.handle_reply(Object.new)   # stand-in for the retired instance's ts
late = finger.late_replies
check(results, 'late_reply_recorded_not_discoverable',
      late.size >= 1 && finger.to_a.none? && finger.primary.equal?(primary))
check(results, 'late_traceable_to_source_and_deadline',
      late.all? { |h| h.key?(:uri) && h[:deadline].is_a?(Time) })

# --- Two healthy clients re-discover and keep the replacement, not the late one ---
clients = 2.times.map do
  rf = Rinda::RingFinger.new(['127.0.0.1'], PORT)
  DRb.start_service("druby://127.0.0.1:0")
  rf
end
picks = clients.map { |rf| rf.lookup_ring_any(0.5) }
check(results, 'both_clients_keep_directory', picks.all? { |p| p.equal?(ts) || p.is_a?(Rinda::TupleSpace) })

# Flood late replies to prove the bounded log does not accumulate.
100.times { finger.handle_reply(Object.new) }
check(results, 'stale_candidates_do_not_accumulate',
      finger.candidate_registry.late_replies.size <= Rinda::RingFinger::MAX_LATE_REPLIES)

# --- Established connection keeps serving after withdrawal/hot-swap ---
serving = begin
  ts.read_all([:name, :svc, nil, nil]).map(&:last)
rescue => e
  []
end
check(results, 'established_connection_still_serves', serving.include?('replacement'))

rs.shutdown
dir_drb.stop_service
finger_drb.stop_service rescue nil

failed = results.reject { |_, ok| ok }
puts failed.empty? ? 'ALL_OK' : "FAILURES=#{failed.map(&:first).inspect}"
exit(failed.empty? ? 0 : 1)
