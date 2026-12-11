# After a discovery window term elapses, a fresh query must rediscover rather
# than hand back the retired primary; already-established references are left
# usable (we only change the cached view).
$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'drb/drb'
require 'rinda/ring'

DRb.start_service("druby://127.0.0.1:0")
finger = Rinda::RingFinger.new(['127.0.0.1'], 0)
def finger.send_message(a, m); end

old_ts = Object.new
new_ts = Object.new

# First discovery: window 0.2s, old instance answers.
t = Thread.new { finger.lookup_ring(0.2) { } }
sleep 0.03
finger.handle_reply(old_ts)
t.join
raise "primary should be old" unless finger.primary.equal?(old_ts)
puts "initial_primary_old=true"

# Simulate the term elapsing.
pc = finger.instance_variable_get(:@primary_candidate)
pc.instance_variable_set(:@deadline, Time.now - 1)
finger.send(:forget_stale!)
puts "stale_primary_cleared=#{finger.primary.nil?}"

# New query: replacement answers inside the fresh window.
t = Thread.new { finger.lookup_ring(0.2) { } }
sleep 0.03
finger.handle_reply(new_ts)
t.join
puts "fresh_query_picks_replacement=#{finger.primary.equal?(new_ts)}"
puts "rings_is_array_of_ts=#{finger.to_a.all? { |x| x.is_a?(Object) } && finger.to_a.is_a?(Array)}"

ok = finger.primary.equal?(new_ts) && finger.instance_variable_get(:@primary).equal?(new_ts)
puts ok ? 'ALL_OK' : 'FAIL'
exit(ok ? 0 : 1)
