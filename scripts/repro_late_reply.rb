# Deterministic check of the late-reply gate through the real DRb entry point
# RingFinger#handle_reply (the method RingServers call back into).
$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'drb/drb'
require 'rinda/ring'

DRb.start_service("druby://127.0.0.1:0")
finger = Rinda::RingFinger.new(['127.0.0.1'], 0)
def finger.send_message(address, message); end  # no real UDP needed

old_ts = Object.new
new_ts = Object.new

delivered = []
t = Thread.new do
  finger.lookup_ring(0.3) { |ts| delivered << ts }
end
sleep 0.05                                       # window is now open

finger.handle_reply(new_ts)                      # healthy in-window reply
sleep 0.4                                        # let the window elapse
finger.handle_reply(old_ts)                      # retired instance answers late
t.join                                           # finish_discovery has run

reg = finger.candidate_registry
late = reg.late_replies

puts "delivered=#{delivered.size} (expect 1)"
puts "primary_is_replacement=#{finger.primary.equal?(new_ts)}"
puts "rings_empty=#{finger.to_a.empty?}"
puts "late_count=#{late.size} (expect 1)"
puts "late_has_uri=#{late.all? { |h| h.key?(:uri) }}"
puts "late_has_deadline=#{late.all? { |h| h[:deadline].is_a?(Time) }}"
puts "late_not_accepted=#{reg.accepted.none? { |c| c.equal?(old_ts) }}"

# Bounded accumulation: flood many late replies after the window.
50.times { finger.handle_reply(Object.new) }
no_growth = reg.accepted.size == 1
puts "late_bounded=#{reg.late_replies.size <= Rinda::RingFinger::MAX_LATE_REPLIES}"
puts "candidates_not_accumulating=#{reg.candidates.empty? && no_growth}"
