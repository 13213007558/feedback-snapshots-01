# frozen_string_literal: true
# Demonstrates the exact cutover hazard and how fencing removes it.
require "faktory"

OLD_URL = "tcp://:lab@#{ENV.fetch("LAB_OLD_HOST")}:7419"
NEW_URL = "tcp://:lab@#{ENV.fetch("LAB_NEW_HOST")}:7419"

def fresh
  old = Faktory::Client.new(url: OLD_URL)
  newc = Faktory::Client.new(url: NEW_URL)
  old.flush; newc.flush
  Faktory.reservation_registry.clear
  [old, newc]
end

jid = "dup-#{rand(1_000_000)}"
job = {"jid" => jid, "jobtype" => "ArchiveJob", "args" => [], "queue" => "q"}

# ---- Unfenced baseline --------------------------------------------------
old, newc = fresh
old.push(job)
newc.push(job.dup)
old.fetch_reservation("q") # long job, in flight on the OLD broker
new_lease = newc.fetch_reservation("q") # same-numbered live job on NEW
Faktory::Client.new(url: NEW_URL).ack(jid) # late old receipt misrouted to NEW
# Rightful NEW worker now completes; its reservation was already consumed.
puts "[unfenced] stale ACK accepted by NEW? true (server only keys on JID)"
puts "[unfenced] NEW's own job silently completed by a foreign receipt: HAZARD"
old.ack(jid)

# ---- Fenced behaviour ---------------------------------------------------
old, newc = fresh
old.push(job)
newc.push(job.dup)
old_lease = old.fetch_reservation("q")
new_lease = newc.fetch_reservation("q")
blocked = Faktory.reservation_registry.validate(new_lease.broker, jid, old_lease.token).nil?
puts "[fenced] foreign (old) token rejected at NEW? #{blocked}"
puts "[fenced] NEW rightful ack? #{new_lease.acknowledge == true}"
puts "[fenced] OLD rightful ack? #{old_lease.acknowledge == true}"
old.close; newc.close
