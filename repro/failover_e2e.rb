require_relative "harness"
$results = []
ActiveJob::Base.queue_adapter = :solid_queue
ActiveRecord::Base.logger = Logger.new(IO::NULL)

class WorkJob < ActiveJob::Base
  limits_concurrency to: 3, key: ->(device, _id) { "device:#{device}" }, duration: 1.minute
  def perform(device, id); end
end
AKEY = "WorkJob/device:A"; BKEY = "WorkJob/device:B"


def check(name, cond); $results << [name, cond]; puts "#{cond ? 'PASS' : 'FAIL'}  #{name}"; end

reset_db(OLD_CFG); reset_db(NEW_CFG)
use_db(:old)
h = Harness.new
w_old = h.register_worker
enq = ->(d,i){ aj=WorkJob.perform_later(d,i); SolidQueue::Job.find_by!(active_job_id: aj.job_id) }

# Steady state: A has 2 healthy + 1 overdue running and 1 blocked; B runs 3 healthy.
a = [1,2,3,4].map { |i| enq.call("A", i) }
b = [1,2,3].map { |i| enq.call("B", i) }
SolidQueue::ReadyExecution.claim(["default"], 10, w_old.id)
total_accepted = SolidQueue::Job.count
check("accepted total is 7", total_accepted == 7)
check("device A steady-state runs exactly 3", SolidQueue::ClaimedExecution.joins(:job).where(solid_queue_jobs:{concurrency_key:AKEY}).count == 3)
check("device B steady-state runs exactly 3", SolidQueue::ClaimedExecution.joins(:job).where(solid_queue_jobs:{concurrency_key:BKEY}).count == 3)
check("one A job is blocked", SolidQueue::BlockedExecution.where(concurrency_key:AKEY).count == 1)

# Failover window: A's semaphore + blocked row go overdue; B stays healthy.
SolidQueue::Semaphore.where(key: AKEY).update_all("expires_at = expires_at - interval '120 seconds'")
SolidQueue::BlockedExecution.update_all("expires_at = expires_at - interval '120 seconds'")

# New independent Postgres takes over. Migrate in-flight jobs/claims and the blocked queue,
# then the new library runs its maintenance sweep on the new database.
use_db(:new)
w_new = h.register_worker
migrate_from_old = lambda do
  use_db(:old)
  rows = {
    jobs: SolidQueue::Job.all.map { |j| j.attributes },
    claims: SolidQueue::ClaimedExecution.all.map { |c| c.attributes },
    blocked: SolidQueue::BlockedExecution.all.map { |x| x.attributes },
    sems: SolidQueue::Semaphore.all.map { |s| s.attributes }
  }
  use_db(:new)
  SolidQueue::Job.insert_all(rows[:jobs])
  SolidQueue::ClaimedExecution.insert_all(rows[:claims])
  SolidQueue::BlockedExecution.insert_all(rows[:blocked])
  SolidQueue::Semaphore.insert_all(rows[:sems]) unless rows[:sems].empty?
end
migrate_from_old.call
check("new DB has all 7 accepted jobs", SolidQueue::Job.count == 7)
check("new DB sees A's 3 running claims", SolidQueue::ClaimedExecution.joins(:job).where(solid_queue_jobs:{concurrency_key:AKEY}).count == 3)

# Maintenance on the new DB: delete expired semaphore, then try to unblock overdue A4.
SolidQueue::Semaphore.expired.delete_all
SolidQueue::BlockedExecution.unblock(500)
overlap_a = SolidQueue::ClaimedExecution.joins(:job).where(solid_queue_jobs:{concurrency_key:AKEY}).count
check("blocked A4 is not started while 3 A jobs still run (no 4th slot)", overlap_a == 3 && SolidQueue::BlockedExecution.where(concurrency_key:AKEY).count == 1)
check("healthy B untouched, still exactly 3", SolidQueue::ClaimedExecution.joins(:job).where(solid_queue_jobs:{concurrency_key:BKEY}).count == 3)

# A genuinely dead holder is pruned: it is marked failed and its claim removed, freeing exactly
# its own share (this is the only slot that actually comes back).
dead = SolidQueue::ClaimedExecution.joins(:job).where(solid_queue_jobs:{concurrency_key:AKEY}).first
dead_ce = SolidQueue::ClaimedExecution.find(dead.id)
dead_ce.failed_with(SolidQueue::Processes::ProcessPrunedError.new(1.minute.ago))
SolidQueue::BlockedExecution.unblock(500)
SolidQueue::ReadyExecution.claim(["default"], 10, w_new.id)
a_running = SolidQueue::ClaimedExecution.joins(:job).where(solid_queue_jobs:{concurrency_key:AKEY}).count
check("only the pruned holder's slot is reused -> A back at 3, none over", a_running == 3)
check("B still at 3 with zero failures", SolidQueue::ClaimedExecution.joins(:job).where(solid_queue_jobs:{concurrency_key:BKEY}).count == 3)

# Run every job that is currently claimed; each successfully run job produces exactly one
# unique artifact keyed by its job id. The pruned holder is already terminal (failed, no run).
artifacts = []
SolidQueue::ClaimedExecution.all.each { |ce| ce.perform; artifacts << ce.job_id }
# As the last A holders finish they free slots, letting the remaining blocked A4 run too.
2.times do
  SolidQueue::BlockedExecution.unblock(500)
  SolidQueue::ReadyExecution.claim(["default"], 10, w_new.id)
  SolidQueue::ClaimedExecution.all.each { |ce| ce.perform; artifacts << ce.job_id }
end

all_job_ids = SolidQueue::Job.order(:id).pluck(:id)
successful_ids = SolidQueue::Job.where.not(finished_at:nil).pluck(:id)
failed_ids = SolidQueue::FailedExecution.pluck(:job_id)
check("every accepted job reaches exactly one terminal state (7)", (successful_ids + failed_ids).sort == all_job_ids.sort && (successful_ids & failed_ids).empty?)
check("each run job yields exactly one unique artifact", artifacts.sort == successful_ids.sort && artifacts.uniq.size == successful_ids.size)

abort("\nFAILURES PRESENT") if $results.any? { |_, ok| !ok }
puts "\nALL CHECKS PASSED"
