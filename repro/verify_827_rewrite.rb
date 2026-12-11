require_relative "harness"
ActiveJob::Base.queue_adapter = :solid_queue
ActiveRecord::Base.logger = Logger.new(IO::NULL)
$stdout.sync = true
class OneJob < ActiveJob::Base
  limits_concurrency key: "k-r827", duration: 1.minute
  def perform(n); end
end
def jfor(aj); SolidQueue::Job.find_by!(active_job_id: aj.job_id); end
def claimj(job,pr); SolidQueue::ReadyExecution.claim("default",1,pr.id); SolidQueue::ClaimedExecution.find_by!(job_id: job.id); end

# --- rewritten test 1 ---
reset_db(OLD_CFG); use_db(:old); SolidQueue::Process.delete_all
pr = SolidQueue::Process.register(kind:"Worker",pid:1,name:"w")
a = claimj(jfor(OneJob.perform_later("A")), pr)
SolidQueue::Semaphore.update_all("expires_at = expires_at - interval '120 seconds'")
SolidQueue::Semaphore.expired.delete_all
b = jfor(OneJob.perform_later("B")); c = jfor(OneJob.perform_later("C"))
raise "T1 block" unless b.blocked? && c.blocked? && SolidQueue::ClaimedExecution.count == 1
SolidQueue::BlockedExecution.update_all("expires_at = expires_at - interval '240 seconds'")
a.perform
SolidQueue::BlockedExecution.unblock(100)
raise "T1 release" unless b.reload.ready? && c.reload.blocked?
puts "rewritten #827 test 1: PASS"

# --- rewritten test 2 ---
reset_db(OLD_CFG); use_db(:old); SolidQueue::Process.delete_all
pr = SolidQueue::Process.register(kind:"Worker",pid:2,name:"w2")
a = claimj(jfor(OneJob.perform_later("A")), pr)
SolidQueue::Semaphore.update_all("expires_at = expires_at - interval '120 seconds'")
SolidQueue::Semaphore.expired.delete_all
b = jfor(OneJob.perform_later("B")); cc = jfor(OneJob.perform_later("C")); d = jfor(OneJob.perform_later("D"))
raise "T2 all blocked" unless [b,cc,d].all?(&:blocked?)
SolidQueue::BlockedExecution.update_all("expires_at = expires_at - interval '240 seconds'")
a.perform
SolidQueue::BlockedExecution.unblock(100)
claimj(b, pr)
raise "T2 one claimed" unless SolidQueue::ClaimedExecution.count == 1
SolidQueue::ClaimedExecution.find_by!(job_id: b.id).perform
SolidQueue::BlockedExecution.unblock(100)
claimj(cc, pr)
raise "T2 d blocked" unless d.reload.blocked? && SolidQueue::ClaimedExecution.count == 1
puts "rewritten #827 test 2: PASS"
