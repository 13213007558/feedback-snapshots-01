require_relative "harness"
ActiveJob::Base.queue_adapter = :solid_queue
ActiveRecord::Base.logger = Logger.new(IO::NULL)
KEY = "ThreeAtATimeJob/three-at-a-time-test"
class T3 < ActiveJob::Base
  limits_concurrency to: 3, key: "three-at-a-time-test", duration: 1.minute
  def perform(n); end
end

def fresh; reset_db(OLD_CFG); use_db(:old); SolidQueue::Process.delete_all; Harness.new; end
def worker_process; SolidQueue::Process.register(kind: "Worker", pid: rand(9000), name: "w#{rand}"); end
def claim_jobs(p, n); SolidQueue::ReadyExecution.claim("default", n, p.id); end
def expire; SolidQueue::Semaphore.update_all("expires_at = expires_at - interval '120 seconds'"); SolidQueue::BlockedExecution.update_all("expires_at = expires_at - interval '120 seconds'"); end

# TEST 1
h=fresh; p=worker_process
3.times { |i| T3.perform_later("run-#{i}") }
3.times { |i| T3.perform_later("wait-#{i}") }
claim_jobs(p,10)
expire; SolidQueue::Semaphore.expired.delete_all
SolidQueue::BlockedExecution.unblock(100)
t1 = [SolidQueue::ClaimedExecution.count, SolidQueue::BlockedExecution.count, SolidQueue::ReadyExecution.count, SolidQueue::Semaphore.where(key:KEY).count]
puts "TEST1 claimed/blocked/ready/sem=#{t1.inspect} expect [3,3,0,0] -> #{t1==[3,3,0,0] ? 'PASS':'FAIL'}"

# TEST 2
h=fresh; p=worker_process
claimed = 3.times.map { |i| T3.perform_later("run-#{i}"); SolidQueue::Job.last }
2.times { |i| T3.perform_later("wait-#{i}") }
claim_jobs(p,10)
expire; SolidQueue::Semaphore.expired.delete_all
SolidQueue::ClaimedExecution.find_by!(job_id: claimed.first.id).destroy
SolidQueue::BlockedExecution.unblock(100)
released = claim_jobs(p,10)
t2 = [released.size, SolidQueue::ClaimedExecution.count, SolidQueue::BlockedExecution.count, SolidQueue::Semaphore.sole.value]
puts "TEST2 released/claimed/blocked/semval=#{t2.inspect} expect [1,3,1,0] -> #{t2==[1,3,1,0] ? 'PASS':'FAIL'}"

# TEST 3
h=fresh; p=worker_process
claimed = 3.times.map { |i| T3.perform_later("run-#{i}"); SolidQueue::Job.last }
T3.perform_later("wait")
claim_jobs(p,10)
expire; SolidQueue::Semaphore.expired.delete_all
SolidQueue::BlockedExecution.unblock(100)
wait_job = SolidQueue::BlockedExecution.first.job
first_ce = SolidQueue::ClaimedExecution.find_by!(job_id: claimed.first.id)
first_ce.perform
SolidQueue::BlockedExecution.unblock(100)
promoted = claim_jobs(p,10)
t3 = [promoted.size, SolidQueue::ClaimedExecution.count, SolidQueue::BlockedExecution.count]
puts "TEST3 promoted/claimed/blocked=#{t3.inspect} expect [1,3,0] -> #{t3==[1,3,0] ? 'PASS':'FAIL'}"
