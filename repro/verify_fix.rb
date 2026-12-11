require_relative "harness"
ActiveJob::Base.queue_adapter = :solid_queue
ActiveRecord::Base.logger = Logger.new(IO::NULL)

def scenario(dead)
  reset_db(OLD_CFG); use_db(:old)
  h = Harness.new; w = h.register_worker
  jobs = (1..3).map { |i| h.enqueue("A", i) }
  blocked = (4..6).map { |i| h.enqueue("A", i) }
  SolidQueue::ReadyExecution.claim(["default"], 10, w.id)
  SolidQueue::Semaphore.update_all("expires_at = expires_at - interval '120 seconds'")
  SolidQueue::BlockedExecution.update_all("expires_at = expires_at - interval '120 seconds'")
  SolidQueue::Semaphore.expired.delete_all
  jobs.first(dead).each { |j| SolidQueue::ClaimedExecution.find_by(job_id: j.id).destroy }
  3.times { SolidQueue::BlockedExecution.unblock(500) }
  SolidQueue::ReadyExecution.claim(["default"], 10, w.id)
  SolidQueue::ClaimedExecution.joins(:job).where(solid_queue_jobs: { concurrency_key: "DeviceJob/device:A" }).count
end

[0,1,2,3].each do |dead|
  c = scenario(dead)
  puts "dead_holders=#{dead} live=#{3-dead} -> concurrent=#{c} #{c == 3 ? 'OK' : 'FAIL'} (limit 3)"
end
