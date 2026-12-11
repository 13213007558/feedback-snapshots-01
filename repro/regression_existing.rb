require_relative "harness"
ActiveJob::Base.queue_adapter = :solid_queue
ActiveRecord::Base.logger = Logger.new(IO::NULL)
$r=[]
def check(n,c); $r<<c; puts "#{c ? 'PASS' : 'FAIL'}  #{n}"; end

class OneJob < ActiveJob::Base
  limits_concurrency key: "k-one", duration: 1.minute
  def perform(n); end
end
class TwoJob < ActiveJob::Base
  limits_concurrency to: 2, key: "k-two", duration: 1.minute
  def perform(n); end
end
class BulkJob < ActiveJob::Base
  limits_concurrency key: "k-bulk", duration: 1.minute
  def perform(n); end
end
class DiscardJob < ActiveJob::Base
  limits_concurrency key: "k-discard", duration: 1.minute
  def perform(n); end
end
def fresh; reset_db(OLD_CFG); use_db(:old); SolidQueue::Process.delete_all; SolidQueue::Process.register(kind:"Worker",pid:42,name:"w"); end
def jfor(aj); SolidQueue::Job.find_by!(active_job_id: aj.job_id); end
def claim(job, pr); SolidQueue::ReadyExecution.claim("default",1,pr.id); SolidQueue::ClaimedExecution.find_by!(job_id: job.id); end

pr=fresh
a=jfor(OneJob.perform_later("A")); b=jfor(OneJob.perform_later("B"))
check("first job ready, second blocked", a.ready? && b.blocked?)
check("semaphore value 0 for limit 1", SolidQueue::Semaphore.sole.value==0)

pr=fresh
x=jfor(TwoJob.perform_later("X")); y=jfor(TwoJob.perform_later("Y")); z=jfor(TwoJob.perform_later("Z"))
check("limit2: two ready one blocked", x.ready? && y.ready? && z.blocked?)
cx=claim(x,pr); cx.perform
check("finishing one unblocks next", z.reload.ready?)
check("slotted job consumed the freed slot (value 0)", SolidQueue::Semaphore.sole.value==0)

pr=fresh
a=claim(jfor(OneJob.perform_later("A")),pr)
SolidQueue::Semaphore.update_all("expires_at = expires_at - interval '120 seconds'")
SolidQueue::Semaphore.expired.delete_all
b=claim(jfor(OneJob.perform_later("B")),pr)
c=jfor(OneJob.perform_later("C"))
check("#827 C blocked", c.blocked?)
a.perform
check("#827 B still claimed, C blocked", b.job.reload.claimed? && c.reload.blocked?)

pr=fresh
ActiveJob.perform_all_later([BulkJob.new("P"), BulkJob.new("Q")])
p,q = SolidQueue::Job.order(:id).to_a
check("bulk: first ready second blocked", p.ready? && q.blocked?)
check("bulk first recorded semaphore", p.acquired_semaphore_id.present?)

pr=fresh
a=jfor(DiscardJob.perform_later("A")); b=jfor(DiscardJob.perform_later("B"))
check("pre-discard B blocked", b.blocked?)
a.discard
check("discard unblocks B", b.reload.ready?)

abort("FAILURES") unless $r.all?
puts "\nALL EXISTING-BEHAVIOR CHECKS PASS"
