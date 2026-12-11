require_relative "harness"
ActiveJob::Base.queue_adapter = :solid_queue
ActiveRecord::Base.logger = Logger.new(IO::NULL)
reset_db(OLD_CFG); use_db(:old)
h = Harness.new; p = h.register_worker
5.times { |d| 40.times { |i| DeviceJob.perform_later("d#{d}", i) } }
SolidQueue::ReadyExecution.claim(["default"], 15, p.id)
c = SolidQueue::Record.connection
sql = <<~SQL
  SELECT COUNT(*) FROM "solid_queue_claimed_executions"
  INNER JOIN "solid_queue_jobs" ON "solid_queue_jobs"."id" = "solid_queue_claimed_executions"."job_id"
  WHERE "solid_queue_jobs"."concurrency_key" = 'DeviceJob/device:d0'
SQL
puts c.execute("EXPLAIN ANALYZE #{sql}").to_a.map { |r| r["QUERY PLAN"] }.join("\n")
# Time it over 100 runs.
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
100.times { c.select_value(sql) }
elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
puts "avg per count: #{'%.3f' % (elapsed/100*1000)} ms over 200 jobs / 15 claimed"
