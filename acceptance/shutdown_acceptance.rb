# frozen_string_literal: true

# Local acceptance for Async::Pool graceful shutdown (task FB-20261208-WORK-57427).
#
# The shutdown drill verifies the distinct phases a datacenter handover needs:
#
#   1. Shutdown starts and the pool stops accepting new borrows
#      (`Async::Pool::ClosedError` for every later borrow, no new allocation).
#   2. An idle resource already in the pool is closed by the drain first.
#   3. Resources still held by borrowers stay open and registered until the
#      owning task returns them: one task returns normally, one ends in a
#      business error and its resource is retired after the error.
#   4. A borrow waiter queued before the returns is cancelled; its exit must not
#      close or recycle any resource still leased by another task.
#   5. The shutdown-completion task returns only after every resource has been
#      closed exactly once -- that return is the "completion announced" point.
#   6. Repeated shutdown triggers never close a resource twice.
#
# Every underlying `close`, every original task outcome and the post-shutdown
# borrow response are recorded in the audit log and asserted below.
#
# Run with the locked local environment (Ruby 3.3 + async only, no test gems):
#   sh .feedback/ruby-env.sh ruby -Ilib acceptance/shutdown_acceptance.rb
# or:
#   sh acceptance/run.sh
#
# Exit code: 0 when every check passes, 1 otherwise.

$stdout.sync = true

require "async"
require "async/queue"

require "async/pool"
require "async/pool/resource"

module ShutdownAcceptance
	# The business error raised by the failing in-flight task.
	class BusinessError < StandardError
	end

	# Minimal pass/fail reporter: every check is recorded, failures do not abort
	# the remaining checks, and the process exit code reflects the result.
	class Report
		attr_reader :check_count, :failures

		def initialize
			@check_count = 0
			@failures = []
			@section = nil
		end

		def section(title)
			@section = title
			puts
			puts "== #{title}"
		end

		def check(description, condition, detail = nil)
			@check_count += 1
			if condition
				puts "  PASS  #{description}"
			else
				@failures << {section: @section, description: description, detail: detail}
				puts "  FAIL  #{description}#{detail ? "  [#{detail.inspect}]" : ""}"
			end
			condition
		end

		def fatal(error)
			@failures << {section: @section, description: "验收脚本异常中断: #{error.class}: #{error.message}", detail: error.backtrace&.first(8)}
			puts "  FATAL #{error.class}: #{error.message}"
			error.backtrace&.first(8)&.each { |line| puts "        #{line}" }
		end

		def failed?
			!@failures.empty?
		end

		def summary
			puts
			puts "------------------------------------------------------------"
			puts "检查项 #{@check_count} 条；失败 #{@failures.size} 条。"
			if failed?
				puts "验收未通过，失败项："
				@failures.each do |failure|
					puts "  - [#{failure[:section]}] #{failure[:description]}"
					puts "      细节: #{failure[:detail]}" if failure[:detail]
				end
			else
				puts "全部通过：停止接单、空闲关闭、在途归还、故障退役、等待者取消隔离、" \
				     "完成时点、幂等停机与停机后借用响应均有可判定证据。"
			end
		end
	end

	# A resource double that records every real underlying `close` and exposes
	# event queues so the orchestration is deterministic (no fixed sleeps for
	# the critical hand-offs).
	class RecordingResource < Async::Pool::Resource
		attr_reader :label, :close_count, :close_signal, :business_entered

		def initialize(label, close_log)
			super(1)
			@label = label
			@close_log = close_log
			@close_count = 0
			@broken = false
			@close_signal = Async::Queue.new
			@business_entered = Async::Queue.new
		end

		def inspect
			"#<RecordingResource #{@label} closed=#{@closed} broken=#{@broken}>"
		end

		# Simulate a connection that failed its business call and must not be reused.
		def mark_broken!
			@broken = true
		end

		def viable?
			!@closed && !@broken
		end

		def reusable?
			!@closed && !@broken
		end

		def close
			@close_count += 1
			@close_log << [@label, @close_count]
			@close_signal.enqueue(@label)
			super
		end

		def await_close(timeout: 20)
			item = @close_signal.dequeue(timeout: timeout)
			raise "timed out waiting for close on #{@label}" if item.nil?
			item
		end
	end

	def self.await_queue(queue, label, timeout: 20)
		item = queue.dequeue(timeout: timeout)
		raise "timed out waiting for #{label}" if item.nil?
		item
	end

	def self.wait_until(timeout: 20, &condition)
		deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
		until condition.call
			raise "timed out waiting for condition" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

			Async::Task.current.yield
		end
	end

	# Perform one borrow attempt and normalize the response for the audit record.
	def self.borrow_response(pool)
		resource = pool.acquire
		[:acquired, resource]
	rescue => error
		[:rejected, error.class.name, error.message]
	end

	def self.run_section(report, title)
		report.section(title)
		yield
	rescue => error
		report.fatal(error)
	end

	# Main drill: one pool containing the idle object, the normally-returned
	# object and the error-retired object, plus the cancelled borrow waiter and
	# the shutdown-completion waiter.
	def self.scenario_shutdown_drill(report)
		close_log = []
		r_idle = RecordingResource.new("idle", close_log)
		r_ok = RecordingResource.new("ok", close_log)
		r_bad = RecordingResource.new("bad", close_log)

		construction = Async::Queue.new
		construction.enqueue(r_idle, r_ok, r_bad)
		constructed = []
		pool = Async::Pool::Controller.new(
			lambda do
				resource = construction.dequeue(timeout: 20)
				raise "constructor queue exhausted" if resource.nil?

				constructed << resource
				resource
			end,
			limit: 3
		)

		gardener = nil

		begin
			# Setup lease which represents the idle object: created first and kept
			# by the orchestrator until shutdown's drain is ready to reap it.
			idle_lease = pool.acquire
			gardener = pool.instance_variable_get(:@gardener)
			report.check("池中的空闲对象是首个构造的 idle", idle_lease.equal?(r_idle), idle_lease.inspect)

			# Task T-OK: a normal in-flight task which holds `ok` across shutdown
			# and returns it normally when its work gate is released.
			ok_gate = Async::Queue.new
			ok = {resource: nil, outcome: nil, error: nil}
			t_ok = Async do
				begin
					pool.acquire do |resource|
						ok[:resource] = resource
						r_ok.business_entered.enqueue("ok-work")
						ok_gate.dequeue(timeout: 30)
					end
					ok[:outcome] = :returned
				rescue => error
					ok[:error] = error
					ok[:outcome] = [:error, error.class.name]
				end
			end
			await_queue(r_ok.business_entered, "ok-business-entered")
			report.check("正常任务借到 ok 并进入业务", ok[:resource].equal?(r_ok), ok.inspect)

			# Task T-BAD: an in-flight task whose business call ends in a
			# BusinessError; its resource is marked broken and released so the
			# pool retires it after the error.
			bad_gate = Async::Queue.new
			bad = {resource: nil, outcome: nil}
			t_bad = Async do
				resource = pool.acquire
				bad[:resource] = resource
				r_bad.business_entered.enqueue("bad-work")
				begin
					bad_gate.dequeue(timeout: 30)
					raise BusinessError, "business failed on bad"
				rescue BusinessError => error
					bad[:outcome] = [:business_error, error.class.name, error.message]
					resource.mark_broken!
					pool.release(resource)
				end
			end
			await_queue(r_bad.business_entered, "bad-business-entered")
			report.check("错误任务借到 bad 并进入业务", bad[:resource].equal?(r_bad), bad.inspect)

			# W: the waiting-to-borrow task. The pool is at `limit: 3` and all
			# three leases are held, so W parks in the pool wait without getting
			# a resource.
			w_started = Async::Queue.new
			w_outcome = nil
			w_task = Async do
				w_started.enqueue(:started)
				begin
					pool.acquire
					w_outcome = :acquired_unexpectedly
				rescue Async::Cancel => error
					w_outcome = [:cancelled, error.class.name]
				rescue => error
					w_outcome = [:error, error.class.name, error.message]
				end
			end
			await_queue(w_started, "w-started")
			sleep(0.05)
			report.check("等待借用任务 W 已挂起且未拿到资源", w_outcome.nil?, w_outcome.inspect)
			report.check("池达到 limit=3，三个对象的使用数均为 1",
				pool.size == 3 && [r_idle, r_ok, r_bad].all? { |resource| pool.resources[resource] == 1 },
				pool.resources.inspect)

			# S: the task waiting for (and performing) shutdown completion.
			shutdown = {completed: false, closed_after: nil, closes_at_completion: nil, error: nil}
			s_task = Async do
				begin
					pool.close
					shutdown[:completed] = true
					shutdown[:closed_after] = pool.closed?
					shutdown[:closes_at_completion] = close_log.dup
				rescue => error
					shutdown[:error] = error
				end
			end
			wait_until { pool.closing? }
			sleep(0.02)
			report.check("停机任务 S 已触发 close，池进入 closing 并停止接单",
				pool.closing? && !pool.closed? && shutdown[:completed] == false)

			# A fresh borrow while shutdown is in progress must be refused.
			closing_probe = borrow_response(pool)
			report.check("停机进行中新借用的响应是 ClosedError",
				closing_probe[0] == :rejected && closing_probe[1] == "Async::Pool::ClosedError",
				closing_probe.inspect)

			# Cancel W before any of the in-flight leases is returned.
			w_task.cancel
			w_task.wait
			report.check("等待借用任务 W 的实际结局是被取消",
				w_outcome&.first == :cancelled, w_outcome.inspect)
			report.check("W 退出没有触发第 4 个资源构造", constructed.size == 3, constructed.map(&:label).inspect)
			report.check("取消等待者时没有任何底层 close 发生", close_log.empty?, close_log.inspect)
			report.check("取消后三个仍被借用的资源使用数保持 1（未被误算回收）",
				pool.resources[r_idle] == 1 && pool.resources[r_ok] == 1 && pool.resources[r_bad] == 1,
				pool.resources.inspect)

			# --- Returns happen now ---

			# (a) The orchestrator returns the setup lease: the drain reaps the
			#     idle object first and closes it.
			pool.release(idle_lease)
			r_idle.await_close
			report.check("空闲对象 idle 被 drain 关闭且底层 close 恰好一次",
				r_idle.close_count == 1 && r_idle.closed? && close_log == [["idle", 1]],
				{close_log: close_log, count: r_idle.close_count}.inspect)
			report.check("idle 关闭后已从在册资源移除", !pool.resources.key?(r_idle))
			report.check("仍归借用者持有的 ok/bad 未关闭且使用数为 1",
				r_ok.close_count == 0 && !r_ok.closed? &&
				r_bad.close_count == 0 && !r_bad.closed? &&
				pool.resources[r_ok] == 1 && pool.resources[r_bad] == 1,
				{ok_usage: pool.resources[r_ok], bad_usage: pool.resources[r_bad]}.inspect)
			report.check("idle 已关闭但停机完成时点尚未到达",
				pool.closing? && !pool.closed? && shutdown[:completed] == false)

			# (b) The normal task finishes and returns `ok`.
			ok_gate.enqueue(:go)
			t_ok.wait
			r_ok.await_close
			report.check("正常任务的原任务实际结果是成功归还",
				ok[:outcome] == :returned && ok[:error].nil?, ok.inspect)
			report.check("成功归还的 ok 随后被关闭且 close 恰好一次",
				r_ok.close_count == 1 && close_log == [["idle", 1], ["ok", 1]], close_log.inspect)
			report.check("错误对象 bad 仍由错误任务持有、尚未关闭",
				r_bad.close_count == 0 && pool.resources[r_bad] == 1, pool.resources.inspect)

			# (c) The error task surfaces its business error and retires `bad`.
			bad_gate.enqueue(:go)
			t_bad.wait
			r_bad.await_close
			report.check("错误任务的原任务实际结果是 BusinessError",
				bad[:outcome] == [:business_error, "ShutdownAcceptance::BusinessError", "business failed on bad"],
				bad.inspect)
			report.check("业务错误后应退役的 bad 被关闭且底层 close 恰好一次",
				r_bad.close_count == 1 && r_bad.closed? &&
				close_log == [["idle", 1], ["ok", 1], ["bad", 1]], close_log.inspect)
			report.check("bad 退役后已从在册资源移除", !pool.resources.key?(r_bad))

			# Completion point: S returns only after the drain has emptied.
			s_task.wait
			report.check("等待停机完成的任务 S 正常结束且无异常",
				shutdown[:completed] == true && shutdown[:error].nil?, shutdown.inspect)
			report.check("可以宣布完成的时点：状态 closed 且在册资源为空",
				shutdown[:closed_after] == true && pool.closed? && pool.resources.empty?,
				{shutdown: shutdown, registered: pool.resources.size}.inspect)
			report.check("S 完成时记录的 close 审计与最终日志一致（三对象各一次）",
				shutdown[:closes_at_completion] == [["idle", 1], ["ok", 1], ["bad", 1]] &&
				close_log == shutdown[:closes_at_completion],
				{at_completion: shutdown[:closes_at_completion], now: close_log}.inspect)

			# Repeated shutdown triggers must be idempotent at the close layer.
			pool.close
			pool.close
			duplicate = Async { pool.close }
			duplicate.wait
			report.check("重复触发停机不重复关闭任何对象",
				close_log == [["idle", 1], ["ok", 1], ["bad", 1]] &&
				[r_idle, r_ok, r_bad].all? { |resource| resource.close_count == 1 },
				close_log.inspect)
			report.check("重复停机后池保持 closed", pool.closed?)

			# Response to a brand-new borrow after shutdown.
			post_probe = borrow_response(pool)
			report.check("停机后新借用的响应是 ClosedError（不再分配）",
				post_probe[0] == :rejected && post_probe[1] == "Async::Pool::ClosedError",
				post_probe.inspect)

			block_entered = false
			block_error = nil
			begin
				pool.acquire { block_entered = true }
			rescue => error
				block_error = error
			end
			report.check("停机后块形式借用同样被拒绝且业务块绝不执行",
				block_error.is_a?(Async::Pool::ClosedError) && block_entered == false,
				{block_entered: block_entered, error: block_error&.class&.name}.inspect)
			report.check("停机后的借用没有产生新的资源构造或 close",
				constructed.size == 3 && close_log.size == 3,
				{constructed: constructed.map(&:label), closes: close_log}.inspect)

			gardener_exited = false
			begin
				gardener&.wait
				gardener_exited = true
			rescue => error
				gardener_exited = false
			end
			report.check("池的 gardener 任务随停机退出", gardener_exited)

			puts
			puts "  AUDIT close-log: #{close_log.inspect}"
			puts "  AUDIT task-outcomes: ok=#{ok[:outcome].inspect} bad=#{bad[:outcome].inspect} waiter=#{w_outcome.inspect} shutdown=#{shutdown[:completed].inspect}"
			puts "  AUDIT borrow responses: closing=#{closing_probe.inspect} post-close=#{post_probe.inspect}"
		ensure
			pool&.close
			begin
				gardener&.wait
			rescue
				nil
			end
		end
	end

	# The uncaught business-error path through `acquire`'s block: the original
	# task result is the BusinessError, the resource is returned reusable and is
	# closed exactly once by the subsequent shutdown.
	def self.scenario_error_propagation(report)
		close_log = []
		resource = RecordingResource.new("error-path", close_log)
		construction = Async::Queue.new
		construction.enqueue(resource)
		pool = Async::Pool::Controller.new(-> { construction.dequeue(timeout: 20) }, limit: 1)

		captured = nil
		task = Async do
			pool.acquire do |acquired|
				raise BusinessError, "uncaught business failure"
			end
		rescue => error
			captured = error
		end
		task.wait

		report.check("跨停机/借用块的原任务实际结果是 BusinessError",
			captured.is_a?(BusinessError) && captured.message == "uncaught business failure",
			captured.inspect)
		report.check("业务错误经 acquire ensure 归还后资源使用数归零且尚未关闭",
			pool.resources[resource] == 0 && resource.close_count == 0 && !resource.closed?,
			{usage: pool.resources[resource], closes: resource.close_count}.inspect)

		pool.close
		resource.await_close
		report.check("停机关闭该资源且底层 close 恰好一次",
			resource.close_count == 1 && close_log == [["error-path", 1]], close_log.inspect)

		response = borrow_response(pool)
		report.check("该池停机后新借用同样被拒绝",
			response[0] == :rejected && response[1] == "Async::Pool::ClosedError", response.inspect)
	end

	def self.run
		report = Report.new

		begin
			Async do |root|
				root.with_timeout(120) do
					run_section(report, "A. 停机总演练：空闲关闭 / 在途归还 / 故障退役 / 取消等待者 / 完成时点 / 幂等 / 停机后借用") do
						scenario_shutdown_drill(report)
					end
					run_section(report, "B. 业务错误原样传播与错误资源收尾") do
						scenario_error_propagation(report)
					end
				end
			end
		rescue => error
			report.fatal(error)
		end

		report.summary
		exit(report.failed? ? 1 : 0)
	end
end

ShutdownAcceptance.run
