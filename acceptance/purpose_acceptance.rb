# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

# 本地验收：Async::Pool「健康探测」与「业务用途授权」分离契约。
#
# 契约要点（对应任务 FB-20261205-WORK-57272）：
#   1. 一次借用可以带可选用途 `purpose`（位置参数或 `purpose:` 关键字）。
#   2. 资源通过健康检查（`viable?` / `Controller#probe`）只代表存活；真正交给
#      请求前，池必须在已认领租约的交接边界再次核对本次用途
#      （`Resource#allow_purpose?(purpose)`）。
#   3. 用途被拒（`Async::Pool::PurposeDenied`）或借用任务被取消（`Async::Cancel`）
#      时，只回滚本次借用临时认领的那一份使用数，绝不撤销其他任务已经持有的租约。
#   4. 资源可被多个任务同时使用（multiplex）；健康检查时可用不保证交接时仍有额度，
#      额度以认领时的使用数为准，回滚后额度立即释放给等待者。
#   5. 契约同时覆盖「池内可直接复用」与「等待期间新建资源」两条路径；
#      不带用途的普通借用保持原有用法。
#   6. 探测入口（`Controller#probe` / 资源 `viable?`）是只读的：不增使用数、
#      不改可借集合、不触发用途授权、更没有业务调用能力。
#
# 本脚本用两个只记录动作的资源替身（RecordingResource R1/R2）和显式事件队列
# （Async::Queue）编排确定性时序，逐项核对实际业务调用、使用数与最后的可借对象。
#
# 运行（使用 .feedback 锁定的 Ruby 3.3 + async）：
#   sh .feedback/ruby-env.sh ruby -Ilib acceptance/purpose_acceptance.rb
# 或：
#   sh acceptance/run.sh
#
# 退出码：0 全部检查通过；1 存在失败或超时。

$stdout.sync = true

require "async"
require "async/queue"
require "async/pool"
require "async/pool/resource"

# 测试/验收专用：暴露内部有序可借集合，便于直接核对「最后的可借对象」。
class Async::Pool::Controller
	attr :available
end

module PurposeAcceptance
	# 极简断言报告：记录每条检查，失败不中断其余场景，最后汇总并决定退出码。
	class Report
		attr_reader :check_count, :failures

		def initialize
			@check_count = 0
			@failures = []
			@section = nil
			@fatal = nil
		end

		def section(title)
			@section = title
			puts
			puts "== #{title}"
		end

		# 记录一条验收断言。condition 为真记 PASS，否则记 FAIL。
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
			@fatal = error
			@failures << {section: "root", description: "验收脚本异常中断: #{error.class}: #{error.message}", detail: error.backtrace&.first(5)}
			puts "  FATAL #{error.class}: #{error.message}"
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
				puts "全部通过：探测无业务能力、用途交接核对、拒绝/取消的租约隔离、" \
				     "两条获取路径、多路额度与最终可借对象均有可判定证据。"
			end
		end
	end

	# 只记录动作的资源替身。所有副作用都落到事件日志，并用显式队列控制时序：
	#   auth_entered —— 用途钩子进入（租约已认领、健康检查已完成）；
	#   gate         —— 对 block_purpose 的用途核对在此等待，供取消事件介入；
	#   business_entered —— 真实业务方法 handle 被调用时记录业务标签。
	class RecordingResource < Async::Pool::Resource
		attr_reader :name, :events, :business_calls, :purpose_checks,
			:health_checks, :close_count, :auth_entered, :gate, :business_entered

		def initialize(name:, concurrency: 1, allowed_purposes: nil, block_purpose: nil)
			super(concurrency)
			@name = name
			@events = []
			@business_calls = []
			@purpose_checks = []
			@health_checks = 0
			@close_count = 0
			@allowed_purposes = allowed_purposes # nil 表示允许任意用途
			@block_purpose = block_purpose       # 该用途的授权核对停在 gate 上
			@auth_entered = Async::Queue.new
			@gate = Async::Queue.new
			@business_entered = Async::Queue.new
		end

		def inspect
			"#<RecordingResource #{@name} concurrency=#{concurrency}>"
		end

		# 健康探测入口：只记录健康检查，不做任何业务动作。
		def viable?
			@health_checks += 1
			@events << :health
			!@closed
		end

		# 业务用途授权：在交接边界被池调用；可被显式事件卡住以制造取消窗口。
		def allow_purpose?(purpose)
			@purpose_checks << purpose
			@events << [:authorize, purpose]
			@auth_entered.enqueue(purpose)

			if @block_purpose && purpose == @block_purpose
				@gate.dequeue(timeout: 20)
			end

			allowed = @allowed_purposes.nil? || @allowed_purposes.include?(purpose)
			@events << [:authorize_result, purpose, allowed]
			return allowed
		end

		# 唯一的业务能力：只有真正借到资源的请求在块内调用它。
		def handle(tag)
			@business_calls << tag
			@events << [:business, tag]
			@business_entered.enqueue(tag)
		end

		def close
			@close_count += 1
			@events << :close
			super
		end

		def event_kinds
			@events.map { |event| event.is_a?(Array) ? event.first : event }
		end
	end

	# 不实现用途钩子的旧式鸭子资源：用于证明可选用途不会破坏既有资源契约。
	class LegacyDuckResource
		attr_reader :concurrency, :close_count

		def initialize(concurrency = 1)
			@concurrency = concurrency
			@closed = false
			@close_count = 0
		end

		def viable?
			true
		end

		def reusable?
			!@closed
		end

		def close
			@closed = true
			@close_count += 1
		end
	end

	# 等待队列事件，带超时，避免任何时序问题导致脚本挂死。
	def await(queue, label, timeout: 20)
		item = queue.dequeue(timeout: timeout)
		raise "等待事件超时: #{label}" if item.nil?
		item
	end

	# 每个场景独立成段，异常被记录但不影响后续场景。
	def run_section(report, title)
		report.section(title)
		yield
	rescue => error
		report.fatal(error)
	end

	# 场景 A：探测入口本身没有业务能力。
	def scenario_probe(report)
		r1 = RecordingResource.new(name: "probe-R1", concurrency: 2)
		r2 = RecordingResource.new(name: "probe-R2", concurrency: 1)

		# 探测方角色：直接调用资源健康检查（后台健康检测的真实形态）。
		checks = [r1.viable?, r2.viable?]
		report.check("两个替身的健康探测都返回可用", checks == [true, true], checks.inspect)
		report.check("探测只记录 health 动作",
			r1.events == [:health] && r2.events == [:health],
			[r1.events, r2.events].inspect)
		report.check("探测不触发用途授权",
			r1.purpose_checks.empty? && r2.purpose_checks.empty?)
		report.check("探测不产生任何业务调用",
			r1.business_calls.empty? && r2.business_calls.empty?)

		# 池级只读探测入口：未登记资源返回 false，且不会因此创建资源或租约。
		pool = Async::Pool::Controller.new(-> { raise "constructor must not run for probe" })
		begin
			report.check("Controller#probe 对未登记资源返回 false", pool.probe(r1) == false)
			report.check("只读探测不创建池资源", pool.size == 0, pool.size.to_s)
		ensure
			pool.close
		end

		# 登记后再探测：只增加健康记录，使用数与可借集合不变。
		pool2 = Async::Pool::Controller.new(-> { r1 })
		borrowed = pool2.acquire
		pool2.release(borrowed)
		before_usage = pool2.resources[r1]
		before_available = pool2.available.to_a.dup
		health_before = r1.health_checks
		result = pool2.probe(r1)
		report.check("Controller#probe 对已登记资源返回健康状态", result == true)
		report.check("池级探测增加一次健康检查记录", r1.health_checks == health_before + 1)
		report.check("池级探测不改变使用数", pool2.resources[r1] == before_usage, pool2.resources[r1].inspect)
		report.check("池级探测不改变可借对象集合", pool2.available.to_a == before_available)
		report.check("池级探测不触发授权或业务",
			r1.purpose_checks.empty? && r1.business_calls.empty?)
		pool2.close
	end

	# 场景 B：主编排。两个替身 R1/R2 + 显式事件，完整对上
	# 「探测 → 健康完成后等待者被取消 → 另一个等待者获准 → 已持有任务正常退出 → 下一条普通借用」。
	def scenario_master(report)
		r1 = RecordingResource.new(
			name: "R1", concurrency: 1,
			allowed_purposes: [:report], block_purpose: :admin)
		r2 = RecordingResource.new(
			name: "R2", concurrency: 1,
			allowed_purposes: nil)

		# 创建顺序由显式队列控制：H 先创建 R2；种子借用再创建 R1。
		construction = Async::Queue.new
		construction.enqueue(r2, r1)
		pool = Async::Pool::Controller.new(-> { construction.dequeue }, limit: 2)

		holder_exit = Async::Queue.new
		w2_hold = Async::Queue.new

		holder_result = {}
		w1_outcome = nil
		w2_result = {}

		begin
			# --- 探测（在任何借用之前，对两个本地替身做健康探测） ---
			report.check("编排前探测 R1/R2 均健康", r1.viable? && r2.viable?)
			report.check("探测阶段无授权、无业务",
				r1.purpose_checks.empty? && r2.purpose_checks.empty? &&
				r1.business_calls.empty? && r2.business_calls.empty?)

			# --- H：已持有任务，最先启动，创建并长期持有 R2，直到显式事件放行 ---
			holder = Async do
				begin
					pool.acquire do |resource|
						holder_result[:resource] = resource
						resource.handle("holder-work")
						await(holder_exit, "holder-exit")
					end
					holder_result[:ok] = true
				rescue => error
					holder_result[:error] = error
				end
			end
			await(r2.business_entered, "holder-business")
			report.check("已持有任务 H 实际借到 R2 并执行业务 holder-work",
				holder_result[:resource].equal?(r2) && r2.business_calls == ["holder-work"],
				holder_result.inspect)
			report.check("H 是无用途借用：R2 未经过用途授权钩子", r2.purpose_checks.empty?)
			report.check("H 持有期间 R2 使用数为 1", pool.resources[r2] == 1, pool.resources[r2].inspect)
			report.check("R2 为单路资源，持有期间不在可借集合", pool.available.to_a.empty?)

			# --- 种子：创建 R1 并归还，使 R1 成为「池内可直接复用」对象 ---
			seed = pool.acquire
			report.check("种子借用创建的是 R1（复用路径准备）", seed.equal?(r1))
			pool.release(seed)
			report.check("种子归还后 R1 使用数为 0 且是唯一可借对象",
				pool.resources[r1] == 0 && pool.available.to_a == [r1],
				{usage: pool.resources[r1], available: pool.available.to_a.map(&:name)}.inspect)

			# --- W1：带用途 :admin 的借用，选中可复用 R1；健康检查完成后在用途门等待取消 ---
			w1 = Async do
				begin
					pool.acquire(purpose: :admin) do |resource|
						resource.handle("w1-business")
					end
					w1_outcome = :acquired
				rescue Async::Cancel
					w1_outcome = :cancelled
				rescue Async::Pool::PurposeDenied => error
					w1_outcome = [:denied, error.class]
				rescue => error
					w1_outcome = [:error, error.class, error.message]
				end
			end

			entered_purpose = await(r1.auth_entered, "w1-auth-entered")
			report.check("W1 在交接边界核对的用途是 :admin", entered_purpose == :admin, entered_purpose.inspect)
			report.check("健康检查先于用途门完成（R1 复用选择再次记录 health）", r1.health_checks >= 2, r1.health_checks.to_s)
			report.check("W1 已认领临时租约：R1 使用数为 1", pool.resources[r1] == 1, pool.resources[r1].inspect)
			report.check("单路 R1 被 W1 占满后移出可借集合", pool.available.to_a.empty?)
			report.check("W1 在授权完成前没有业务调用", r1.business_calls.empty?)

			# --- W2：另一个等待者，用途 :report（R1 允许）；池满且 R1 被临时占用，进入等待 ---
			w2 = Async do
				begin
					pool.acquire(purpose: :report) do |resource|
						w2_result[:resource] = resource
						resource.handle("w2-report")
						await(w2_hold, "w2-hold")
					end
					w2_result[:ok] = true
				rescue => error
					w2_result[:error] = error
				end
			end
			sleep(0.1) # 让 W2 落到池条件等待上；后续关键同步均由事件驱动

			report.check("取消发生前 W2 仍是等待者（未拿到资源）",
				w2_result[:resource].nil? && w2_result[:error].nil?, w2_result.inspect)
			report.check("此时池内已有两个资源且达到 limit=2", pool.size == 2, pool.size.to_s)
			report.check("W1 与 H 的租约并存：R1=1、R2=1",
				pool.resources[r1] == 1 && pool.resources[r2] == 1, pool.resources.inspect)

			# --- 显式事件：取消健康检查完成后卡在用途门的 W1 ---
			w1.cancel
			w1.wait
			report.check("W1 以取消结束", w1_outcome == :cancelled, w1_outcome.inspect)
			report.check("W1 取消后其业务块从未执行", r1.business_calls.empty?)
			report.check("W1 的 :admin 授权未留下通过结果",
				!r1.events.any? { |event| event.is_a?(Array) && event[0] == :authorize_result && event[1] == :admin })

			# --- W2 被回滚广播唤醒并获准，落到同一个 R1 ---
			w2_tag = await(r1.business_entered, "w2-business")
			report.check("另一个等待者 W2 获准并在 R1 上执行 w2-report", w2_tag == "w2-report", w2_tag.inspect)
			report.check("W2 拿到的正是 W1 回滚后重新可借的 R1", w2_result[:resource].equal?(r1), w2_result.inspect)
			report.check("W2 的 :report 用途核对通过",
				r1.events.any? { |event| event == [:authorize_result, :report, true] }, r1.events.inspect)
			report.check("W2 持有期间 R1 使用数为 1（只剩 W2 的租约）", pool.resources[r1] == 1, pool.resources[r1].inspect)
			report.check("R1 实际业务调用只有 w2-report（W1 无业务）",
				r1.business_calls == ["w2-report"], r1.business_calls.inspect)

			# --- 已持有任务 H 正常退出：显式放行 ---
			holder_exit.enqueue(:done)
			holder.wait
			report.check("H 正常退出且无异常", holder_result[:ok] == true && holder_result[:error].nil?, holder_result.inspect)
			report.check("H 退出后 R2 使用数归零", pool.resources[r2] == 0, pool.resources[r2].inspect)
			report.check("R2 未被关闭，仍可复用", r2.close_count == 0 && !r2.closed?, r2.close_count.to_s)
			report.check("H 的租约释放后 R2 回到可借集合", pool.available.to_a.include?(r2), pool.available.to_a.map(&:name).inspect)
			report.check("W1 的取消始终没有影响 H 的业务记录", r2.business_calls == ["holder-work"], r2.business_calls.inspect)

			# --- W2 正常退出 ---
			w2_hold.enqueue(:done)
			w2.wait
			report.check("W2 正常退出且无异常", w2_result[:ok] == true && w2_result[:error].nil?, w2_result.inspect)
			report.check("W2 退出后 R1 使用数归零", pool.resources[r1] == 0, pool.resources[r1].inspect)

			# --- 下一条普通（无用途）借用：应拿到 H 刚归还、插入顺序在先的 R2 ---
			next_resource = nil
			pool.acquire do |resource|
				next_resource = resource
				resource.handle("next-normal")
			end
			report.check("下一条普通借用拿到 R2（H 正常退出后归还的对象）",
				next_resource.equal?(r2), next_resource.inspect)
			report.check("普通无用途借用不触发用途授权", r2.purpose_checks.empty?, r2.purpose_checks.inspect)
			report.check("R2 实际业务调用序列一一对上：holder-work → next-normal",
				r2.business_calls == ["holder-work", "next-normal"], r2.business_calls.inspect)

			# --- 最终对账：使用数与最后的可借对象 ---
			report.check("最终池中仍有两个资源", pool.size == 2, pool.size.to_s)
			report.check("最终所有使用数归零",
				pool.resources[r1] == 0 && pool.resources[r2] == 0, pool.resources.inspect)
			final_available = pool.available.to_a
			report.check("最后的可借对象顺序为 [R1, R2]（R2 被最后一条借用取走后重插末尾）",
				final_available == [r1, r2], final_available.map(&:name).inspect)
			report.check("两个替身全程未被关闭", r1.close_count == 0 && r2.close_count == 0)
			report.check("总业务调用对账：R1 仅 w2-report；R2 为 holder-work/next-normal",
				r1.business_calls == ["w2-report"] && r2.business_calls == ["holder-work", "next-normal"],
				{ r1: r1.business_calls, r2: r2.business_calls }.inspect)
		ensure
			pool&.close
		end
	end

	# 场景 C：用途契约在「等待期间新建资源」路径上同样成立（获准 / 被拒回滚 / 取消回滚）。
	def scenario_create_path(report)
		# C1：构造函数在显式事件上阻塞，证明借用发生在资源新建等待期间；新建资源通过用途门。
		created = Async::Queue.new
		create_release = Async::Queue.new
		new_resource = RecordingResource.new(name: "new-R", concurrency: 1, allowed_purposes: [:report])
		pool_c1 = Async::Pool::Controller.new(lambda do
			created.enqueue(:creating)
			create_release.dequeue(timeout: 20)
			new_resource
		end)
		hold = Async::Queue.new
		task_c1 = Async do
			pool_c1.acquire(purpose: :report) do |resource|
				resource.handle("new-path-business")
				await(hold, "c1-hold")
			end
		end
		await(created, "constructor-entered")
		report.check("构造开始但尚未返回时池大小为 0（资源未登记）", pool_c1.size == 0, pool_c1.size.to_s)
		create_release.enqueue(:go)
		tag = await(new_resource.business_entered, "c1-business")
		report.check("新建路径上获准的用途借用实际调用新资源业务", tag == "new-path-business", tag.inspect)
		report.check("新资源登记后使用数为 1", pool_c1.resources[new_resource] == 1)
		hold.enqueue(:done)
		task_c1.wait
		report.check("新建路径借用结束后使用数归零且新资源可复用",
			pool_c1.resources[new_resource] == 0 && pool_c1.available.to_a == [new_resource])
		pool_c1.close

		# C2：新建资源用途被拒：PurposeDenied + 临时租约精确回滚 + 资源保留 + 后续普通借用成功。
		deny_resource = RecordingResource.new(name: "deny-R", concurrency: 1, allowed_purposes: [])
		pool_c2 = Async::Pool::Controller.new(-> { deny_resource })
		denied = nil
		begin
			pool_c2.acquire(purpose: :admin) { |resource| resource.handle("must-not-run") }
			report.check("新建路径用途被拒时抛出 PurposeDenied", false, "未抛出")
		rescue Async::Pool::PurposeDenied => error
			denied = error
			report.check("新建路径用途被拒时抛出 PurposeDenied 且携带资源与用途",
				error.resource.equal?(deny_resource) && error.purpose == :admin,
				"#{error.resource.inspect} #{error.purpose.inspect}")
		rescue => error
			report.check("新建路径用途被拒时抛出 PurposeDenied", false, "#{error.class}: #{error.message}")
		end
		report.check("被拒借用的业务块从未执行", deny_resource.business_calls.empty?)
		report.check("被拒后新资源使用数回滚为 0", pool_c2.resources[deny_resource] == 0, pool_c2.resources.inspect)
		report.check("被拒后资源未被退役/关闭，仍在可借集合",
			pool_c2.available.to_a == [deny_resource] && deny_resource.close_count == 0,
			pool_c2.available.to_a.map(&:name).inspect)
		next_resource = nil
		pool_c2.acquire { |resource| next_resource = resource; resource.handle("after-deny") }
		report.check("被拒资源随后可被普通无用途借用正常使用",
			next_resource.equal?(deny_resource) && deny_resource.business_calls == ["after-deny"],
			deny_resource.business_calls.inspect)
		report.check("后续借用结束后计数归零", pool_c2.resources[deny_resource] == 0)
		pool_c2.close

		# C3：新建路径上在用途门被取消：精确回滚，且随后普通借用成功。
		cancel_resource = RecordingResource.new(
			name: "cancel-new-R", concurrency: 1, allowed_purposes: [:admin], block_purpose: :admin)
		pool_c3 = Async::Pool::Controller.new(-> { cancel_resource })
		outcome = nil
		task_c3 = Async do
			begin
				pool_c3.acquire(purpose: :admin) { |resource| resource.handle("c3-business") }
				outcome = :acquired
			rescue Async::Cancel
				outcome = :cancelled
			rescue => error
				outcome = [:error, error.class]
			end
		end
		await(cancel_resource.auth_entered, "c3-auth")
		report.check("C3 取消前新资源已有临时租约（使用数 1）", pool_c3.resources[cancel_resource] == 1)
		task_c3.cancel
		task_c3.wait
		report.check("新建路径用途门取消以 cancelled 结束", outcome == :cancelled, outcome.inspect)
		report.check("C3 取消后使用数精确回滚为 0", pool_c3.resources[cancel_resource] == 0, pool_c3.resources.inspect)
		report.check("C3 取消后资源重新可借且未关闭",
			pool_c3.available.to_a == [cancel_resource] && cancel_resource.close_count == 0)
		report.check("C3 取消的借用没有业务调用", cancel_resource.business_calls.empty?)
		pool_c3.acquire { |resource| resource.handle("c3-after-cancel") }
		report.check("C3 回滚后同对象可完成下一条普通借用",
			cancel_resource.business_calls == ["c3-after-cancel"], cancel_resource.business_calls.inspect)
		pool_c3.close
	end

	# 场景 D：多路复用资源的额度语义——并发使用数不超过 concurrency，
	# 额度满时后来者等待，持有者正常释放后等待者获准。
	def scenario_multiplex(report)
		mux = RecordingResource.new(name: "mux-R", concurrency: 2, allowed_purposes: [:report])
		pool = Async::Pool::Controller.new(-> { mux }, limit: 1)
		holds = Array.new(3) { Async::Queue.new }
		results = []

		begin
		tasks = 3.times.map do |index|
			Async do
				pool.acquire(purpose: :report) do |resource|
					results << {index: index, resource: resource}
					resource.handle("m-#{index}")
					await(holds[index], "mux-hold-#{index}")
				end
			end
		end

		tag0 = await(mux.business_entered, "mux-business-0")
		tag1 = await(mux.business_entered, "mux-business-1")
		report.check("前两个任务同时借到同一个多路复用替身",
			[tag0, tag1].sort == ["m-0", "m-1"] && results.size == 2 && results.all? { |result| result[:resource].equal?(mux) },
			{tags: [tag0, tag1], results: results.map { |result| result[:index] }}.inspect)
		report.check("两路占用后使用数等于 concurrency=2", pool.resources[mux] == 2, pool.resources[mux].inspect)
		report.check("额度满后多路资源移出可借集合", pool.available.to_a.empty?)

		# 第三个任务：额度满 + 池 limit=1（不能新建第二个资源）→ 进入等待。
		sleep(0.1)
		report.check("第三个任务在持有者释放前尚未拿到资源", results.size == 2, results.size.to_s)
		report.check("等待期间使用数仍为 2（检查时可用不保证交接时还有额度）", pool.resources[mux] == 2)

		# 持有者 0 正常退出释放一个额度 → 第三个等待者被唤醒并获准。
		# 释放广播后等待者会立即重新认领，因此先同步到 W3 的业务事件，
		# 再核对稳定额度（剩余持有者 1 路 + 新获准等待者 1 路 = concurrency）。
		holds[0].enqueue(:done)
		tasks[0].wait
		tag2 = await(mux.business_entered, "mux-business-2")
		report.check("释放额度后等待的第三个任务获准并执行业务 m-2", tag2 == "m-2", tag2.inspect)
		report.check("第三个任务也落在同一个多路复用替身", results.size == 3 && results.last[:resource].equal?(mux), results.inspect)
		report.check("交接后使用数稳定在 concurrency=2（原持有者 + 新获准等待者），从未超限",
			pool.resources[mux] == 2, pool.resources[mux].inspect)
		report.check("退出的持有者任务已正常完成", tasks[0].status == :completed, tasks[0].status.inspect)

		holds[1].enqueue(:done)
		holds[2].enqueue(:done)
		tasks[1].wait
		tasks[2].wait
		report.check("全部退出后使用数归零", pool.resources[mux] == 0, pool.resources[mux].inspect)
		report.check("全部退出后多路资源回到可借集合", pool.available.to_a == [mux])
		report.check("业务调用序列覆盖三个任务", mux.business_calls.sort == ["m-0", "m-1", "m-2"], mux.business_calls.inspect)
		ensure
			pool.close
		end
	end

	# 场景 E：普通无用途请求与既有资源契约的向后兼容。
	def scenario_compatibility(report)
		# 内置 Resource 基类（现在带默认 allow_purpose? 放行）。
		stock = Async::Pool::Resource.new(2)
		pool = Async::Pool::Controller.new(-> { stock })

		resource = pool.acquire
		report.check("无块非阻塞借用返回资源", resource.equal?(stock))
		pool.release(resource)
		report.check("非阻塞借还后使用数归零", pool.resources[stock] == 0)

		pool.acquire do |got|
			report.check("无用途块借用行为不变", got.equal?(stock))
		end

		pool.acquire(purpose: :any_purpose) do |got|
			report.check("内置 Resource 默认授权任意用途", got.equal?(stock) && stock.allow_purpose?(:any_purpose) == true)
		end

		# 位置参数与关键字两种用途传参等价。
		pool.acquire(:positional) { |got| report.check("位置参数用途可用", got.equal?(stock)) }
		pool.acquire(purpose: :keyword) { |got| report.check("关键字用途可用", got.equal?(stock)) }
		pool.close

		# 没有 allow_purpose? 钩子的旧式鸭子资源：带用途也不应被阻断。
		legacy = LegacyDuckResource.new(1)
		pool2 = Async::Pool::Controller.new(-> { legacy })
		pool2.acquire(purpose: :legacy_use) do |got|
			report.check("无用途钩子的旧式鸭子资源在带用途时照常借出", got.equal?(legacy))
		end
		report.check("旧式资源块结束后关闭次数为 0（由池 close 统一回收）", legacy.close_count == 0)
		pool2.close
		report.check("池关闭回收旧式资源", legacy.close_count == 1)
	end

	# 场景 F：一次被拒的借用不能撤销其他任务已经持有的租约（拒绝路径的隔离证明）。
	def scenario_rejection_isolation(report)
		keeper = RecordingResource.new(name: "keeper-R", concurrency: 1)
		rejected = RecordingResource.new(name: "rejected-R", concurrency: 1, allowed_purposes: [])
		construction = Async::Queue.new
		construction.enqueue(keeper, rejected)
		pool = Async::Pool::Controller.new(-> { construction.dequeue }, limit: 2)
		keep_exit = Async::Queue.new
		keeper_result = {}

		keeper_task = Async do
			pool.acquire do |resource|
				keeper_result[:resource] = resource
				resource.handle("keep-work")
				await(keep_exit, "keep-exit")
			end
		end
		await(keeper.business_entered, "keeper-business")
		report.check("对照任务已持有 keeper-R 的租约",
			keeper_result[:resource].equal?(keeper) && pool.resources[keeper] == 1)

		# 被拒借用：池在 keeper 之外新建 rejected-R，用途核对拒绝。
		error = nil
		begin
			pool.acquire(purpose: :admin) { |resource| resource.handle("rejected-business") }
		rescue Async::Pool::PurposeDenied => caught
			error = caught
		end
		report.check("被拒借用抛出 PurposeDenied", error.is_a?(Async::Pool::PurposeDenied))
		report.check("被拒的是新建的 rejected-R 且用途为 :admin",
			error&.resource.equal?(rejected) && error&.purpose == :admin)
		report.check("被拒借用无业务调用", rejected.business_calls.empty?)

		# 核心隔离断言：其他任务持有的租约原样保留。
		report.check("被拒后 keeper-R 使用数仍为 1（他人租约未被撤销）",
			pool.resources[keeper] == 1, pool.resources.inspect)
		report.check("keeper-R 业务记录仍只有 keep-work", keeper.business_calls == ["keep-work"])
		report.check("被拒资源自身临时租约已回滚为 0", pool.resources[rejected] == 0, pool.resources.inspect)
		report.check("被拒资源留在可借集合且未关闭",
			pool.available.to_a == [rejected] && rejected.close_count == 0)

		# 持有者正常退出；随后普通借用落到被拒资源并成功。
		keep_exit.enqueue(:done)
		keeper_task.wait
		report.check("对照任务正常退出", pool.resources[keeper] == 0)

		next_resource = nil
		pool.acquire do |resource|
			next_resource = resource
			resource.handle("recovered-normal")
		end
		report.check("被拒资源恢复后可承接下一条普通借用",
			next_resource.equal?(rejected) && rejected.business_calls == ["recovered-normal"],
			rejected.business_calls.inspect)
		report.check("最终计数全部归零", pool.resources[keeper] == 0 && pool.resources[rejected] == 0)
		pool.close
	end

	module_function :await, :run_section, :scenario_probe, :scenario_master,
		:scenario_create_path, :scenario_multiplex, :scenario_compatibility,
		:scenario_rejection_isolation

	def self.run
		report = Report.new

		Async do |root|
			root.with_timeout(120) do
				run_section(report, "A. 探测入口只读、无业务能力") { scenario_probe(report) }
				run_section(report, "B. 主编排：取消等待者 / 另一等待者获准 / 持有者退出 / 下一条普通借用") { scenario_master(report) }
				run_section(report, "C. 等待期间新建资源路径的用途核对与回滚") { scenario_create_path(report) }
				run_section(report, "D. 多路复用额度与等待者放行") { scenario_multiplex(report) }
				run_section(report, "E. 普通无用途请求与既有资源契约兼容") { scenario_compatibility(report) }
				run_section(report, "F. 被拒借用不撤销其他任务的租约") { scenario_rejection_isolation(report) }
			end
		rescue => error
			report.fatal(error)
		end

		report.summary
		exit(report.failed? ? 1 : 0)
	end
end

PurposeAcceptance.run
