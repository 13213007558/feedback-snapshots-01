# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

# 本地验收：Protocol::Rack 两种 IO 交接契约。
#
# 背景（Rack 3.2 SPEC "Hijacking"）：
#   1. Full Hijack —— env["rack.hijack"] 是可调用对象，调用后必须返回一个真实 IO，
#      应用在响应头写出之前接管整条 HTTP/1 连接，服务器忽略应用返回的响应，
#      且“由应用负责关闭被接管的流”。
#      本仓库由 Protocol::Rack::Adapter::Generic#unwrap_request 在请求对象
#      声明 hijack? 时安装：env["rack.hijack"] = proc { request.hijack!.io }。
#   2. 服务器发送响应 —— 应用返回普通 [status, headers, body]，适配器把 body 包装为
#      Protocol::HTTP::Body（Enumerable / Streaming），由协议服务器驱动发送；
#      应用拿不到底层连接 IO。响应头 rack.hijack（Partial Hijack）在本适配器中
#      同样走 Body::Streaming 流式契约。
#
# 本脚本用两个内存端点（UNIXSocket.pair，内核内存中的真实 IO，不监听任何 TCP 端口）
# 分别给出“获准接管”与“仍由服务器发送响应”的例子，并在接管中安排普通错误，
# 核对应用实际取得的对象、发出的内容与关闭计数。
#
# 运行（使用 .feedback 锁定的 Ruby 3.3 + 依赖）：
#   sh .feedback/ruby-env.sh ruby -Ilib acceptance/hijack_acceptance.rb
# 也可用：
#   sh acceptance/run.sh
#
# 退出码：0 全部断言通过；1 存在失败项。

require "socket"

require "rack"
require "protocol/rack"
require "protocol/rack/adapter/rack2"
require "protocol/rack/adapter/rack31"

module Protocol
	module Rack
		module Acceptance
			# 极简断言报告：记录每条检查，失败不中断其余场景，最后汇总并决定退出码。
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

				# 记录一条验收断言。condition 为真返回 true，否则记录失败并返回 false。
				def check(description, condition, detail = nil)
					@check_count += 1
					if condition
						puts "  PASS  #{description}"
					else
						@failures << {section: @section, description: description, detail: detail}
						puts "  FAIL  #{description}#{detail ? "  [#{detail}]" : ""}"
					end
					condition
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
						puts "全部通过：应用所见能力、实际接到的流、关闭责任归属均有可判定证据。"
					end
				end
			end

			# 一对内存端点：server_io 是适配器/接管回调交出的服务端流（真实 UNIXSocket，
			# 即 Rack Full Hijack 要求的 IO 实例），peer_io 扮演远端客户端。
			# server_io 的 #close 被单例包装以统计关闭次数与调用栈，且不改变对象身份。
			class MemoryTransport
				attr_reader :server_io, :peer_io, :close_events

				def initialize
					@server_io, @peer_io = UNIXSocket.pair(:STREAM)
					@close_events = []
					instrument_close(@server_io)
				end

				def server_close_count
					@close_events.size
				end

				# 由“传输/服务器 owner”在错误响应之后做连接兜底拆除。
				def close_server_side
					@server_io.close unless @server_io.closed?
				end

				# 读到 EOF 或超时；wait_for_eof=true 时对端关闭才算正常结束。
				def peer_read_all(timeout = 5)
					read_peer(timeout: timeout, wait_for_eof: true)
				end

				# 只排空当前已缓冲的数据（用于对端保持打开的泄漏反面控制）。
				def peer_drain(timeout = 0.4)
					read_peer(timeout: timeout, wait_for_eof: false)
				end

				private

				def instrument_close(io)
					events = @close_events
					io.singleton_class.class_eval do
						alias_method :acceptance_original_close, :close
						define_method(:close) do |*args, &block|
							events << caller_locations(1, 8).map { |location|
								"#{location.path}:#{location.lineno}:#{location.label}"
							}
							acceptance_original_close(*args, &block)
						end
					end
				end

				def read_peer(timeout:, wait_for_eof:)
					chunks = +""
					loop do
						readable = IO.select([@peer_io], nil, nil, timeout)
						unless readable
							raise "等待内存对端数据/EOF 超时（#{timeout}s）" if wait_for_eof
							break
						end

						begin
							chunk = @peer_io.read_nonblock(4096)
						rescue EOFError
							break
						rescue IO::WaitReadable, Errno::EAGAIN, Errno::EWOULDBLOCK
							next
						end

						break if chunk.nil? || chunk.empty?
						chunks << chunk
					end
					chunks
				end
			end

			# 模拟宿主服务器（生产中是 async-http 等）提供的、可劫持的 Protocol::HTTP::Request。
			# approved 即“运维批准该长连接组件接管”的闸门：决定 request.hijack? 是否为真，
			# 进而决定适配器是否在 env 中安装 rack.hijack。
			class MemoryHijackRequest < ::Protocol::HTTP::Request
				attr_reader :transport

				def initialize(transport:, approved: true, hijack_failure: nil,
					method: "GET", path: "/long-connection", protocol: "long-conn/1")
					@transport = transport
					@approved = approved
					@hijack_failure = hijack_failure

					headers = ::Protocol::HTTP::Headers.new
					headers.add("upgrade", protocol) if protocol

					super(
						"http", "memory-endpoint.local", method, path, "HTTP/1.1",
						headers, ::Protocol::HTTP::Body::Buffered.new([]), protocol
					)
				end

				# 适配器 Generic#unwrap_request 的批准条件：request.respond_to?(:hijack?) && request.hijack?
				def hijack?
					@approved
				end

				# 适配器安装的回调体为 proc { request.hijack!.io }。
				def hijack!
					if @hijack_failure
						raise @hijack_failure if @hijack_failure.is_a?(::Exception)
						raise ::StandardError, @hijack_failure.to_s
					end

					HijackHandle.new(@transport.server_io)
				end
			end

			# request.hijack! 的返回句柄；.io 是真正交给应用的底层流。
			class HijackHandle
				def initialize(io)
					@io = io
				end

				attr_reader :io
			end

			# 普通 Rack 可枚举 body：each 产出分块，close 计数模拟 Rack::BodyProxy 清理。
			class CountingEnumerableBody
				attr_reader :close_count, :each_count

				def initialize(chunks)
					@chunks = chunks
					@close_count = 0
					@each_count = 0
				end

				def each
					@each_count += 1
					@chunks.each { |chunk| yield chunk }
				end

				def close
					@close_count += 1
				end
			end

			# Rack 可调用流式 body / rack.hijack 响应头回调：接收服务器给的 stream，
			# 写出内容并按 Streamable 契约关闭；close 计数模拟 body 代理的清理钩子。
			class CountingStreamBody
				attr_reader :close_count, :received_stream, :written_bytes

				def initialize(payload)
					@payload = payload
					@close_count = 0
					@received_stream = nil
					@written_bytes = 0
				end

				def call(stream)
					@received_stream = stream
					@written_bytes += stream.write(@payload)
					stream.close
				end

				def close
					@close_count += 1
				end
			end

			# 验收场景集合。每个场景独立端点、独立断言；单场景异常被捕获并记为失败，
			# 保证一次运行覆盖全部契约证据。
			module Scenarios
				module_function

				def run_all(adapter_class, label, report)
					report.section("适配器矩阵：#{label}")

					scenarios = [
						[:not_approved_server_sends, -> { scenario_not_approved(report, adapter_class) }],
						[:streaming_server_response, -> { scenario_streaming_server_response(report, adapter_class) }],
						[:full_hijack_approved, -> { scenario_full_hijack_success(report, adapter_class) }],
						[:hijack_callback_failure, -> { scenario_callback_failure(report, adapter_class) }],
						[:error_during_takeover_app_closes, -> { scenario_error_during_takeover(report, adapter_class, leak: false) }],
						[:error_during_takeover_app_leaks, -> { scenario_error_during_takeover(report, adapter_class, leak: true) }],
					]

					scenarios.each do |name, scenario|
						begin
							scenario.call
						rescue => error
							report.check(
								"场景 #{name} 正常完成（无未处理异常）", false,
								"#{error.class}: #{error.message}\n#{error.backtrace.first(6).join("\n")}"
							)
						end
					end
				end

				# 端点②（能力未批准 / 普通请求）：适配器不得安装 rack.hijack，
				# 应用返回普通可枚举 body，由适配器/服务器驱动发送并负责 body 关闭。
				def scenario_not_approved(report, adapter_class)
					report.section("端点② 未获准接管：仍由服务器发送响应（enumerable body）")

					transport = MemoryTransport.new
					env_snapshot = nil
					body = CountingEnumerableBody.new(["server-sent ", "payload-", "001"])

					app = lambda do |env|
						env_snapshot = {
							hijack_key: env.key?("rack.hijack"),
							hijack_q: env["rack.hijack?"],
							has_rack_input: env.key?("rack.input"),
						}
						[200, {"content-type" => "text/plain", "x-acceptance-endpoint" => "server-sent"}, body]
					end

					adapter = adapter_class.new(app)
					request = MemoryHijackRequest.new(transport: transport, approved: false, path: "/server-sent")
					response = adapter.call(request)

					report.check("适配器返回 200 响应", response&.status == 200, response&.status.inspect)
					report.check("应用见到的 env 中不存在 rack.hijack 全接管回调", env_snapshot&.fetch(:hijack_key) == false, env_snapshot.inspect)
					report.check("env['rack.hijack?'] 不为真（批准闸门关闭）", !env_snapshot.nil? && !env_snapshot[:hijack_q], env_snapshot&.fetch(:hijack_q).inspect)
					if adapter_class == ::Protocol::Rack::Adapter::Rack2
						# Rack2 的 make_environment 始终设置 RACK_INPUT。
						report.check("Rack2/Generic 环境始终提供 rack.input", env_snapshot&.fetch(:has_rack_input) == true, env_snapshot.inspect)
					else
						# Rack31 对空请求体先 close 再省略 rack.input（lib/protocol/rack/adapter/rack31.rb 的显式差异）。
						report.check("Rack31 对空请求体关闭并省略 rack.input（两种适配器的环境契约差异）",
							env_snapshot&.fetch(:has_rack_input) == false, env_snapshot.inspect)
					end
					report.check("响应 content-type 透传", response.headers["content-type"].to_s.include?("text/plain"), response.headers["content-type"].inspect)

					# 对照：完全没有 hijack 方法的标准 Protocol::HTTP::Request，respond_to? 守卫也不应安装回调。
					plain_env = nil
					probe = ->(env) { plain_env = env; [200, {}, ["ok"]] }
					plain_request = ::Protocol::HTTP::Request.new(
						"http", "plain.local", "GET", "/plain", "HTTP/1.1",
						::Protocol::HTTP::Headers.new, ::Protocol::HTTP::Body::Buffered.new([])
					)
					adapter_class.new(probe).call(plain_request)
					report.check("无 hijack 能力的请求同样不安装 rack.hijack", plain_env&.key?("rack.hijack") == false, plain_env&.keys.inspect)

					# 模拟协议服务器泵：枚举适配器 body，把载荷写入内存端点服务端流。
					sent = +""
					response.body.each do |chunk|
						sent << chunk
						transport.server_io.write(chunk)
					end
					transport.close_server_side
					received = transport.peer_read_all

					report.check("适配器把 Rack body 包装为 Protocol::HTTP body", response.body.is_a?(::Protocol::HTTP::Body::Readable), response.body.class.name)
					report.check("服务器实际发出的内容与 Rack 分块拼接一致", sent == "server-sent payload-001", sent.inspect)
					report.check("内存对端实际接到相同内容", received == "server-sent payload-001", received.inspect)
					report.check("应用 body#close 由适配器枚举收尾触发且恰好一次", body.close_count == 1, "close_count=#{body.close_count}")
					response.body.close
					report.check("适配器重复关闭幂等，不二次调用应用 body#close", body.close_count == 1, "close_count=#{body.close_count}")
					report.check("连接服务端侧由服务器泵拆除并关闭恰好一次", transport.server_close_count == 1, "close_count=#{transport.server_close_count}")
				end

				# 端点② 的流式形态：可调用 body 与响应头 rack.hijack（Partial Hijack）
				# 都被适配器包装为 Body::Streaming，由服务器以 call(stream) 驱动。
				def scenario_streaming_server_response(report, adapter_class)
					report.section("端点② 流式发送：callable body 与响应头 rack.hijack")

					[
						[:callable_body, "Rack 可调用流式 body", :body],
						[:hijack_header, "响应头 rack.hijack（Partial Hijack）", :header],
					].each do |mode, label, placement|
						transport = MemoryTransport.new
						callback = CountingStreamBody.new("stream-server-payload\n")

						app = if placement == :header
							lambda { |_env| [200, {"rack.hijack" => callback}, []] }
						else
							lambda { |_env| [200, {"content-type" => "text/event-stream"}, callback] }
						end

						request = MemoryHijackRequest.new(transport: transport, approved: false, path: "/stream")
						response = adapter_class.new(app).call(request)

						report.check("[#{label}] 交接回调被包装为 Protocol::Rack::Body::Streaming",
							response.body.is_a?(::Protocol::Rack::Body::Streaming), response.body.class.name)

						# 模拟协议服务器把输出流传给 streamable body（所有权按 Streamable 契约转入回调）。
						response.body.call(transport.server_io)
						received = transport.peer_read_all

						report.check("[#{label}] 应用回调实际拿到的就是端点服务端流对象",
							callback.received_stream.equal?(transport.server_io), callback.received_stream.class.name)
						report.check("[#{label}] 对端接到回调写出的内容",
							received == "stream-server-payload\n", received.inspect)
						report.check("[#{label}] 回调按契约关闭所持流且恰好一次",
							transport.server_close_count == 1, "close_count=#{transport.server_close_count}")

						response.body.close
						report.check("[#{label}] 适配器收尾调用包装对象 close 恰好一次",
							callback.close_count == 1, "callback close_count=#{callback.close_count}")
						response.body.close
						report.check("[#{label}] 重复关闭不重复触发包装对象清理",
							callback.close_count == 1, "callback close_count=#{callback.close_count}")
					end
				end

				# 端点①（获准接管）：真实调用 env["rack.hijack"]，核对返回对象身份、
				# 对端字节与关闭归属；适配器的响应收尾不得触碰被接管的 IO。
				def scenario_full_hijack_success(report, adapter_class)
					report.section("端点① 获准接管：env['rack.hijack'] 交出真实 IO，应用负责关闭")

					transport = MemoryTransport.new
					state = {seen_io: nil, events: []}

					app = lambda do |env|
						state[:events] << [:hijack_q, env["rack.hijack?"]]
						callback = env["rack.hijack"]
						state[:events] << [:callback_present, callback.respond_to?(:call)]

						# 关键：不是断言 env 里有方法，而是真正调用并检查返回对象。
						io = callback.call
						state[:seen_io] = io
						state[:events] << [:io_is_io, io.is_a?(::IO)]

						io.write("HIJACK-HANDSHAKE\nlong-conn-ready\n")
						state[:events] << [:app_closing]
						io.close
						state[:events] << [:app_closed]

						# Full Hijack 后服务器应忽略该响应元组；适配器边界仍返回一个 200 空响应。
						[200, {}, []]
					end

					request = MemoryHijackRequest.new(transport: transport, approved: true, path: "/long-connection")
					response = adapter_class.new(app).call(request)

					report.check("应用见到 env['rack.hijack?'] == true（批准能力生效）",
						state[:events].any? { |event| event[0] == :hijack_q && event[1] == true }, state[:events].inspect)
					report.check("应用见到 env['rack.hijack'] 且 respond_to?(:call)",
						state[:events].any? { |event| event[0] == :callback_present && event[1] == true })
					io = state[:seen_io]
					report.check("接管回调实际返回真实 IO 实例（满足 Rack Full Hijack 契约）",
						io.is_a?(::IO), io.class&.name)
					report.check("应用取得的对象与内存端点服务端流是同一个对象",
						io.equal?(transport.server_io),
						"app=#{io&.object_id} endpoint=#{transport.server_io.object_id}")

					received = transport.peer_read_all
					report.check("远端对端实际接到接管组件写出的全部内容",
						received == "HIJACK-HANDSHAKE\nlong-conn-ready\n", received.inspect)

					report.check("被接管流关闭计数恰好为 1", transport.server_close_count == 1,
						"close_count=#{transport.server_close_count}")
					report.check("唯一一次关闭由接管应用在写出后发起",
						state[:events].last(2) == [[:app_closing], [:app_closed]], state[:events].inspect)

					# 适配器对其返回的（空）响应体做收尾，不应关闭已被应用接管的 IO。
					response.body.close
					report.check("适配器响应收尾后关闭计数仍为 1（无越权/重复关闭）",
						transport.server_close_count == 1, "close_count=#{transport.server_close_count}")
					report.check("适配器在接管后仍给出 200 响应对象（是否抑制发送由宿主服务器按 hijack 状态决定）",
						response&.status == 200, response&.status.inspect)
				end

				# 异常归属 A：接管回调本身抛错，IO 尚未交出。
				# 异常经应用传播到适配器 Generic#call 的 rescue -> handle_error，
				# 转为 500 响应并触发 rack.response_finished；应用拿不到 IO，
				# 流的关闭责任留在服务器/传输侧。
				def scenario_callback_failure(report, adapter_class)
					report.section("异常归属 A：接管回调抛错（IO 尚未交出）")

					transport = MemoryTransport.new
					failure = ::StandardError.new("hijack callback failed before IO handoff")
					state = {callback_present: false, io: :not_called, finished: []}

					app = lambda do |env|
						env["rack.response_finished"] ||= []
						env["rack.response_finished"] << lambda do |_env, status, _headers, error|
							state[:finished] << [status, error.class, error.message]
						end

						callback = env["rack.hijack"]
						state[:callback_present] = callback.respond_to?(:call)
						state[:io] = callback.call # MemoryHijackRequest#hijack! 在此抛错
						[200, {}, []]
					end

					request = MemoryHijackRequest.new(transport: transport, approved: true, hijack_failure: failure)
					response = adapter_class.new(app).call(request)

					report.check("env 中回调存在且可调用（存在方法不等于接管成功）", state[:callback_present] == true)
					report.check("回调异常被适配器错误边界捕获并转为 500（adapter.call 不抛出）",
						response&.status == 500, response&.status.inspect)

					body_text = response ? response.read.to_s : ""
					report.check("500 响应体可判定错误来源为接管回调的普通 StandardError",
						body_text.include?("StandardError") && body_text.include?("hijack callback failed before IO handoff"),
						body_text.inspect)
					report.check("应用未取得任何 IO（回调在交接前失败）", state[:io] == :not_called, state[:io].inspect)
					# 应用在返回响应元组之前抛错，Generic#call  rescue 时 status 局部变量为 nil，
					# 因此 handle_error 按文档以 status=nil 调用 response_finished；500 由 failure_response 事后合成。
					report.check("rack.response_finished 以 (nil, StandardError, 同一错误) 记录失败归属",
						state[:finished].any? { |status, klass, message|
							status.nil? && klass == ::StandardError && message.include?("hijack callback failed")
						}, state[:finished].inspect)
					report.check("失败交接未关闭端点流：关闭计数 0 且仍打开",
						transport.server_close_count == 0 && !transport.server_io.closed?,
						"count=#{transport.server_close_count} closed=#{transport.server_io.closed?}")

					# 宿主服务器在错误响应之后负责传输拆除：关闭一次，对端读到 EOF、无接管数据。
					transport.close_server_side
					received = transport.peer_read_all
					report.check("服务器/传输侧兜底关闭恰好一次，对端读到 EOF 且无数据",
						transport.server_close_count == 1 && received == "",
						"count=#{transport.server_close_count} received=#{received.inspect}")
				end

				# 异常归属 B/C：接管已成功（应用拿到真实 IO 并写出部分内容），随后发生普通错误。
				# leak=false：组件按 Rack 契约在 ensure 中关闭 -> 应用承担关闭责任，计数恰为 1；
				# leak=true ：组件未关闭 -> 计数为 0，归属缺口可被观测，由服务器兜底关闭。
				def scenario_error_during_takeover(report, adapter_class, leak:)
					title = leak ? "异常归属 C：接管中普通错误且组件未关闭（反面控制）" : "异常归属 B：接管中普通错误，已发内容与关闭计数核对"
					report.section(title)

					transport = MemoryTransport.new
					payload = "partial-before-error\n"
					state = {io: nil, events: [], finished: []}

					app = lambda do |env|
						env["rack.response_finished"] ||= []
						env["rack.response_finished"] << lambda do |_env, status, _headers, error|
							state[:finished] << [status, error.class, error.message]
						end

						io = env["rack.hijack"].call
						state[:io] = io
						io.write(payload)
						state[:events] << [:wrote, payload.bytesize]

						begin
							raise ::StandardError, "ordinary error during long-connection takeover"
						ensure
							if !leak && io && !io.closed?
								state[:events] << :app_close
								io.close
							end
						end
					end

					response = adapter_class.new(app).call(
						MemoryHijackRequest.new(transport: transport, approved: true, path: "/long-connection-error")
					)
					io = state[:io]

					report.check("应用实际取得真实端点流对象（非 env 方法、非替身）",
						io.is_a?(::IO) && io.equal?(transport.server_io), io.class&.name)
					report.check("适配器将应用错误边界化为 500 响应", response&.status == 500, response&.status.inspect)

					body_text = response&.read.to_s
					report.check("500 响应体指向接管过程中的普通错误",
						body_text.include?("ordinary error during long-connection takeover"), body_text.inspect)

					if leak
						received = transport.peer_drain
						report.check("对端接到错误前已发出的部分内容", received == payload, received.inspect)
						report.check("组件未关闭时关闭计数为 0（应用侧责任缺口可判定）",
							transport.server_close_count == 0, "count=#{transport.server_close_count}")
						report.check("rack.response_finished 记录同一普通错误（status=nil，错误对象可判定）",
							state[:finished].any? { |status, _klass, message|
								status.nil? && message.include?("ordinary error during")
							}, state[:finished].inspect)

						transport.close_server_side
						report.check("传输/服务器 owner 兜底关闭恰好一次",
							transport.server_close_count == 1, "count=#{transport.server_close_count}")
					else
						received = transport.peer_read_all
						report.check("对端只收到错误前已发出的内容，随后 EOF", received == payload, received.inspect)
						report.check("关闭计数恰为 1，且关闭由应用 ensure 发起",
							transport.server_close_count == 1 && state[:events].include?(:app_close),
							"count=#{transport.server_close_count} events=#{state[:events].inspect}")
						# response.read 会把 Response#body 置空（Body::Reader 语义），故用 &.close 做适配器收尾。
						response.body&.close
						report.check("适配器错误收尾未二次关闭接管流",
							transport.server_close_count == 1, "count=#{transport.server_close_count}")
						report.check("rack.response_finished 以 (nil, StandardError) 完成归属记录",
							state[:finished].any? { |status, klass, message|
								status.nil? && klass == ::StandardError && message.include?("ordinary error during")
							}, state[:finished].inspect)
					end
				end
			end

			# 通过生产工厂 Protocol::Rack::Adapter.new 走一次指定适配器选择，
			# 证明 PROTOCOL_RACK_ADAPTER_VERSION / Rack.release 的选择结果同样满足契约。
			def self.run_factory_designation(report)
				report.section(
					"指定适配器工厂：Protocol::Rack::Adapter " \
					"(VERSION=#{::Protocol::Rack::Adapter::VERSION}, IMPLEMENTATION=#{::Protocol::Rack::Adapter::IMPLEMENTATION.name})"
				)

				transport = MemoryTransport.new
				obtained = []
				app = lambda do |env|
					io = env["rack.hijack"].call
					obtained << io
					io.write("factory-designated-adapter-ok\n")
					io.close
					[200, {}, []]
				end

				adapter = ::Protocol::Rack::Adapter.new(app)
				response = adapter.call(MemoryHijackRequest.new(transport: transport, path: "/factory"))
				received = transport.peer_read_all

				report.check("工厂适配器返回响应对象", response.respond_to?(:status) && response.status == 200, response.class.name)
				report.check("工厂路径下应用拿到同一个真实流", obtained.first.equal?(transport.server_io),
					"obtained=#{obtained.first&.class}")
				report.check("工厂路径对端收到内容", received == "factory-designated-adapter-ok\n", received.inspect)
				report.check("工厂路径关闭计数为 1（应用负责）", transport.server_close_count == 1,
					"count=#{transport.server_close_count}")

				if ::Protocol::Rack::Adapter::VERSION >= "3.1"
					report.check("当前 Rack 版本下工厂选定 Rack31 实现",
						adapter.is_a?(::Protocol::Rack::Adapter::Rack31), adapter.class.name)
				else
					report.check("旧 Rack 版本下工厂选定 Rack2 并经 Rewindable 包装",
						adapter.is_a?(::Protocol::Rack::Rewindable) &&
							adapter.delegate.is_a?(::Protocol::Rack::Adapter::Rack2),
						adapter.class.name)
				end
			end

			# 供 sus 规格或外部调用：对指定适配器类跑完整矩阵并返回报告。
			def self.run(adapter_class:, label:, report: Report.new)
				Scenarios.run_all(adapter_class, label, report)
				report
			end
		end
	end
end

if __FILE__ == $0
	report = Protocol::Rack::Acceptance::Report.new

	puts "Protocol::Rack 本地接管验收（两个内存端点 / 无 TCP 端口绑定）"
	puts "Ruby #{RUBY_VERSION} #{RUBY_PLATFORM}；Rack #{::Rack::VERSION}；protocol-rack #{::Protocol::Rack::VERSION}"
	puts "PROTOCOL_RACK_ADAPTER_VERSION=#{ENV["PROTOCOL_RACK_ADAPTER_VERSION"].inspect}（未设置时取 Rack.release）"

	Protocol::Rack::Acceptance::Scenarios.run_all(
		::Protocol::Rack::Adapter::Rack31,
		"Rack31（Rack 3.1+ 契约；锁定环境 Rack #{::Rack::VERSION} 的默认选择）",
		report
	)
	Protocol::Rack::Acceptance::Scenarios.run_all(
		::Protocol::Rack::Adapter::Rack2,
		"Rack2 / Generic 血统（Rack 2 环境与头处理契约）",
		report
	)
	Protocol::Rack::Acceptance.run_factory_designation(report)

	report.summary
	exit(report.failed? ? 1 : 0)
end
