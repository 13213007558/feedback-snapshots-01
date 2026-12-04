# frozen_string_literal: true

# 握手可选政策 —— 双内存入口验收脚本。
#
# 同一个 WebSocket 回显服务，经两类入口接入：
#   1. Async::WebSocket::Adapters::HTTP  —— HTTP 适配直接接入；
#   2. Async::WebSocket::Adapters::Rack  —— 挂在 Rack 后面。
#
# 所有连接都是 Async::HTTP::Mock::Endpoint 提供的 UNIXSocket.pair 内存套接字，
# 不绑定任何 TCP 端口、不访问网络；但 HTTP/1.1 升级、101 响应、WebSocket
# 帧收发与 403 工单响应都走真实协议栈。
#
# 运行：
#   sh .feedback/ruby-env.sh ruby -Ilib acceptance/handshake_policy_acceptance.rb
# 退出码 0 表示全部检查通过。

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))

require "json"

require "async"
require "async/http/mock/endpoint"
require "async/http/client"
require "protocol/http/middleware"
require "protocol/http/middleware/builder"
require "protocol/rack/adapter"

require "async/websocket"
require "async/websocket/client"
require "async/websocket/server"
require "async/websocket/adapters/http"
require "async/websocket/adapters/rack"
require "async/websocket/handshake_policy"

REQUIRED_SOURCE = "server"
APPROVED_SOURCE_VALUE = "test-gateway-approved-7"
TRUSTED_HEADER = "x-server-source"
DISPLAY_SOURCE_FIELD = "x-source"
BUSINESS_FIELD = "x-business-field"

# 两个入口发送的“意图相同”的握手字段：同一个业务标签、同一个形似来源的
# 显示字段。它们在任何入口都只是应用数据。
SAME_INTENT_HEADERS = {
	BUSINESS_FIELD => "tenant-42",
	DISPLAY_SOURCE_FIELD => "edge-gateway-7",
	"x-intent" => "echo-subscription",
}.freeze

# 共享的业务服务：把收到的 WebSocket 文本帧原样回显。
ECHO_SERVICE = proc do |connection|
	while message = connection.read
		connection.write(message)
		connection.flush
	end
end

$checks = 0
$failures = 0

def check(condition, description)
	$checks += 1
	if condition
		puts "  PASS  #{description}"
	else
		$failures += 1
		puts "  FAIL  #{description}"
	end
end

def section(title)
	puts
	puts "== #{title} =="
end

# 在内存端点上运行一个 HTTP/Rack 应用，yield 出客户端可用的 endpoint。
def with_memory_entry(app, protocol: Async::HTTP::Protocol::HTTP1)
	Sync do
		endpoint = Async::HTTP::Mock::Endpoint.new(protocol)
		server_task = Async(transient: true) do
			endpoint.run {|request| app.call(request)}
		end

		begin
			yield endpoint
		ensure
			server_task.stop
		end
	end
end

# 发起一次真实的 WebSocket 握手并发送一帧 ping。
# @return [Hash] `{upgraded: true, reply:, protocol:}` 或 `{upgraded: false, response:}`
def perform_handshake(endpoint, headers:, protocols: nil)
	options = {headers: headers}
	options[:protocols] = protocols if protocols

	Async::WebSocket::Client.open(endpoint) do |client|
		connection = client.connect(endpoint.authority, "/socket", **options)
		negotiated_protocol = connection.protocol

		connection.send_text("ping")
		reply = connection.read
		connection.close

		return {upgraded: true, reply: reply&.to_str, protocol: negotiated_protocol}
	end
rescue Async::WebSocket::ConnectionError => error
	{upgraded: false, response: error.response}
end

def ticket_of(result)
	JSON.parse(result[:response].body.read)
end

def print_ticket(ticket)
	puts "  ---- 工单（拒绝响应体 JSON）----"
	JSON.pretty_generate(ticket).each_line do |line|
		puts "  | #{line.chomp}"
	end
	puts "  ---------------------------------"
end

def http_entry_app(policy:, trusted_headers: {}, trusted_sources: nil)
	Protocol::HTTP::Middleware.for do |request|
		Async::WebSocket::Adapters::HTTP.open(
			request,
			policy: policy,
			trusted_headers: trusted_headers,
			trusted_sources: trusted_sources,
			protocols: ["ws"],
			&ECHO_SERVICE
		) or Protocol::HTTP::Response[404, {"content-type" => "text/plain"}, ["not found"]]
	end
end

def rack_entry_app(policy:, proxy_attest: false)
	rack_application = proc do |env|
		# 模拟可信前置代理/中间件在服务器侧写入来源证明；普通对端无法设置该键。
		env[Async::WebSocket::Adapters::Rack::TRUSTED_SERVER_SOURCE] = APPROVED_SOURCE_VALUE if proxy_attest

		Async::WebSocket::Adapters::Rack.open(
			env,
			policy: policy,
			protocols: ["ws"],
			&ECHO_SERVICE
		) or [200, {"content-type" => "text/plain"}, ["Hello World"]]
	end

	Protocol::Rack::Adapter.new(rack_application)
end

# ---------------------------------------------------------------------------
section("0. 政策对象本身：可信来源与应用字段严格分离")

unit_policy = Async::WebSocket::HandshakePolicy.new([REQUIRED_SOURCE], entry: "unit")
approved_ticket = unit_policy.authorize(
	{REQUIRED_SOURCE => APPROVED_SOURCE_VALUE},
	SAME_INTENT_HEADERS.keys
)
rejected_ticket = unit_policy.authorize(
	{},
	SAME_INTENT_HEADERS.keys + [REQUIRED_SOURCE]
)

check(approved_ticket.approved?, "入口 attest 了必需来源时政策批准")
check(approved_ticket.trusted_sources == {REQUIRED_SOURCE => APPROVED_SOURCE_VALUE}, "批准工单记录实际可信来源")
check(rejected_ticket.rejected?, "缺少必需来源时政策拒绝")
check(rejected_ticket.missing_sources == [REQUIRED_SOURCE], "工单指出缺失来源 #{REQUIRED_SOURCE.inspect}")
check(rejected_ticket.trusted_sources == {}, "只有应用字段（即使字段名就叫 #{REQUIRED_SOURCE}）时没有任何可信来源")
check(rejected_ticket.application_fields.include?(DISPLAY_SOURCE_FIELD), "形似来源的业务字段被归类为应用数据")
check(rejected_ticket.reason.include?(REQUIRED_SOURCE), "拒绝原因文字说明了缺失的来源")
check(rejected_ticket.to_json.start_with?("{"), "工单可序列化为 JSON")
check(
	Async::WebSocket::HandshakePolicy.coerce(["server"], entry: "http").is_a?(Async::WebSocket::HandshakePolicy),
	"政策可由来源列表可选构造（可选政策）"
)
check(Async::WebSocket::HandshakePolicy.coerce(nil).nil?, "不传政策时为 nil，保持默认入口行为")

# ---------------------------------------------------------------------------
section("1. 核心验收：两个内存入口发送意图相同的握手")

core_policy_http = Async::WebSocket::HandshakePolicy.new([REQUIRED_SOURCE], entry: Async::WebSocket::Adapters::HTTP::ENTRY)
core_policy_rack = Async::WebSocket::HandshakePolicy.new([REQUIRED_SOURCE], entry: Async::WebSocket::Adapters::Rack::ENTRY)

# 入口 A：HTTP 适配直接接入。直接入口的服务器上下文（测试网关）在服务端
# 确认了获批的服务器来源；客户端发来的业务字段与入口 B 完全相同。
with_memory_entry(http_entry_app(policy: core_policy_http, trusted_sources: {REQUIRED_SOURCE => APPROVED_SOURCE_VALUE})) do |endpoint|
	result = perform_handshake(endpoint, headers: SAME_INTENT_HEADERS)

	check(result[:upgraded] == true, "入口 A（HTTP 直连 + 获批服务器来源）真实完成 101 升级")
	check(result[:reply] == "ping", "入口 A 升级后 WebSocket 帧真实回显（got #{result[:reply].inspect}）")
end

# 入口 B：Rack 后面。没有可信代理在 Rack 环境中 attest 来源；握手只带与
# 入口 A 相同的普通应用字段（含同名显示来源 x-source）。
with_memory_entry(rack_entry_app(policy: core_policy_rack, proxy_attest: false)) do |endpoint|
	result = perform_handshake(endpoint, headers: SAME_INTENT_HEADERS)

	check(result[:upgraded] == false, "入口 B（Rack，仅普通应用字段）未完成升级")
	check(result[:response].status == 403, "入口 B 以 HTTP 403 拒绝握手（got #{result[:response]&.status}）")

	ticket = ticket_of(result)
	print_ticket(ticket)

	check(ticket["approved"] == false, "工单明确记录 approved=false")
	check(ticket["entry"] == "rack", "工单说明裁决入口为 rack（got #{ticket["entry"].inspect}）")
	check(ticket["missing_sources"] == [REQUIRED_SOURCE], "工单说明缺少可信来源 #{REQUIRED_SOURCE.inspect}（got #{ticket["missing_sources"].inspect}）")
	check(ticket["trusted_sources"] == {}, "工单记录入口未 attest 任何可信来源")
	check(ticket["required_sources"] == [REQUIRED_SOURCE], "工单回显政策要求的来源")
	check(ticket["application_fields"].include?(BUSINESS_FIELD), "工单把 #{BUSINESS_FIELD} 列为应用数据")
	check(ticket["application_fields"].include?(DISPLAY_SOURCE_FIELD), "工单把同名显示来源 #{DISPLAY_SOURCE_FIELD} 列为应用数据")
	check(ticket["reason"].to_s.include?(REQUIRED_SOURCE), "工单原因可读出缺失来源")
	check(ticket["reason"].to_s.include?("application data"), "工单原因说明业务字段不能证明来源")
end

# ---------------------------------------------------------------------------
section("2. HTTP 入口的可信通道：配置的 attestation 头才算服务器来源")

http_channel_policy = Async::WebSocket::HandshakePolicy.new([REQUIRED_SOURCE], entry: Async::WebSocket::Adapters::HTTP::ENTRY)
http_channel_app = http_entry_app(
	policy: http_channel_policy,
	trusted_headers: {REQUIRED_SOURCE => TRUSTED_HEADER}
)

with_memory_entry(http_channel_app) do |endpoint|
	# 2a. 经可信网关通道携带获批来源（测试网关在内存入口中代表该受信通道）：
	approved_headers = SAME_INTENT_HEADERS.merge(TRUSTED_HEADER => APPROVED_SOURCE_VALUE)
	result = perform_handshake(endpoint, headers: approved_headers)

	check(result[:upgraded] == true, "HTTP 入口经配置的可信来源通道完成真实升级")
	check(result[:reply] == "ping", "可信来源握手的回显帧正确（got #{result[:reply].inspect}）")

	# 2b. 意图相同但只有普通应用字段，缺少可信通道值：
	denied = perform_handshake(endpoint, headers: SAME_INTENT_HEADERS)

	check(denied[:upgraded] == false, "HTTP 入口缺少可信通道值时拒绝升级")
	check(denied[:response].status == 403, "HTTP 缺源拒绝状态为 403（got #{denied[:response]&.status}）")

	ticket = ticket_of(denied)
	print_ticket(ticket)

	check(ticket["entry"] == "http", "HTTP 工单命名 http 入口")
	check(ticket["missing_sources"] == [REQUIRED_SOURCE], "HTTP 工单点名缺失来源 server")
	check(ticket["trusted_sources"] == {}, "HTTP 工单无可信来源记录")
	check(ticket["application_fields"].include?(DISPLAY_SOURCE_FIELD), "HTTP 工单仍把 x-source 视为应用数据")
	check(ticket["application_fields"].include?(BUSINESS_FIELD), "HTTP 工单仍把业务字段视为应用数据")

	# 2c. 客户端自行伪造一个与来源同名的普通头 `server`，不命中可信通道：
	spoofed = perform_handshake(endpoint, headers: SAME_INTENT_HEADERS.merge("server" => "spoofed-by-peer"))
	spoof_ticket = ticket_of(spoofed)

	check(spoofed[:upgraded] == false, "同名普通头 server 不能冒充可信来源")
	check(spoof_ticket["trusted_sources"] == {}, "伪造头未进入 trusted_sources")
	check(spoof_ticket["application_fields"].include?("server"), "伪造的 server 头被记录为应用数据")
end

# ---------------------------------------------------------------------------
section("3. Rack 入口能提供的来源：只信 Rack 环境，不信 HTTP 头")

rack_policy = Async::WebSocket::HandshakePolicy.new([REQUIRED_SOURCE], entry: Async::WebSocket::Adapters::Rack::ENTRY)
plain_rack_app = rack_entry_app(policy: rack_policy, proxy_attest: false)

with_memory_entry(plain_rack_app) do |endpoint|
	# 3a. 与 HTTP 获批用例同名的来源头，在 Rack 入口只是普通 HTTP 头：
	header_spoof = perform_handshake(
		endpoint,
		headers: SAME_INTENT_HEADERS.merge(TRUSTED_HEADER => APPROVED_SOURCE_VALUE)
	)

	check(header_spoof[:upgraded] == false, "Rack 入口不信任对端带来的 #{TRUSTED_HEADER} 头")
	check(header_spoof[:response].status == 403, "Rack 头伪造被拒为 403（got #{header_spoof[:response]&.status}）")

	ticket = ticket_of(header_spoof)
	print_ticket(ticket)

	check(ticket["entry"] == "rack", "Rack 工单命名 rack 入口")
	check(ticket["missing_sources"] == [REQUIRED_SOURCE], "Rack 工单仍报告缺失 server 来源")
	check(ticket["trusted_sources"] == {}, "HTTP 头没有形成任何可信来源")
	check(ticket["application_fields"].include?(TRUSTED_HEADER), "#{TRUSTED_HEADER} 被记录为应用数据而非可信来源")

	# 3b. 试图用 HTTP 头走私 Rack 环境键名：
	smuggle = perform_handshake(
		endpoint,
		headers: SAME_INTENT_HEADERS.merge(Async::WebSocket::Adapters::Rack::TRUSTED_SERVER_SOURCE => APPROVED_SOURCE_VALUE)
	)
	check(smuggle[:upgraded] == false, "不能通过 HTTP 头走私 Rack 可信环境键")
	smuggle_ticket = ticket_of(smuggle)
	check(smuggle_ticket["application_fields"].any? {|name| name.include?("rack.server_source") || name.include?("rack_server_source")}, "走私的环境键名出现在应用字段清单中")
end

# 3c. 同一 Rack 服务，但可信前置代理在服务端环境中 attest 来源：
attested_rack_app = rack_entry_app(
	policy: Async::WebSocket::HandshakePolicy.new([REQUIRED_SOURCE], entry: Async::WebSocket::Adapters::Rack::ENTRY),
	proxy_attest: true
)

with_memory_entry(attested_rack_app) do |endpoint|
	result = perform_handshake(endpoint, headers: SAME_INTENT_HEADERS)

	check(result[:upgraded] == true, "Rack 入口经代理环境 attest 后真实完成升级")
	check(result[:reply] == "ping", "Rack 升级后的回显帧正确（got #{result[:reply].inspect}）")
end

# ---------------------------------------------------------------------------
section("4. 兼容性：无政策的默认入口与协议协商保持可用")

default_http_app = http_entry_app(policy: nil)
with_memory_entry(default_http_app) do |endpoint|
	result = perform_handshake(endpoint, headers: SAME_INTENT_HEADERS)
	check(result[:upgraded] == true, "HTTP 入口不配置政策时照常升级（默认行为不变）")
	check(result[:reply] == "ping", "默认 HTTP 服务回显正常")

	# 子协议协商：客户端提议 ws，服务端登记 ws，必须协商成功并仍可通信。
	Async::WebSocket::Client.open(endpoint) do |client|
		connection = client.connect(endpoint.authority, "/socket", headers: SAME_INTENT_HEADERS, protocols: ["ws"])
		check(connection.protocol == "ws", "已登记子协议 ws 协商成功（got #{connection.protocol.inspect}）")
		connection.send_text("ping")
		reply = connection.read
		check(reply&.to_str == "ping", "协议协商后的连接仍正常回显")
		connection.close
	end
end

default_rack_app = rack_entry_app(policy: nil)
with_memory_entry(default_rack_app) do |endpoint|
	result = perform_handshake(endpoint, headers: SAME_INTENT_HEADERS)
	check(result[:upgraded] == true, "Rack 入口不配置政策时照常升级（默认行为不变）")
	check(result[:reply] == "ping", "默认 Rack 服务回显正常")
end

# 默认的 Async::WebSocket::Server 中间件也接受可选政策：获批则升级。
server_app = Protocol::HTTP::Middleware.build do
	use Async::WebSocket::Server,
		policy: Async::WebSocket::HandshakePolicy.new([REQUIRED_SOURCE], entry: Async::WebSocket::Adapters::HTTP::ENTRY),
		trusted_sources: {REQUIRED_SOURCE => APPROVED_SOURCE_VALUE},
		protocols: ["ws"] do |connection|
		while message = connection.read
			connection.write(message)
			connection.flush
		end
	end
end

with_memory_entry(server_app) do |endpoint|
	result = perform_handshake(endpoint, headers: SAME_INTENT_HEADERS, protocols: ["ws"])
	check(result[:upgraded] == true, "Async::WebSocket::Server 中间件携带政策时获批升级")
	check(result[:protocol] == "ws", "Server 中间件路径子协议协商仍为 ws（got #{result[:protocol].inspect}）")
	check(result[:reply] == "ping", "Server 中间件路径回显正常")
end

# ---------------------------------------------------------------------------
puts
puts "------------------------------------------------------------"
puts "检查项 #{ $checks } 条；失败 #{ $failures } 条。"

if $failures.zero?
	puts "全部通过：两个内存入口的同源意图握手，可信来源获批者真实升级，"
	puts "仅带应用字段者被 403 工单拒绝且工单可说明缺失来源；"
	puts "协议协商与无政策默认入口均保持可用。"
	exit 0
else
	puts "验收失败：存在 #{$failures} 条未通过检查。"
	exit 1
end
