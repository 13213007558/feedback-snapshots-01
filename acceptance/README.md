# 握手可选政策验收（Handshake Policy Acceptance）

同一个 WebSocket 回显服务有两个入口：

- **HTTP 适配直接接入**：`Async::WebSocket::Adapters::HTTP.open`（也经
  `Async::WebSocket::Server` 中间件暴露），握手输入是 `Protocol::HTTP::Request`。
- **挂在 Rack 后面**：`Async::WebSocket::Adapters::Rack.open`，握手输入是
  Rack `env`，再由 `Protocol::Rack::Request` 转给同一个 HTTP 适配闸门。

审批政策 `Async::WebSocket::HandshakePolicy` 把两类输入严格分开：

- **可信来源（trusted sources）**：只能由具体入口在服务端侧 attest。HTTP 入口
  只承认显式配置的 attestation 通道（`trusted_headers`）或入口服务器上下文
  显式传入的 `trusted_sources`；Rack 入口只承认 Rack 环境键
  `rack.server_source`（由可信前置代理/中间件写入），**绝不**把对端发来的
  `HTTP_*` 头当作可信来源。
- **应用字段（application fields）**：握手里携带的业务头、同名显示来源标签等，
  永远只是应用数据；即使字段名或值与获批来源相同，也不能满足来源要求。

政策是**可选**的：不传 `policy:` 时两个适配器的行为与之前完全一致，协议协商
（`Sec-WebSocket-Protocol`）和默认入口不受影响。

## 运行方式

使用仓库 `.feedback` 锁定的 Ruby 3.3 与依赖（`async-http 0.105`、
`protocol-http 0.72`、`protocol-rack 0.23`、`protocol-websocket 0.21`、
`rack 3.2.9`），无需联网、不监听任何 TCP 端口（内存入口基于
`UNIXSocket.pair` 的真实双向 IO）：

```sh
sh .feedback/ruby-env.sh install          # 首次：安装锁定依赖（已安装可跳过）
sh acceptance/run.sh                      # 一键验收
# 或直接运行：
sh .feedback/ruby-env.sh ruby -Ilib acceptance/handshake_policy_acceptance.rb
```

退出码 `0` 表示全部 **54** 条检查通过；非 `0` 时逐条列出失败项。最近一次
干净输出见 [`ACCEPTANCE_OUTPUT.txt`](ACCEPTANCE_OUTPUT.txt)。

仓库原生 `sus` 测试（在具备 `sus` 的开发环境中）：

```sh
bundle exec sus test/async/websocket/handshake_policy.rb \
              test/async/websocket/handshake_policy_integration.rb
```

## 验收场景与判据映射

脚本用 `Async::HTTP::Mock::Endpoint` 建内存入口，每个握手都跑真实 HTTP/1
升级与 WebSocket 帧（发送 `ping` 并校验回显 `ping`），拒绝时取出客户端
`ConnectionError#response` 的 403 JSON 工单核对。

| 小节 | 两个内存入口 / 握手 | 期望与可判定证据 |
| --- | --- | --- |
| 0. 政策对象 | 直接调用 `HandshakePolicy#authorize` | 全来源 attest → `approved?`；缺源 → `rejected?`、`missing_sources == ["server"]`；字段名就叫 `server` 也不算可信；工单可 JSON 序列化；`coerce(nil)` 为 `nil` |
| 1. **核心对照** | 入口 A：HTTP 直连，入口服务端上下文 attest `server=test-gateway-approved-7`；入口 B：Rack 无代理 attest。两者发送**完全相同**的意图字段（`x-business-field`、`x-source` 同名显示来源、`x-intent`） | A 真实 101 升级且回显 `ping`；B 不升级、HTTP 403；工单 `approved=false`、`entry="rack"`、`missing_sources=["server"]`、`trusted_sources={}`，且 `x-business-field`/`x-source` 都在 `application_fields`，`reason` 说明缺源且业务字段不能 attest |
| 2. HTTP 通道 | 同一 HTTP 入口配置 `trusted_headers: {"server" => "x-server-source"}` | 带可信通道值 → 真实升级+回显；只带业务字段 → 403 工单（`entry="http"`）；伪造同名普通头 `server: spoofed` → 拒绝，`trusted_sources={}` 且 `server` 进入 `application_fields` |
| 3. Rack 通道差异 | Rack 入口分别收到 `x-server-source` 头、以 HTTP 头走私 `rack.server_source` 键、以及可信代理在 `env["rack.server_source"]`  attest | 前两者 403，来源头/走私键都被记为应用数据；第三者真实升级+回显。证明“具体入口能提供哪种可信来源”由入口边界决定 |
| 4. 兼容性 | 无政策 HTTP / Rack 默认入口；`protocols: ["ws"]` 协商；`Async::WebSocket::Server` 中间件携带政策 | 无政策照常升级回显；协商结果 `connection.protocol == "ws"`；Server 中间件带政策时获批升级且协商为 `ws` |

## 工单（Ticket）结构

拒绝响应为 `403 Content-Type: application/json`，响应体即
`Async::WebSocket::HandshakePolicy::Ticket#to_json`：

```json
{
  "entry": "rack",
  "approved": false,
  "required_sources": ["server"],
  "missing_sources": ["server"],
  "trusted_sources": {},
  "application_fields": ["x-business-field", "x-source", "x-intent"],
  "reason": "missing required trusted source(s) [\"server\"] for the rack entry; the rack entry attested no trusted sources; request field(s) [\"x-business-field\", \"x-source\", \"x-intent\"] are application data and cannot attest a source; upgrade refused with HTTP 403"
}
```

获批时不产生拒绝响应：适配器照常完成 101 升级、子协议与扩展协商，业务连接
立即可用——“真的完成升级”本身就是批准证据；`Ticket#approved?` 与
`Ticket#to_s` 也可在服务端日志/审计中使用。

## 用法示例

HTTP 直接入口（可信网关把来源写入约定头，或由入口上下文显式 attest）：

```ruby
policy = Async::WebSocket::HandshakePolicy.new(["server"], entry: "http")

Protocol::HTTP::Middleware.for do |request|
  Async::WebSocket::Adapters::HTTP.open(
    request,
    policy: policy,
    trusted_headers: {"server" => "x-approved-server-source"},
    protocols: ["ws"],
  ) do |connection|
    while message = connection.read
      connection.write(message)
      connection.flush
    end
  end or Protocol::HTTP::Response[404, {}, ["not found"]]
end
```

Rack 入口（可信前置代理设置环境键）：

```ruby
run lambda {|env|
  Async::WebSocket::Adapters::Rack.open(
    env,
    policy: Async::WebSocket::HandshakePolicy.new(["server"], entry: "rack"),
    protocols: ["ws"],
  ) do |connection|
    # ...
  end or [200, {}, ["Hello World"]]
}
```

> 部署约束：`trusted_headers` 指定的头与 `rack.server_source` 环境键必须由
> 可信边界（网关/代理/中间件）写入并剥离对端伪造值；政策只信任入口显式
> attest 的通道，业务字段永远不能自证来源。

## 交付文件

- `lib/async/websocket/handshake_policy.rb`：`HandshakePolicy` 与 `Ticket`（可选政策、裁决、结构化说明）。
- `lib/async/websocket/adapters/http.rb`：政策闸门、可信来源解析、应用字段分类、403 JSON 工单。
- `lib/async/websocket/adapters/rack.rb`：Rack 环境可信来源解析并复用 HTTP 闸门。
- `acceptance/handshake_policy_acceptance.rb`、`acceptance/run.sh`、`acceptance/ACCEPTANCE_OUTPUT.txt`：本验收包。
- `test/async/websocket/handshake_policy.rb`、`test/async/websocket/handshake_policy_integration.rb`：仓库原生 `sus` 测试（19 例 / 68 断言）。
