# Rack IO 接管本地验收（Hijack Acceptance）

发布前对 `protocol-rack` 两种 IO 交接适配方式做本地验收，用两个**内存端点**分别证明：
应用见到的能力、应用实际接到的流、以及事后由谁负责关闭；并覆盖接管回调异常与
接管中普通错误的**可判定归属**。

验收脚本：[`hijack_acceptance.rb`](hijack_acceptance.rb)
一键运行：[`run.sh`](run.sh)
sus 集成包装：[`../test/protocol/rack/adapter/hijack_acceptance.rb`](../test/protocol/rack/adapter/hijack_acceptance.rb)

## 运行方式

使用仓库 `.feedback` 锁定的 Ruby 3.3 与依赖（`rack 3.2.9`、`protocol-http 0.72.1`、
`io-stream`、`console`），无需联网、不监听任何 TCP 端口：

```sh
sh .feedback/ruby-env.sh install        # 首次：安装锁定依赖（已安装可跳过）
sh acceptance/run.sh                    # 两轮：默认选择 + PROTOCOL_RACK_ADAPTER_VERSION=2
# 或只跑当前默认适配器轮次：
sh .feedback/ruby-env.sh ruby -Ilib acceptance/hijack_acceptance.rb
```

退出码 `0` 表示全部断言通过（当前两轮各 **113** 条检查、0 失败）；非 `0` 时
报告逐条例出失败项与细节。最近一次干净输出见 [`ACCEPTANCE_OUTPUT.txt`](ACCEPTANCE_OUTPUT.txt)。

## 两种适配方式与契约对照

| 维度 | 方式 A：Full Hijack（获准接管） | 方式 B：服务器发送响应（含流式 / Partial Hijack） |
| --- | --- | --- |
| Rack 契约 | `env["rack.hijack?"]=true` + `env["rack.hijack"]` 可调用；调用必须返回真实 `IO`（Rack `Lint` 同样强制 `io.is_a?(IO)`） | 应用返回 `[status, headers, body]`；流式 body 或响应头 `rack.hijack` 回调由服务器驱动 |
| 本仓库落点 | `lib/protocol/rack/adapter/generic.rb:120` `unwrap_request`：仅当 `request.respond_to?(:hijack?) && request.hijack?` 时安装 `env["rack.hijack"] = proc { request.hijack!.io }` | `lib/protocol/rack/response.rb:53` 把 `meta["rack.hijack"]` 作为 body；`lib/protocol/rack/body.rb:45` `Body.wrap` 分派到 `Body::Enumerable` / `Body::Streaming` |
| 应用见到的能力 | 明确见到 `rack.hijack? == true` 与可调用的 `rack.hijack`；**必须真正调用**才证明生效 | 普通请求 env 中**没有** `rack.hijack`（批准闸门关闭或请求无 hijack 能力）；应用只返回 body 分块/回调 |
| 实际接到的流 | 回调返回的对象与内存端点服务端流**同一对象**（`UNIXSocket`，`is_a?(IO)`），写出字节被对端原样读到 | 枚举路径：适配器 `each` 产出的载荷写入端点；流式路径：`Body::Streaming#call(stream)` 把**服务器提供的流对象**交给应用回调，身份可核对 |
| 关闭责任 | **应用负责关闭被接管的原始 IO**；适配器响应收尾不得关闭它（关闭计数恒为 1，且唯一关闭来自应用） | 可枚举 body：适配器 `Enumerable#each ensure close` 触发应用 `body#close` 恰好一次、重复关闭幂等；流式/Partial：回调按 `Streamable` 契约关闭所持流，适配器 `Body::Streaming#close` 再清理包装对象 |

> 关键反模式（本验收明确避免）：只断言 `env.key?("rack.hijack")` 或
> `env["rack.hijack"].respond_to?(:call)` 就判定“已成功接管”。脚本对每个接管场景
> 都实际调用回调、校验返回对象身份与 IO 类型、读取对端字节并统计关闭次数。

## 两个内存端点

- **端点① `approved-hijack`**：`MemoryTransport` 基于 `UNIXSocket.pair(:STREAM)`
  （内核内存中的双向真实 `IO`，无端口绑定）。`MemoryHijackRequest` 模拟宿主服务器
  的 hijack 能力，`approved: true` 打开运维批准闸门，`hijack!` 返回
  `HijackHandle#io`（即端点服务端 socket）。服务端 socket 的 `#close` 被单例包装，
  记录关闭次数与调用栈，但不改变对象身份。
- **端点② `server-sent`**：同一内存传输，请求 `approved: false`（能力存在但未批准）
  或使用完全没有 hijack 方法的标准 `Protocol::HTTP::Request`；应用返回普通
  enumerable body、可调用流式 body，或 `{"rack.hijack" => callback}` 响应头。

## 场景与判据映射

脚本对 **Rack31**（锁定环境 `Rack 3.2.9` 经 `Protocol::Rack::Adapter::VERSION`
选择的默认实现）与 **Rack2/Generic 血统**（显式加载
`Protocol::Rack::Adapter::Rack2`）各跑一遍同一矩阵，并额外通过生产工厂
`Protocol::Rack::Adapter.new` 验证选择开关：

1. `not_approved_server_sends`：未批准 → env 无 `rack.hijack`；200 + enumerable
   body；对端收到 `server-sent payload-001`；应用 body `close` 计数 1（适配器
   收尾）；连接侧关闭计数 1。
2. `streaming_server_response`：callable body 与响应头 `rack.hijack` 两种放置，
   均包装为 `Protocol::Rack::Body::Streaming`；回调收到的流与端点对象同一；
   对端收到 `stream-server-payload\n`；流关闭计数 1；包装对象 `close` 计数 1 且幂等。
3. `full_hijack_approved`：真实调用 `env["rack.hijack"]`；应用取得的对象
   `equal?` 端点服务端流且 `is_a?(IO)`；对端收到
   `HIJACK-HANDSHAKE\nlong-conn-ready\n`；关闭计数恰为 1 且来自应用；适配器
   关闭其（空）响应体后计数仍为 1。
4. `hijack_callback_failure`（归属 A）：`hijack!` 在交出 IO 前抛
   `StandardError`。`adapter.call` 不抛出，返回 **500** 且响应体含
   `StandardError: hijack callback failed before IO handoff`；应用未拿到 IO；
   `rack.response_finished` 以 `(nil, StandardError, message)` 记录
   （应用在返回元组前失败，故 `status` 为 `nil`，500 由 `handle_error` 事后合成）；
   端点流关闭计数 0；由服务器/传输 owner 兜底关闭一次，对端 EOF 且无数据。
5. `error_during_takeover_app_closes`（归属 B）：接管成功、写出
   `partial-before-error\n` 后抛出普通错误，应用 `ensure` 关闭 IO。核对对象同一、
   500 响应含错误信息、对端只收到部分内容后 EOF、关闭计数恰为 1（应用发起）、
   适配器错误收尾不二次关闭；`response_finished` 记录同一错误。
6. `error_during_takeover_app_leaks`（归属 C，反面控制）：同样的接管后错误但
   应用不关闭。脚本断言适配器边界处关闭计数为 **0**（应用侧责任缺口可观测、
   可判定），随后由传输/服务器 owner 兜底关闭一次。

工厂轮还验证：默认 `VERSION=3.2.9` 时 `Protocol::Rack::Adapter.new` 返回
`Rack31`；`PROTOCOL_RACK_ADAPTER_VERSION=2` 时返回经 `Rewindable` 包装的
`Rack2`，两种选择下接管契约均成立。

## 已知的适配器契约差异（验收中显式区分）

- **`rack.input` 提供时机**：Rack2 的 `make_environment` 始终设置 `rack.input`；
  Rack31 对空请求体先 `body.close` 并省略 `rack.input`
  （见 `lib/protocol/rack/adapter/rack31.rb`）。脚本对两种适配器分别断言。
- **错误时 `response_finished` 的 status**：应用在返回 `[status, headers, body]`
  之前抛错时，`Generic#call` 的 rescue 拿到的 status 局部变量为 `nil`，
  `handle_error` 按其文档以 `nil` 调用回调，再合成 500 响应。

## 边界说明

本验收在**适配器边界**证明 IO 交接契约与资源责任：真实对象身份、字节、关闭计数
均来自真实适配器代码与真实 socket 内存端点。HTTP 状态行/头部序列化、
Full Hijack 后抑制普通响应写入等宿主服务器行为，由 `async-http` 等服务器实现
承担，仓库原有 `test/protocol/rack/adapter.rb` 的真实服务器集成测试覆盖；
本脚本刻意不绑定端口，以便在受限沙箱/CI 中稳定重复执行。
