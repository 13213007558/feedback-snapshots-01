# Redis Client 逻辑库号归因诊断（离线可复跑）

排障记录把逻辑库号（`db`）问题总归因于连接 URL。本诊断用真实的 `redis-client` 配置合并与
连接初始化代码，配合进程内本地 RESP 套接字替身，把四件事分开记录并互相印证：

1. **声明地址** —— 调用方传入的原始输入（URL 字符串、显式 `db:`/`host:`/`port:`、
   `sentinels:` 列表、Sentinel 的 `url:`）；
2. **配置合并决策** —— `URLConfig` 解析、`Config`/`SentinelConfig` 的合并优先级
   （显式 kwarg > URL 派生 > 默认 0），以及最终 `config.db` / `host` / `port` / prelude；
3. **实际拨号地址** —— 插桩的 `DiagnosticConnection#connect` 记录传给连接层的目标，
   TCP 模式另记录客户端套接字四元组，并由替身 `accept` 事件的本地/对端地址独立交叉确认；
4. **交给 Redis 的 SELECT** —— 替身从 RESP 字节流解析到的初始化命令
   （`HELLO` / `SELECT` / `ROLE` 等），按连接分组、按事件序号排序。

## 三个必跑场景

| 场景 | 输入 | 预期证据 | 覆盖的对照 |
| --- | --- | --- | --- |
| `S1_plain` 普通连接 | `redis://127.0.0.1:<port>/2` | 拨号到该地址；wire 为 `HELLO 3` → `SELECT 2` → `PING` | URL 归因在此成立 |
| `S2_explicit_override` 显式覆盖 | 同一 URL `/2` + 显式 `db: 7` | 拨号地址与 S1 **完全相同**；wire 为 `SELECT 7` | **地址相同、库号不同**：库号来自显式 kwarg，不是 URL |
| `S3_sentinel_failover` Sentinel 重连 | Sentinel `redis://127.0.0.1:<s-port>` + 声明主 URL `redis://diag-declared-master.invalid:6379/5`（占位主机，从不拨号） | 发现先返回合成端点 A（`master-a`），故障后 Sentinel 改返回 B（`master-b`）；A、B 两条连接 wire 都是 `HELLO 3` → `SELECT 5` → `ROLE`；Sentinel 控制连接只有 `HELLO 3`、**无 SELECT**（`db: nil` 被归一化为 0） | **端点变化、库号未变**；Sentinel 模式拨号地址来自发现回复而非声明 URL，db 沿合并链透传 |

S3 的故障触发是确定性的：脚本在 A 连接上发送诊断命令 `DIAG FAILOVER`，A 替身收到后直接关闭
连接（不回复）；库把它当作连接错误，经 `SentinelConfig#retry_connecting?` → `reset` 清空
memoized 解析结果 → 重新向 Sentinel 发现（此时答复 B）→ 新建连接并重新发送 prelude，
原命令在 B 上重放成功，随后 `PING` 返回 `PONG`。

## 复跑

```sh
# 一键（优先使用仓库锁定的 .feedback/ruby-env.sh（Ruby 3.3 + .venv 离线 gems），否则用系统 ruby）
./diagnostics/run.sh

# 等价的显式命令（仓库根目录）
ruby diagnostics/db_attribution_diagnostic.rb            # auto：先真实 TCP，bind 被拒则降级 pair 彩排
ruby diagnostics/db_attribution_diagnostic.rb run          # 仅真实 TCPServer 本地环回替身（需要允许本地 bind）
ruby diagnostics/db_attribution_diagnostic.rb rehearsal  # Socket.pair 全流程彩排（无需 bind，仍走全部真实库代码）
ruby diagnostics/db_attribution_diagnostic.rb trace        # 只跑配置合并 + expected prelude，不建连
ruby diagnostics/db_attribution_diagnostic.rb selftest    # RESP 编解码 / 回复可被库解析 / 脱敏 / 合并断言
sh .feedback/ruby-env.sh ruby -Ilib diagnostics/db_attribution_diagnostic.rb run
```

退出码：`0` 全部断言通过；`1` 有断言失败或运行异常；`2` 参数错误；`3` 显式 `run` 时本地
bind 被环境拒绝（按提示开启 `sandbox.network.allowLocalBinding` 或改用 `rehearsal`）。

离线说明：脚本只 require 仓库 `lib/` 与 Ruby 标准库（`socket`/`json`/`time`/`fileutils`/
`thread`）；`redis_client` 的运行时依赖 `connection_pool` 在系统 gem 与 `.venv/gems`
（Ruby 3.3）中均已具备。全过程只连 `127.0.0.1` 本地替身或进程内 `Socket.pair`，无任何外网请求、
无认证凭据。

## 产物

运行后写入 `diagnostics/out/`：

- `db-attribution-report.md` / `.json` —— 完整诊断报告与机器可读事件日志（默认 `auto` 的产物；
  在禁止 bind 的环境中由 pair 彩排生成，`mode` 为 `socketpair-rehearsal` 并在报告末尾如实说明）。
- `db-attribution-rehearsal-report.md` / `.json` —— 显式 `rehearsal` 模式的同名产物。
- `config-merge-trace.md` / `.json` —— `trace` 模式的三场景配置合并轨迹与 prelude。

JSON 的 `event_log` 是带全局 `seq` 的有序事件流：`config_decision`（合并轨迹）、
`endpoint_listen`/`accept`（替身侧地址）、`dial_decision`/`dial`/`dial_established`
（驱动侧拨号与四元组）、`wire_command`（线路命令）、`sentinel_discovery`（发现答复）、
`failover_trigger`/`server_close`/`topology_switch`（故障与切换决策）、`checks`（31 项断言）。
Markdown 报告的每张表、每条结论都可用 `seq` 回溯到对应事件。

## 安全边界

- 不使用任何密码/令牌；脚本不调用 `config.password`，不遍历或序列化连接对象实例变量，
  插桩只读取 `config.host/port/db/server_key/sentinel?` 与已建立套接字的地址。
- 进入报告的命令一律经过 `DiagRedact.command`：`AUTH` 末参、`HELLO ... AUTH user pass`
  的密码位置替换为 `<redacted-secret>`；URL userinfo 同样脱敏。
- 报告模型只含 JSON 原生类型（Hash/Array/String/Number/Boolean/nil），不含连接对象。

## 本环境的执行记录

当前执行沙箱（macOS Seatbelt）拒绝 `bind(2)`（Ruby/Python 均复现 `Errno::EPERM`），
因此无法在此生成纯 TCP 报告；`auto` 自动降级为 `Socket.pair` 彩排，三场景在
Ruby 3.3.12（`.feedback` 离线环境）与系统 Ruby 4.0.7 下均 **31/31 断言通过**
（见 `out/db-attribution-report.md`）。彩排中配置合并、`RedisClient` 连接初始化、
prelude 流水线、RESP3 编解码、Sentinel 发现/`reset`/重试与 A→B 重连全部是真实库代码，
仅 L4 传输由环回 TCP 换成 `socketpair`，地址端口为拓扑逻辑端口/路由键。

在允许本地绑定的环境（或普通开发机）执行 `./diagnostics/run.sh run`（或
`ruby diagnostics/db_attribution_diagnostic.rb run`）即会用真实 `TCPServer`/`TCPSocket`
重跑并覆盖 `out/db-attribution-report.*`，届时 `ADDR-CROSSCHECK-*` 断言会用客户端四元组与
替身 `accept` 的本地/对端地址做内核级互证。若在 Codex 沙箱中运行，可由用户在设置中开启
`sandbox.network.allowLocalBinding: true`（无需重启）后重跑。
