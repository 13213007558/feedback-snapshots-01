# Redis Client 逻辑库号归因诊断报告

- 生成时间：2026-12-05T16:50:56+00:00
- 运行模式：`socketpair-rehearsal`（Socket.pair(AF_UNIX) 传输彩排（环境禁止 bind 时的等价执行；未发生内核 TCP 拨号））
- 离线复跑：是（仅 127.0.0.1 本地替身 / 进程内 pair）
- 环境：Ruby 3.3.12 (ruby) arm64-darwin25；redis-client 0.31.0
- 加载库文件：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261206-0000/jobs/57278/workspace/lib/redis_client.rb`
- 断言：**31/31 通过**；总体结果：✅ PASS

## 1. 结论（先看这里）

- S1：声明 URL redis://127.0.0.1:16379/2 的路径段 db=2 经 URLConfig#db 进入 Config 合并，最终 config.db=2；驱动拨号目标与 URL host:port 一致，替身线路实测 SELECT 2。
- S2：同一地址（127.0.0.1:16379）、同一 URL(/2)，调用方显式 db: 7 在 Config#initialize 的 `db ||= url_config.db` 中优先，最终 config.db=7，线路实测 SELECT 7。库号差异来自显式 kwarg，而非 URL。
- S3：声明的主 URL 主机是不拨号的占位名（redis://diag-declared-master.invalid:6379/5），其路径 /5 经 SentinelConfig 合并进入 @client_config 并使主客户端 prelude 发送 SELECT 5；真实拨号地址来自 SENTINEL get-master-addr-by-name：先 127.0.0.1:16381（A），故障重连后为 127.0.0.1:16382（B）；A、B 两条连接线路上都实测到 SELECT 5。
- Sentinel 控制连接的 db 被 @extra_config(db: nil) 强制归一化为 0，线路上没有 SELECT；因此“Sentinel 连接的库号”与“被发现主节点连接的库号”是两条不同的配置链。
- 结论：逻辑库号不能一律归因于连接 URL。它是 URL 解析值、调用方显式 db、Sentinel 合并/透传与默认值按固定优先级合并的结果；实际拨号地址在普通模式取自合并后的 host/port，在 Sentinel 模式取自 Sentinel 发现回复并在重连时重新发现。本报告的每条结论都可由事件日志中的 seq 回溯到配置决策、驱动拨号记录或替身 wire 记录。

## 2. 四个被混为一谈的概念与各自来源

| 概念 | 本诊断中的定义 | 可确认来源（报告内证据） |
| --- | --- | --- |
| 声明地址 | 调用方传入的原始配置：URL 字符串、显式 `host:/port:`、`sentinels:` 列表、Sentinel 的 `url:` | 场景记录 `declared_inputs`；`RedisClient::URLConfig` 对 URL 的逐字段解析（scheme/host/port/path/query/db） |
| 配置合并结果 | 库按固定优先级合并后用于建连的 `Config`/`SentinelConfig`（db、host、port、server_key、prelude） | `config_decision` 事件中的 `merge` 轨迹；`plain_merge_trace` / `sentinel_merge_trace`；直接读取合并后 config 的公开 reader |
| 实际拨号地址 | 连接层真正传给 `Socket.tcp(host, port)`（或 pair 彩排的路由目标）的地址 | `DiagnosticConnection#connect` 插桩的 `dial_decision`/`dial` 事件（seq）；TCP 模式另有 `dial_established` 的客户端套接字四元组 |
| 对端独立确认 | 本地套接字替身 accept 到的连接本地/对端地址 | 替身 `accept` 事件（`local_addr`/`peer_addr`，来源标注 accepted socket address），与客户端四元组互证（`ADDR-CROSSCHECK-*` 断言） |
| 交给 Redis 的 SELECT | 替身从 RESP 字节流解析到的初始化命令（含 SELECT 参数） | `wire_command` 事件（按 endpoint+conn 分组，seq 有序）；与 `config.connection_prelude`/`expected_init_commands` 对照 |


## 3. 复跑方式（离线）

```sh
# 常规环境（允许进程 bind 本地端口）：真实 TCP 套接字替身，生成
# diagnostics/out/db-attribution-report.{json,md}
ruby diagnostics/db_attribution_diagnostic.rb run

# 或使用任务锁定的 Ruby 3.3 + 离线 vendored gems 环境：
sh .feedback/ruby-env.sh ruby -Ilib diagnostics/db_attribution_diagnostic.rb run

# 本沙箱禁止 bind/listen 时的等价全流程彩排（Socket.pair，仍走真实库初始化）：
ruby diagnostics/db_attribution_diagnostic.rb rehearsal

# 只核对配置合并与初始化命令（不建连）：
ruby diagnostics/db_attribution_diagnostic.rb trace

# 编解码 / 脱敏 / 合并断言自检：
ruby diagnostics/db_attribution_diagnostic.rb selftest
```

不传参数等价于 `auto`：优先真实 TCP；若 bind 被 EPERM 拒绝（例如当前 Seatbelt 沙箱未开
`sandbox.network.allowLocalBinding`），自动降级为 pair 彩排并写入标准报告名，报告 `mode` 字段如实标注。
报告 JSON 是完整事件日志，Markdown 由同一模型渲染；脚本退出码非 0 表示断言失败。

## 4. 合成拓扑

| 端点 | 角色 | 地址 | 端口来源 | 行为 |
| --- | --- | --- | --- | --- |
| `plain-node` | redis | `127.0.0.1:16379` | pair 逻辑路由键（未 bind） | 常规 RESP 替身 |
| `sentinel` | sentinel | `127.0.0.1:26379` | pair 逻辑路由键（未 bind） | 常规 RESP 替身 |
| `master-a` | redis | `127.0.0.1:16381` | pair 逻辑路由键（未 bind） | 收到 DIAG FAILOVER 即断连（模拟主节点故障） |
| `master-b` | redis | `127.0.0.1:16382` | pair 逻辑路由键（未 bind） | 常规 RESP 替身 |


## 5. 场景：普通连接：URL 路径段 /2 决定 SELECT 2

**声明输入**：`redis://127.0.0.1:16379/2`；无显式 db。

### 5.1 配置合并决策（来源：真实 Config/SentinelConfig 合并）

| 字段 | 值 | 可确认来源 |
| --- | --- | --- |
| URL scheme / ssl | `redis` / false | `URLConfig#initialize` |
| URL host:port | `127.0.0.1:16379` | `URLConfig#host/port`（URI 解析） |
| URL path / query | `"/2"` / `nil` | `URI#path/query` |
| URL 解析 db | 2 | `URLConfig#db`：TCP 先取 path 段，path 为空才取 query `db`（来源 url_path_segment） |
| 调用方显式 db | nil | `Config#initialize(db:)` 关键字 |
| 合并后 db | **2** | `db \|\|= url_config.db` → `Integer(db \|\| 0)` |
| 合并后 host:port | `127.0.0.1:16379` | `host \|\|= url_config.host` / `port \|\|= url_config.port`，缺省 localhost:6379 |
| db 最终来源判定 | `url_db_path_or_query` | 合并轨迹结论 |


合并规则记录：
- Config#initialize 收到 url 后构造 URLConfig；关键字 db 默认 nil，执行 db ||= url_config.db
- 调用方显式传入 db（非 nil）时，URL 解析出的 db 不会覆盖它
- Common#initialize 执行 @db = Integer(db || 0)；仅当 @db != 0 时 connection_prelude 追加 SELECT

### 5.2 库将发送的初始化命令（`connection_prelude` 静态核对）

```text
HELLO 3
SELECT 2
```


本场景断言：

- ✅ `S1-merge-db` 合并后 db 来自 URL 路径段 /2（实际：2）
- ✅ `S1-prelude-select` expected init 包含 SELECT 2（实际：[["HELLO","3"],["SELECT","2"]]）
- ✅ `S1-ping` 真实连接上 PING 返回 PONG（实际：PONG）
- ✅ `S1-wire-select` 替身线路解析到 SELECT 2（实际：conn#1 [["HELLO", "3"], ["SELECT", "2"], ["PING"]]）
- ✅ `S1-wire-order` 初始化顺序为 HELLO 3 后 SELECT 2（实际：[["HELLO","3"],["SELECT","2"]]）
- ✅ `S1-wire-ping` 初始化后收到应用命令 PING（实际：["HELLO","SELECT","PING"]）
- ✅ `S1-dial-target` 驱动实际拨号目标=声明的 URL host:port（实际：["127.0.0.1",16379]）
- ✅ `ADDR-ROUTING-plain-node` pair 彩排：驱动配置目标与 pair 路由端点一致，且替身已 accept 该连接（实际：routed=true, accepted_pair=true）

## 6. 场景：显式 db: 7 覆盖 URL /2：同地址、SELECT 7

**声明输入**：`redis://127.0.0.1:16379/2`；显式关键字 `db: 7`。

### 6.1 配置合并决策（来源：真实 Config/SentinelConfig 合并）

| 字段 | 值 | 可确认来源 |
| --- | --- | --- |
| URL scheme / ssl | `redis` / false | `URLConfig#initialize` |
| URL host:port | `127.0.0.1:16379` | `URLConfig#host/port`（URI 解析） |
| URL path / query | `"/2"` / `nil` | `URI#path/query` |
| URL 解析 db | 2 | `URLConfig#db`：TCP 先取 path 段，path 为空才取 query `db`（来源 url_path_segment） |
| 调用方显式 db | 7 | `Config#initialize(db:)` 关键字 |
| 合并后 db | **7** | `db \|\|= url_config.db` → `Integer(db \|\| 0)` |
| 合并后 host:port | `127.0.0.1:16379` | `host \|\|= url_config.host` / `port \|\|= url_config.port`，缺省 localhost:6379 |
| db 最终来源判定 | `caller_explicit_db_kwarg_wins` | 合并轨迹结论 |


合并规则记录：
- Config#initialize 收到 url 后构造 URLConfig；关键字 db 默认 nil，执行 db ||= url_config.db
- 调用方显式传入 db（非 nil）时，URL 解析出的 db 不会覆盖它
- Common#initialize 执行 @db = Integer(db || 0)；仅当 @db != 0 时 connection_prelude 追加 SELECT

### 6.2 库将发送的初始化命令（`connection_prelude` 静态核对）

```text
HELLO 3
SELECT 7
```


本场景断言：

- ✅ `S2-merge-db` 显式 db:7 覆盖 URL 的 /2（实际：url_db=2, explicit_db=7, final_db=7）
- ✅ `S2-prelude-select` expected init 包含 SELECT 7 而非 SELECT 2（实际：["HELLO 3","SELECT 7"]）
- ✅ `S2-ping` 真实连接上 PING 返回 PONG（实际：PONG）
- ✅ `S2-wire-select-7` 替身线路解析到 SELECT 7（实际：conn#2）
- ✅ `CONTRAST-same-address-diff-db` 同一替身地址上同时存在 SELECT 2(S1) 与 SELECT 7(S2)（实际：endpoint=127.0.0.1:16379, select_values=[2,7]）
- ✅ `S2-dial-same-address` S2 拨号地址与 S1 完全相同（地址相同、库号不同）（实际：["127.0.0.1",16379]）
- ✅ `ADDR-ROUTING-plain-node` pair 彩排：驱动配置目标与 pair 路由端点一致，且替身已 accept 该连接（实际：routed=true, accepted_pair=true）

## 7. 场景：Sentinel 重新发现并切换合成端点 A -> B：端点变化、SELECT 5 不变

**声明输入**：Sentinel 列表 `redis://127.0.0.1:26379`；主声明 URL `redis://diag-declared-master.invalid:6379/5`（占位主机，不拨号）；监控名 `diag-master`；未传显式 `db:`。

### 7.1 配置合并决策（来源：真实 Config/SentinelConfig 合并）

| 字段 | 值 | 可确认来源 |
| --- | --- | --- |
| 声明主 URL | `redis://diag-declared-master.invalid:6379/5` | 调用方传入 `SentinelConfig(url:)` |
| URL 解析 db | 5 | `URLConfig#db`（path /5） |
| URL host:port | `diag-declared-master.invalid:6379`（不用于主节点拨号） | SentinelConfig 只提取 username/password/db/ssl |
| Sentinel 端点 | `127.0.0.1:26379` | `sentinels:` 列表中的 `redis://` URL |
| SentinelConfig 合并后 db | **5** | url 派生 hash `.compact.merge(client_config)`；无显式 db，故取 URL 的 5 |
| 主客户端初始化命令 | `HELLO 3 \| SELECT 5 \| ROLE` | `SentinelConfig#connection_prelude` + `RedisClient#connect` 追加 ROLE |


Sentinel 控制连接（向 Sentinel 发发现命令的连接）配置：

| 控制连接目标 | config.db | expected prelude | 决策说明 |
| --- | --- | --- | --- |
| `127.0.0.1:26379` | 0 | HELLO 3 | Sentinel 控制连接：SentinelConfig 用 @extra_config(db: nil) 覆盖合并后的 db，归一化为 0，不发送 SELECT |


合并规则记录：
- SentinelConfig#initialize: client_config = {url 派生的 username/password/db/ssl}.compact.merge(调用方 kwargs)，显式 db 优先
- 本场景未传显式 db，合并结果 db = URL 路径段 5，并写入 @client_config
- super(**client_config) 使 SentinelConfig 自身 @db = 5；RedisClient#connect 用该 config 生成 HELLO/SELECT 5/ROLE
- 每个 Sentinel 控制连接由 Config.new(**@sentinel_client_config, **@extra_config, url: sentinel) 构造，@extra_config 的 db: nil 覆盖 db=5 → 控制连接 db=0、无 SELECT
- resolve_master 用 SENTINEL get-master-addr-by-name 的回复构造 Config.new(host:, port:, **@client_config)，其 db 同为 5；实际拨号目标取该发现结果，而非声明 URL 的主机
- 重连时 SentinelConfig#retry_connecting? 先 reset 清空 memoized 解析结果，再重新发现地址

### 7.2 库将发送的初始化命令（`connection_prelude` 静态核对）

```text
HELLO 3
SELECT 5
ROLE
```


本场景断言：

- ✅ `S3-merge-db` Sentinel 合并后 db=5（来自声明 URL 路径 /5）（实际：5）
- ✅ `S3-declared-host-not-dialed` 声明 URL 主机是占位名，仅贡献 db；所有拨号目标都是 127.0.0.1 合成端点（实际：["127.0.0.1"]）
- ✅ `S3-sentinel-control-db0` Sentinel 控制连接被 extra_config(db:nil) 归一化为 0 且无 SELECT（实际：dbs=[0], preludes=[["HELLO 3"]]）
- ✅ `S3-sentinel-discovery-wire` Sentinel 替身线路收到 get-master-addr-by-name diag-master（实际：2）
- ✅ `S3-discovery-switch` Sentinel 答复序列 generation1=A、generation2=B（实际：[[1,"127.0.0.1",16381],[2,"127.0.0.1",16382]]）
- ✅ `S3-sentinel-no-select-on-wire` 到 Sentinel 控制连接的线路上没有任何 SELECT（实际：0）
- ✅ `S3-a-prelude` master-a 连接初始化 HELLO/SELECT 5/ROLE 且 PING（实际：conn#1）
- ✅ `S3-b-prelude` master-b 重连初始化同样 HELLO/SELECT 5/ROLE，并收到重放的 DIAG FAILOVER 与 PING（实际：conn#1）
- ✅ `CONTRAST-endpoint-changed-db-same` 主连接拨号序列 A -> B，而两条连接的 SELECT 都是 5（实际：dial_sequence=[["127.0.0.1",16381],["127.0.0.1",16382]], select_on_a=5, select_on_b=5）
- ✅ `S3-failover-trigger` master-a 替身收到 DIAG FAILOVER 后主动关闭，触发库的重连（实际：trigger=seq#35, close=seq#36）
- ✅ `S3-outcomes` A 上 PONG；故障命令在 B 上重放得到 OK；B 上 PONG；client.db=5（实际：ping_on_master_a=PONG, failover_trigger_reply_after_reconnect=OK, ping_on_master_b=PONG, client_db=5）
- ✅ `ADDR-ROUTING-master-a` pair 彩排：驱动配置目标与 pair 路由端点一致，且替身已 accept 该连接（实际：routed=true, accepted_pair=true）
- ✅ `ADDR-ROUTING-master-b` pair 彩排：驱动配置目标与 pair 路由端点一致，且替身已 accept 该连接（实际：routed=true, accepted_pair=true）
- ✅ `S3-sentinel-endpoint-dialed` Sentinel 控制连接确实拨号到 sentinel 替身端口（实际：["127.0.0.1",26379]）

## 8. 断言结果

| ID | 场景 | 断言 | 期望 | 实际 | 结果 |
| --- | --- | --- | --- | --- | --- |
| `S1-merge-db` | S1_plain | 合并后 db 来自 URL 路径段 /2 | 2 | 2 | ✅ |
| `S1-prelude-select` | S1_plain | expected init 包含 SELECT 2 | ["HELLO","3"] | [["HELLO","3"],["SELECT","2"]] | ✅ |
| `S1-ping` | S1_plain | 真实连接上 PING 返回 PONG | PONG | PONG | ✅ |
| `S1-wire-select` | S1_plain | 替身线路解析到 SELECT 2 | plain-node 某连接 | conn#1 [["HELLO", "3"], ["SELECT", "2"], ["PING"]] | ✅ |
| `S1-wire-order` | S1_plain | 初始化顺序为 HELLO 3 后 SELECT 2 | [["HELLO","3"],["SELECT","2"]] | [["HELLO","3"],["SELECT","2"]] | ✅ |
| `S1-wire-ping` | S1_plain | 初始化后收到应用命令 PING | PING | ["HELLO","SELECT","PING"] | ✅ |
| `S1-dial-target` | S1_plain | 驱动实际拨号目标=声明的 URL host:port | ["127.0.0.1",16379] | ["127.0.0.1",16379] | ✅ |
| `ADDR-ROUTING-plain-node` | S1_plain | pair 彩排：驱动配置目标与 pair 路由端点一致，且替身已 accept 该连接 | 127.0.0.1:16379 (socketpair) | routed=true, accepted_pair=true | ✅ |
| `S2-merge-db` | S2_explicit_override | 显式 db:7 覆盖 URL 的 /2 | url_db=2, explicit_db=7, final_db=7 | url_db=2, explicit_db=7, final_db=7 | ✅ |
| `S2-prelude-select` | S2_explicit_override | expected init 包含 SELECT 7 而非 SELECT 2 | SELECT 7 | ["HELLO 3","SELECT 7"] | ✅ |
| `S2-ping` | S2_explicit_override | 真实连接上 PING 返回 PONG | PONG | PONG | ✅ |
| `S2-wire-select-7` | S2_explicit_override | 替身线路解析到 SELECT 7 | plain-node 新连接 | conn#2 | ✅ |
| `CONTRAST-same-address-diff-db` | S2_explicit_override | 同一替身地址上同时存在 SELECT 2(S1) 与 SELECT 7(S2) | endpoint=127.0.0.1:16379, select_values=[2,7] | endpoint=127.0.0.1:16379, select_values=[2,7] | ✅ |
| `S2-dial-same-address` | S2_explicit_override | S2 拨号地址与 S1 完全相同（地址相同、库号不同） | ["127.0.0.1",16379] | ["127.0.0.1",16379] | ✅ |
| `ADDR-ROUTING-plain-node` | S2_explicit_override | pair 彩排：驱动配置目标与 pair 路由端点一致，且替身已 accept 该连接 | 127.0.0.1:16379 (socketpair) | routed=true, accepted_pair=true | ✅ |
| `S3-merge-db` | S3_sentinel_failover | Sentinel 合并后 db=5（来自声明 URL 路径 /5） | 5 | 5 | ✅ |
| `S3-declared-host-not-dialed` | S3_sentinel_failover | 声明 URL 主机是占位名，仅贡献 db；所有拨号目标都是 127.0.0.1 合成端点 | diag-declared-master.invalid 不出现于拨号事件 | ["127.0.0.1"] | ✅ |
| `S3-sentinel-control-db0` | S3_sentinel_failover | Sentinel 控制连接被 extra_config(db:nil) 归一化为 0 且无 SELECT | dbs=[0], preludes=[["HELLO 3"]] | dbs=[0], preludes=[["HELLO 3"]] | ✅ |
| `S3-sentinel-discovery-wire` | S3_sentinel_failover | Sentinel 替身线路收到 get-master-addr-by-name diag-master | >=2 次（首次发现 + 重连重新发现） | 2 | ✅ |
| `S3-discovery-switch` | S3_sentinel_failover | Sentinel 答复序列 generation1=A、generation2=B | [[1,"127.0.0.1",16381],[2,"127.0.0.1",16382]] | [[1,"127.0.0.1",16381],[2,"127.0.0.1",16382]] | ✅ |
| `S3-sentinel-no-select-on-wire` | S3_sentinel_failover | 到 Sentinel 控制连接的线路上没有任何 SELECT | 0 | 0 | ✅ |
| `S3-a-prelude` | S3_sentinel_failover | master-a 连接初始化 HELLO/SELECT 5/ROLE 且 PING | HELLO,3 / SELECT,5 / ROLE + PING | conn#1 | ✅ |
| `S3-b-prelude` | S3_sentinel_failover | master-b 重连初始化同样 HELLO/SELECT 5/ROLE，并收到重放的 DIAG FAILOVER 与 PING | HELLO,3 / SELECT,5 / ROLE + DIAG FAILOVER + PING | conn#1 | ✅ |
| `CONTRAST-endpoint-changed-db-same` | S3_sentinel_failover | 主连接拨号序列 A -> B，而两条连接的 SELECT 都是 5 | dial_sequence=[["127.0.0.1",16381],["127.0.0.1",16382]], select_on_a=5, select_on_b=5 | dial_sequence=[["127.0.0.1",16381],["127.0.0.1",16382]], select_on_a=5, select_on_b=5 | ✅ |
| `S3-failover-trigger` | S3_sentinel_failover | master-a 替身收到 DIAG FAILOVER 后主动关闭，触发库的重连 | failover_trigger + server_close(master-a) | trigger=seq#35, close=seq#36 | ✅ |
| `S3-outcomes` | S3_sentinel_failover | A 上 PONG；故障命令在 B 上重放得到 OK；B 上 PONG；client.db=5 | ping_a=PONG, trigger=OK, ping_b=PONG, client_db=5 | ping_on_master_a=PONG, failover_trigger_reply_after_reconnect=OK, ping_on_master_b=PONG, client_db=5 | ✅ |
| `ADDR-ROUTING-master-a` | S3_sentinel_failover | pair 彩排：驱动配置目标与 pair 路由端点一致，且替身已 accept 该连接 | 127.0.0.1:16381 (socketpair) | routed=true, accepted_pair=true | ✅ |
| `ADDR-ROUTING-master-b` | S3_sentinel_failover | pair 彩排：驱动配置目标与 pair 路由端点一致，且替身已 accept 该连接 | 127.0.0.1:16382 (socketpair) | routed=true, accepted_pair=true | ✅ |
| `S3-sentinel-endpoint-dialed` | S3_sentinel_failover | Sentinel 控制连接确实拨号到 sentinel 替身端口 | ["127.0.0.1",26379] | ["127.0.0.1",26379] | ✅ |
| `SAFETY-no-plaintext-secrets` | GLOBAL | 线路命令日志中没有未脱敏的认证机密 | 0 条 | [] | ✅ |
| `SAFETY-no-connection-secret-fields` | GLOBAL | 报告模型不包含连接对象的 password 等机密字段键 | 无 password 键 | [] | ✅ |


## 9. 拨号与 wire 证据索引

### 拨号事件（驱动插桩）

| seq | 场景 | 事件 | 配置类 | 目标 | config.db | 传输 |
| --- | --- | --- | --- | --- | --- | --- |
| 4 | S1_plain | dial | Config | `127.0.0.1:16379` | 2 | socketpair |
| 12 | S2_explicit_override | dial | Config | `127.0.0.1:16379` | 7 | socketpair |
| 20 | S3_sentinel_failover | dial | Config | `127.0.0.1:26379` | 0 | socketpair |
| 26 | S3_sentinel_failover | dial | SentinelConfig | `127.0.0.1:16381` | 5 | socketpair |
| 38 | S3_sentinel_failover | dial | Config | `127.0.0.1:26379` | 0 | socketpair |
| 44 | S3_sentinel_failover | dial | SentinelConfig | `127.0.0.1:16382` | 5 | socketpair |


### 替身看到的连接与命令（wire 解析）

- 端点 `plain-node` conn#1（socketpair，事件 seq 6–8，3 条命令）：
    - `HELLO 3`
    - `SELECT 2`
    - `PING`
- 端点 `plain-node` conn#2（socketpair，事件 seq 14–16，3 条命令）：
    - `HELLO 3`
    - `SELECT 7`
    - `PING`
- 端点 `sentinel` conn#1（socketpair，事件 seq 22–25，3 条命令）：
    - `HELLO 3`
    - `SENTINEL get-master-addr-by-name diag-master`
    - `SENTINEL sentinels diag-master`
- 端点 `sentinel` conn#2（socketpair，事件 seq 40–43，3 条命令）：
    - `HELLO 3`
    - `SENTINEL get-master-addr-by-name diag-master`
    - `SENTINEL sentinels diag-master`
- 端点 `master-a` conn#1（socketpair，事件 seq 29–34，5 条命令）：
    - `HELLO 3`
    - `SELECT 5`
    - `ROLE`
    - `PING`
    - `DIAG FAILOVER`
- 端点 `master-b` conn#1（socketpair，事件 seq 47–51，5 条命令）：
    - `HELLO 3`
    - `SELECT 5`
    - `ROLE`
    - `DIAG FAILOVER`
    - `PING`

事件总数 52；分类计数：accept=6，config_decision=3，connection_closed=3，dial=6，failover_trigger=1，scenario_boundary=6，sentinel_discovery=2，server_close=1，topology=1，topology_switch=1，wire_command=22。完整机器可读事件见同名 `.json` 的 `event_log`。

## 10. 安全与边界

- 示例不使用认证凭据（`credentials_used=false`）。
- `connection_objects_inspected=false`：诊断不持有/遍历连接对象，不收集其机密字段。
- 插桩范围：仅读取 config.host/port/db/server_key/sentinel? 与已连接套接字的本地/对端地址；未读取 config.password 或连接对象机密实例变量
- 脱敏：命令日志对 AUTH/HELLO AUTH 的密码位置脱敏；URL userinfo 脱敏
- 本报告所有内容均为配置值、命令名/参数（脱敏后）、地址与事件序号；JSON 模型只含 JSON 原生类型。

> **传输说明**：本次报告由 `socketpair-rehearsal` 生成（环境禁止本地 bind）。配置合并、`RedisClient` 连接初始化、prelude 流水线、RESP3 编解码、Sentinel 发现/重置/重试与重连均为真实库代码；仅 TCP 内核拨号替换为 `Socket.pair`。地址列中的端口是拓扑逻辑端口/路由键；在允许 `sandbox.network.allowLocalBinding` 的环境执行 `run` 可获得带客户端四元组与 accept 互证的纯 TCP 记录。

---
_由 `diagnostics/db_attribution_diagnostic.rb` 离线生成；重新运行会覆盖本文件与 JSON。_
