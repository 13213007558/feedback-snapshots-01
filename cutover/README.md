# T01 跨域 JetStream 在线迁移：业务事件号对账的切换/退回应用

题目 `SS-261208-T01`（nats-io/nats.py，Python + NATS JetStream）。
本目录是交付的迁移应用：三个持续写入方在两个**真实 JetStream 域**
（夹具中的 `old` / `new` 两个 nats 容器，new 经 leafnode 连 old:7422）之间
完成**在线切换 → 对账 → 退回 → 再对账**，全部判据以**业务事件号**核对两个真实
broker，不使用流序号做身份或去重。

## 1. 关键机制结论（均已在真实夹具实测）

- 两个域的流序号空间、发布确认作用域互相独立。旧域流 `REPORT_EVENTS` 的序号
  1..N 与新域新权威流 `REPORT_EVENTS_NEW` 自己分配的序号 1..M 会数值相同但指向
  不同事件；镜像流保留源序号与源消息时间戳（实测逐字一致）。
- 跨域镜像用本仓库 `nats.js.api.StreamSource(external=ExternalStream(api=
  "$JS.<old-domain>.API"))` 建立（与 `nats/tests/test_js.py` 的
  `MirroredDomainBucketsTest` 同构）。镜像流**不绑定主体**。
- leafnode 会桥接核心主体路由：从 new 域客户端向旧主体 `report.events` 发布，
  消息会经 leaf 回到 old 的流（实测回执 `stream=REPORT_EVENTS, domain=old`）。
  因此新权威流使用**独立主体** `report.events.new`，且发布器始终连到当前权威
  对应的 broker。
- 业务身份 = 消息头 `X-Event-Id`（同时写入 body `event_id`），格式
  `<LAB_EXPERIMENT>-w<writer>-<6位序号>`（种子为 `-seed-<i>`）。
  同一事件重试携带相同 `X-Event-Id` 与 `Nats-Msg-Id`：单流在去重窗口内由
  JetStream 去重（实测重复发布返回 `duplicate=true` 与原序号）；跨域/跨流的
  重复与缺失由应用层对账收敛。
- “切换前发出但没拿到回执”的消息按**未知结果**处理：可靠发布用同一业务号幂等
  重试，且每次尝试重新读取当前权威；演练在切换点注入回执丢失（broker 已真实
  落盘，仅客户端丢弃回执）并延迟重试，制造跨越切换点的重送（证据中
  `cross_side_retried_events=6`）。

## 2. 默认拓扑与时间线

| 角色 | 位置 | 流 / 主体 | 说明 |
|---|---|---|---|
| 旧权威 | `LAB_OLD_HOST:4222`，domain `old` | `REPORT_EVENTS` / `report.events` | 预置 24 条历史报表事件，占用序号 1..24；切换前三个 writer 持续写这里 |
| 镜像 | `LAB_NEW_HOST:4222`，domain `new` | `REPORT_EVENTS_MIRROR` | mirror `REPORT_EVENTS`，external API `$JS.old.API`，经 leaf 近实时追赶 |
| 新权威 | 同上 new 域 | `REPORT_EVENTS_NEW` / `report.events.new` | 切换后三个 writer 持续写这里，序号从 1 重新分配 |
| 协调 | 共享 worktree `/work` | `.cutover-run/<LAB_EXPERIMENT>/` | 文件协议：`state/authority.json` 原子切换、`acks/w<peer>.jsonl` 逐次尝试回执、`done/w<peer>.json` 终态、`chaos.json` 故障计划、`controller/*.json` 报告 |

默认时间线（秒，可用环境变量缩短）：建拓扑+种子 → 释放 barrier → 旧域预热
`CUTOVER_WARMUP_S=9` → **切换 old→new** → 镜像滞后闸门（轮询直到落后时间
≤300ms，连续两次）→ 新域正向对账修复 → **退回 new→old** → 旧域窗口
`CUTOVER_ROLLBACK_PRIMARY_S=9` → 停 writer → 全量最终对账与序号碰撞分析 →
写 `controller/verdict.json`，全部检查通过则进程退出码 0。

## 3. 验收命令（在宿主机仓库根目录执行）

每次 `.feedback/lab.py` 调用都会起一对**全新** broker，因此必须用**一次调用**
跑完共享实时状态的完整演练；`--peers` 最多 4。

```sh
# 形态 A（题面形态）：--peers 3 = 三个独立写入容器；peer0 同时运行切换控制器
python3 .feedback/lab.py --peers 3 --seconds 220 -- python -m cutover.lab_entry

# 形态 B：--peers 4 = 三个写入容器(peer0-2) + 独立控制器容器(peer3)
python3 .feedback/lab.py --peers 4 --seconds 220 -- python -m cutover.lab_entry

# 形态 C：单容器内 3 个独立 writer 协程 + 控制器（最便于复现/看日志）
python3 .feedback/lab.py --seconds 220 -- python -m cutover.cli scenario
```

成功时控制器打印 `T01 CUTOVER VERDICT ... ok=True` 与 7 行 `[PASS]`，
`lab.py` 退出码 0；机器可读裁决在工作区
`.cutover-run/<LAB_EXPERIMENT>/controller/verdict.json`（容器内路径
`/work/.cutover-run/...`，挂载回宿主机工作区）。

快速冒烟（短时序，约 40 秒）：

```sh
python3 .feedback/lab.py --seconds 150 -- sh -c \
  'CUTOVER_SEED_COUNT=8 CUTOVER_WARMUP_S=4 CUTOVER_NEW_PRIMARY_S=5 \
   CUTOVER_ROLLBACK_PRIMARY_S=4 python -m cutover.cli scenario'
```

## 4. 验收判据 → verdict 字段

`verdict.json` 的 `checks` 下每项都有布尔 `ok`，顶层 `ok` 为全部与：

- `zero_write_failures`：三个 writer 的 `planned == total_acked_events`、
  `total_failed == 0`、无 `journal_failed_writers`；并记录注入回执丢失数与
  跨域重送事件数。切换期间正常写入零失败。
- `lag_recovered_within_300ms`：`measure_lag` 比较旧源尾消息与镜像尾消息的
  服务器时间戳差（镜像保留源时间），连续两次 `lag_ms <= 300` 才 `ok=true`；
  全部样本在 `controller/lag-samples.jsonl`。
- `forward_cutover_reconcile_new_authority`：切换到新域后，以回执日志
  `acks/*.jsonl` 中所有收到真实 PubAck 的业务号为真值，扫描三个真实流
  （old / mirror / new），把新权威流缺失的事件用**原事件体 + 同一事件号**
  幂等修复发布，重扫后 `missing_after_count=0` 且权威流内无重复业务号。
- `rollback_reconcile_old_authority`：退回旧域后对全量回执集合做同样的
  修复收敛，保证当前权威流（old）包含全部已回执事件。
- `sequence_numbers_keep_distinct_events`：构建镜像与新权威流的
  `seq -> event_id`，统计同序号不同事件号的碰撞；要求
  `sequence_collision_count >= CUTOVER_COLLISION_MIN(=3)` 且碰撞双方事件在
  各自流中真实存在。实测三次运行分别为 761 / 1603 / 2109 / 2671 个碰撞，
  同号同事件为 0（默认时序下）。
- `three_independent_writers`：三个 writer 的 `done/w<0..2>.json` 齐全且
  计数非零；`two_real_brokers`：`LAB_OLD_HOST` 与 `LAB_NEW_HOST` 为不同
  broker 对且所有扫描均为实时 API 读取（`scan_errors=[]`）。

## 5. 实测证据（2026-12-08）

夹具镜像 `feedback-sysstore:20261208`（容器 Python 3.13）+ 工作区
`nats/src` 源码 + `nats:2.11-alpine` 双 broker。归档见 `cutover/evidence/`：

| 形态 | experiment | 回执事件总数 | 写入失败 | 注入丢回执/跨域重送 | 滞后闸门 | 正向修复 | 退回修复 | 同号异事件碰撞 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 快速冒烟(短时序) | `fs28a41f89dbc342a3` | 1236 | 0 | 12 / 0* | 0.0ms | 修 375，缺 0 | 修 475，缺 0 | 761 |
| `--peers 3` 三容器 | `fs9387f6968c574acd` | 2637 | 0 | 7 / 6 | 0.0ms | 修 784，缺 0 | 修 1034，缺 0 | 1603 |
| 单进程默认时序 | `fsd49823967c7a4b02` | 3502 | 0 | 9 / 6 | 0.0ms | 修 1051，缺 0 | 修 1393，缺 0 | 2109 |
| `--peers 4` 独立控制器 | `fs571e436eab594745` | 4416 | 0 | 9 / 6 | 0.0ms | 修 1322，缺 0 | 修 1745，缺 0 | 2671 |

\* 早期短窗口/即时重试版本，跨侧重送为 0；强化窗口锚定与超时延迟后稳定为 6。
每个 tag 目录含 `verdict.json`、两份对账报告、碰撞报告、拓扑、滞后样本与
`chaos.json`；同级 `*.log` 是完整控制台输出。

## 6. 作为可复用应用 / 对接自带 writer

- `python -m cutover.cli setup`：只建拓扑、种子历史并释放 barrier（供外部
  writer 接入）。
- 自带三个写入容器可直接使用 `cutover.publisher.WriterWorker`（按
  `LAB_PEER` 取 peer）或 `ReliablePublisher.publish_reliable(BusinessEvent...)`；
  权威路由由 `cutover.router.AuthorityRouter` 读取
  `.cutover-run/<exp>/state/authority.json`，控制器用
  `CutoverController`（或 `python -m cutover.cli controller`）。
- 任意时刻对真实 broker 对账/修复：

  ```sh
  python -m cutover.cli reconcile --collisions --repair --authority old \
    --run-dir .cutover-run/<LAB_EXPERIMENT>
  python -m cutover.cli lag --watch
  ```

- 配置均可用环境变量覆盖：`CUTOVER_OLD_STREAM`、`CUTOVER_MIRROR_STREAM`、
  `CUTOVER_NEW_STREAM`、`CUTOVER_OLD_SUBJECT`、`CUTOVER_NEW_SUBJECT`、
  `CUTOVER_SEED_COUNT`、`CUTOVER_WARMUP_S`、`CUTOVER_NEW_PRIMARY_S`、
  `CUTOVER_ROLLBACK_PRIMARY_S`、`CUTOVER_LAG_LIMIT_MS`、
  `CUTOVER_LAG_DEADLINE_S`、`CUTOVER_CHAOS`、`CUTOVER_RUN_DIR`。
  broker 连接默认取夹具注入的 `LAB_OLD_HOST/PORT/DOMAIN` 与
  `LAB_NEW_HOST/PORT/DOMAIN`。

## 7. 本地检查（宿主机 `.venv`，无需 broker）

```sh
.venv/bin/python -m pytest cutover/tests -q
ruff check cutover
ruff format --check cutover
```

## 8. 模块结构

- `model.py`：业务事件、尝试记录、JSONL 日志与回执真值集合。
- `config.py`：`RunConfig`（环境变量）与 `RunPaths`（运行目录协议）。
- `broker.py`：一个域一个真实 NATS 连接（带重连/错误回调）。
- `topology.py`：建旧流、跨域 external 镜像、新权威流、种子、滞后测量。
- `router.py`：原子权威状态文件与读取缓存。
- `chaos.py`：切换点回执丢失窗口与每 writer 计数注入器。
- `publisher.py`：幂等可靠发布 + `WriterWorker`（独立连接/日志/终态）。
- `reconcile.py`：全流扫描（按序号仅建索引）、业务号对账、幂等修复、
  序号碰撞分析、日志汇总。
- `coordinator.py`：切换/退回时间线、300ms 闸门、两轮对账、裁决聚合。
- `scenario.py`：单进程三 writer + 控制器的完整场景。
- `lab_entry.py`：`--peers 1/3/4` 容器角色分发。
- `cli.py`：`scenario|setup|writer|controller|lag|reconcile|lab-entry`。
- `tests/`：身份提取、回执真值、路由、故障窗口、碰撞判定的离线单测。
