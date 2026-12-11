# T011 — GoodJob 优雅等待超时后的长期执行归属与双库切流对账

本题对应反馈任务 `feedback-20261210-system-storage-400-T011`（UID 77824）。
场景：GoodJob 两个工作进程在旧 PostgreSQL（`LAB_OLD_HOST`）向另一套 PostgreSQL
（`LAB_NEW_HOST`）在线切流的同一窗口内，出现三类必须按两库真实状态分别定论的业务件：

1. `BIZ-HANDOFF-LONG`：长作业超过允许的后台退出等待，值班回执记录“交棒完成”；
   旧进程（GoodJob `shutdown_timeout=-1` 的真实排空）稍后才写完结果到**旧库**与外部产物；
   切流侧已把同一业务件投递到**新库**并由新 worker 执行，客户端先收到新库的另一份。
2. `BIZ-INFLIGHT-002`：观察窗口内旧作业确实仍在执行（心跳持续），正确动作是原地等它完成，
   不得提前回收或在新库重复投递。
3. `BIZ-ABORTED-003`：专用旧 worker 被 `SIGKILL` 真正中止，`good_jobs.locked_by_id`
   与 `good_job_processes` 遗留，新 worker 只看新库所以无人认领；按 GoodJob 自身的
   进程锁回收路径（`GoodJob::Job.release_process` + 删除失效 `GoodJob::Process`，
   等价 `GoodJob::Process.cleanup`）释放后，由新的旧库 worker 用 `FOR UPDATE SKIP LOCKED`
   接管并恰好完成一次。

另有独立负载角色持续向新库做 GoodJob 入队写 + 裸表写，统计零失败与普通写 P99（阈值 180 ms）。

## 为什么每个 lab 请求都是全新双库

`.lab/lab.py` 经 `laboratory/worker.py` 在 Lima VM 上为每个请求创建一次性
`fs<request16>` 内部网络与两个 `postgres:17-alpine`（`--tmpfs` 数据目录）容器
（old/new，profile `copies=2`），请求结束即删除。因此完整事件重建必须在**一次请求**内
跑完；所有需要保留的证据都写入挂载回工作区的 `tasks/t011/runs/<LAB_EXPERIMENT>/`。

## 目录

- `lib/t011_bootstrap.rb` — 环境/侧别连接、无 Rails 应用时的 `Rails.application` 垫片、
  用仓库 pinned SHA 的官方 install migration 渲染建表、`pg` 快照、JSONL/产物工具。
- `lib/business_jobs.rb` — `T011::Jobs::BusinessJob`（三件业务 + 确定性业务载荷哈希、
  claim/心跳/结果/产品文件）与 `T011::Jobs::LoadPingJob`（负载）。
- `lib/t011_report.rb` — 读取 run 目录，逐业务件对齐旧/新库执行段与外部产物，
  生成 `verdict.json`、`reconciliation.json`、`REPORT.md`。
- `bin/peer.rb` — 角色入口：`smoke|schema|enqueue|worker|new-worker|recover|snapshot|load|report|orchestrate`。
- `bin/lab_submit.py` — 异步提交/轮询助手（与 `.lab/lab.py` 同一邮箱协议，支持 `--peers/--tools-only`）。
- `bin/dbprobe.rb`、`bin/diag.rb` — 连接可见性与单进程领取的排障探针。
- `run.sh` — 主机侧一键复现入口（默认 `PEERS=3 SECONDS=230 TIMING=full`）。
- `runs/<tag>/` — 每次运行的证据：`segments/`（各阶段两库全表 JSON 快照）、
  `artifacts/`（claims/heartbeats/results/products）、`coord/`（ready、enqueue、
  duty-receipt、recovery-reclaim、schema-ready、client ledger）、`events.jsonl`、
  `load-stats.json`、`verdict.json`、`reconciliation.json`、`REPORT.md`、`logs/`。

## 复现（推荐：3 peer，角色容器隔离）

一键脚本（在工作区根目录所在主机执行，内部走 `.lab/lab.py` 邮箱协议）：

```bash
./tasks/t011/run.sh                         # 完整时间档，PEERS=3，SECONDS=230
TIMING=fast SECONDS=170 ./tasks/t011/run.sh # 压缩时间档的端到端机械自检
PEERS=1 ./tasks/t011/run.sh                 # 单 peer 自包含模式（负载为容器内子进程）
```

等价的直接调用：

```bash
python3 .lab/lab.py --peers 3 --seconds 230 -- \
  bash -lc 'cd /work && ruby tasks/t011/bin/peer.rb'
```

三个 peer 容器共享同一次请求 provision 的 old/new PostgreSQL（同一 `LAB_EXPERIMENT` run 目录）：

- peer 0（`LAB_PEER=0`）= 编排器/旧端控制面：建两库 schema、拉起 old-primary
  （队列 `t011-main`，处理 HANDOFF+INFLIGHT，`shutdown_timeout=-1` 真实排空）与
  old-abort（队列 `t011-abort`，专供 ABORTED，随后被 `SIGKILL`）两个真实 GoodJob worker
  子进程；按时间线发信号、写值班回执、做死锁回收与 old-recovery 接管、采集两库快照、出报告。
- peer 1（`LAB_PEER=1`）= 新库 GoodJob worker（`role_new_worker`，队列 `*`）：执行切流副本
  `BIZ-HANDOFF-LONG` 与全部 `LoadPingJob`，写 `coord/new-primary.ready`、5 s 心跳与
  `coord/new-worker-stopped.json`，由 peer 0 的 `coord/stop-new-worker` 屏障通知优雅退出。
- peer 2（`LAB_PEER=2`）= 独立负载容器（`role_load --wait-ready`）：等 schema 屏障后持续
  90 s、15 次/s 向新库做真实 GoodJob 入队写 + `t011_load_health` 裸写，输出
  `load-stats.json`（零失败、P99）。

单 peer 自包含模式（`ruby ... peer.rb orchestrate`，`LAB_PEERS=1`）把 new-primary 与
load 作为编排器容器内子进程运行，约 110 s，便于无多 peer 容量时复现。

组件自检：

```bash
python3 .lab/lab.py --seconds 120 -- \
  bash -lc 'cd /work && ruby tasks/t011/bin/peer.rb smoke --side old'
```

## 终端证实口径

`REPORT.md` 与 `verdict.json` 的每条 PASS 都可回到两类一手证据：

- **旧/新两库执行段**：`segments/old-<phase>.json` 与 `segments/new-<phase>.json`
  是 `good_jobs` / `good_job_executions` / `good_job_processes` /
  `good_job_concurrency_claims` / `t011_load_health` 的逐行快照
  （phase：`checkpoint-a-pre-timeout`、`checkpoint-1-window`、
  `checkpoint-2-after-drain`、`final`）。
- **外部产物**：`artifacts/results/*.result.json` + `artifacts/products/*.product.json`
  （sha256 记入清单并在报告时重算）、`artifacts/heartbeats/*.jsonl`（进程存活跨度）、
  `artifacts/claims/*.claim.json`、`client/ledger.json`（按 business_key 的首达权威副本）、
  `coord/duty-receipt.json`（回执与当时真实状态并排）、
  `coord/recovery-reclaim.json`（回收前后锁行）、`events.jsonl`（带 monotonic 时间戳）。

重新生成报告（不依赖数据库仍在）：

```bash
T011_RUN_ID=<tag> ruby tasks/t011/bin/peer.rb report
```

## 设计取舍

- 不修改 GoodJob 库代码：本题是在线切流的运行处置与对账，pinned 提交
  `12337b55`（v4.24.2 之后）本身具备所需语义——`shutdown_timeout=-1` 默认无限排空、
  SKIP LOCKED 领取、`Process.cleanup`/`release_process` 死锁回收。
- 三个业务件使用真实 ActiveJob + GoodJob 模型与真实 PostgreSQL 行；时间尺度压缩到
  秒级以便单次 lab 请求（≤240 s）完成，但状态转换、锁、执行段、产物与指标全部真实。

## 已验证的完整运行（本工作区实测）

- 命令：`python3 .lab/lab.py --peers 3 --seconds 230 -- bash -lc 'cd /work && ruby tasks/t011/bin/peer.rb'`
  （等价于 `./tasks/t011/run.sh`，`PEERS=3 SECONDS=230 TIMING=full`）
- Run ID / 证据目录：`tasks/t011/runs/fs555ea61d30614fde/`
- 结果：三个 peer 退出码均为 0；`verdict.json` 与 `REPORT.md` 由容器内最终代码生成，
  **35/35 项检查全部 PASS**（`orchestrate-result.json` `overall_pass=true`）。
- 两库坐标（该次请求一次性实例）：旧库 `10.4.2.2:5432`、新库 `10.4.2.3:5432`。
- 关键实测数字：
  - `BIZ-HANDOFF-LONG`：旧侧执行段运行 **18.002 s**，横跨 6 s 退出等待回执（回执时旧进程仍活），
    旧结果晚于新副本（新 `20:53:00.344Z` vs 旧 `20:53:10.239Z` 量级，见报告表格）；
    客户端台账权威副本为 **new/new-primary**，同时保留 old/old-primary 晚到件，两份业务载荷 sha256 相同。
  - `BIZ-INFLIGHT-002`：旧侧原地完成（13.001 s），新库无该业务件行、无新产物。
  - `BIZ-ABORTED-003`：old-abort（pid 22，锁 `46b4424d-…`）被 `SIGKILL`；
    checkpoint-a/1/2 快照中首次执行段始终 `finished_at NULL` 且行锁遗留；
    `coord/recovery-reclaim.json` 记录 `GoodJob::Job.release_process` 回收；
    old-recovery 接管后第二段执行 **12.029 s** 成功；GoodJob 同时把中止段标记为
    `GoodJob::InterruptedError`（`error_event=0`），`good_jobs.executions_count=2`。
  - 独立负载（peer 2）：GoodJob 入队 **1350 次、失败 0**，普通入队写
    **P99 = 2.166 ms**（P95 1.753、max 14.423，阈值 180 ms）；裸表写 1350 次、失败 0、P99 0.262 ms；
    新 worker 执行 `LoadPingJob` 回执 **1350/1350**，`new-final` 中 1350 个 ping 行全部 `finished_at`。
- 复核入口（无需数据库，只读已落盘证据重建报告）：
  `T011_RUN_ID=fs555ea61d30614fde ruby tasks/t011/bin/peer.rb report`
  （在 Linux lab 容器内运行；本仓库 Mac 侧 `.venv/gems` 亦可用 Ruby 3.3 运行）。
