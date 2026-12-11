# Que 双包装迁移（legacy / new）幂等执行方案

Que 升级 ActiveJob 包装形式期间，同一个逻辑作业会以**旧包装**和**新包装**两种
物理表示，同时写入**两个独立 PostgreSQL 实例**（old / new）。一次平滑重载后，
两套表示都开始被工作者处理。本方案保证：

- 同一逻辑作业在换包装后**只有一次有效执行**；
- 参数不同的合法新作业各自独立完结，不会被误判为重复；
- 切换（只写新库/新包装）和回退（只写旧库/旧包装）期间，每个合法请求都有明确回执；
- 取消能对应到原始任务，迟到的旧包装状态不能删除或覆盖它；
- 正常负载下延迟不超过切换前的 1.2 倍。

## 核心思路

逻辑身份用 ActiveJob 的 `job_id`（每次入队唯一）作为**幂等键**，与物理行解耦：

| 概念 | 载体 | 说明 |
| --- | --- | --- |
| 幂等键 | `que_jobs.idempotency_key` | 即 ActiveJob `job_id`，旧/新两种包装写同一个值 |
| 包装 | `que_jobs.packaging` | `legacy` 或 `new` |
| 参数摘要 | `que_jobs.args_digest` | 对真实作业类 + 完整参数做 SHA-256，参数不同摘要必不同 |
| 权威生命周期 | `que_job_ledger` | 每个幂等键一行，状态机 `ready → running → finished/cancelled` |
| 执行证据 | `que_job_runs` | 每个逻辑作业每次执行一行，主键 `(key, run_epoch)` 唯一 |
| 取消栅栏 | `que_job_cancellations` + `fence_epoch` | 单调递增的 epoch，旧 epoch 的迟到状态不生效 |

### 为什么参数不同不会被当成重复

去重的唯一依据是幂等键（`job_id`），不是作业类名。`args_digest` 额外作为护栏：
若同一幂等键被不同参数复用，`Fencer#register` 直接抛 `MismatchedArguments`，
而不是静默合并。两个参数不同的合法入队本就有不同的 `job_id`，因此各自独立完结。

### 为什么两个表示不会都执行

工作者取到任意物理行后，先对 ledger 做一次 compare-and-swap 认领
（`state='ready' → 'running'`，并递增 `run_epoch`）。只有认领成功的那个表示会执行业务；
其余表示认领返回空，被标记为过期抑制，**不运行业务、不删除行**。完成时再次 CAS，
epoch 不匹配的迟到完成（典型为旧包装）影响 0 行。

### 取消栅栏

取消把 ledger 置为 `cancelled` 并把 `fence_epoch + 1`，同时写审计行、把两个库上所有
未结束的物理行置 `expired` 并带上新 epoch。工作者完成前会复查 epoch：取消已发生就不落
finished。任何迟到的旧状态因 epoch 更旧而无法修改结果，且全程只有状态更新、没有 DELETE。

## 目录结构

```
migration/
├── sql/8.up.sql / 8.down.sql      # v8 迁移：幂等列、ledger、runs、cancellations
├── lib/migration/
│   ├── store.rb                   # 单库连接（每线程一连接）、幂等插入、单事务双包装
│   ├── packaging.rb               # 旧/新包装的行列构造、逻辑身份还原、参数摘要
│   ├── fencer.rb                  # 跨库 ledger 状态机、认领 CAS、完成/取消栅栏
│   ├── gateway.rb                 # 双写入口 + 明确回执（:dual/:old/:new 三种模式）
│   ├── store_worker.rb            # 每库一个持久工作线程，连接只握手一次
│   ├── worker.rb                  # SKIP LOCKED 排空、认领执行、抑制重复、条件状态写入
│   ├── canceller.rb               # 带 epoch 的取消并同步全部物理行
│   ├── executor.rb                # 业务分发（按真实 ActiveJob 类）
│   └── schema.rb                  # 用 Que 2.4.1 建 v1..v7 再应用 v8
├── bin/
│   ├── provision                  # 在两个实例上建到 v8
│   ├── smoke                      # 最小端到端冒烟
│   ├── peer_load                  # 多 peer（三路生产者 + 协调工作者）负载演练
│   └── run_tests
└── test/                          # 28 个 Minitest 验收用例
```

## 三种写入模式（覆盖切换与回退）

- `mode: :dual` —— 迁移默认：两个库各写旧、新两包（每库单事务，一次 fsync），两库并行。
- `mode: :old`  —— 回退态：只往 old 库写 legacy 包装。
- `mode: :new`  —— 切换完成态：只往 new 库写 new 包装。

三种模式都返回 `Gateway::Receipt`，包含幂等键、每个物理行所在库与 `que_job_id`、
是否本次插入、参数摘要与耗时，调用方据此得到明确成功/失败回执。

## 运行

环境变量由实验平台提供：`LAB_OLD_HOST/PORT`、`LAB_NEW_HOST/PORT`、`LAB_USER/PASSWORD/DB`。

```bash
# 建表（两个实例到 v8）
ruby -Ilib bin/provision 8

# 验收测试（28 个用例）
ruby test/runner.rb

# 四路独立客户端：1 个协调工作者 + 3 个并发生产者
# 通过 .lab/lab.py --peers 4 启动，见下。
LOAD_SECONDS=8 JOBS_PER_PEER=40 ruby bin/peer_load
```

## 性能结论

两个独立实例各需一次持久化提交，因此空载的单请求微基准只反映线程切换开销，不代表生产。
`test/perf_test.rb` 在 8 路并发、400 个交错请求的稳态负载下测量：双写与单写经历完全相同
的排队条件，第二库写入与第一库并行。稳态中位数延迟比率约 **1.0（≤ 1.2 预算）**，
并对绝对 p95 设了上限防止真实退化。
