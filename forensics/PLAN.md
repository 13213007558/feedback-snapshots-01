# 批准的取证计划：APScheduler 恢复后归档作业的触发合并审计

- 案件/任务编号：`FB-20261208-WORK-57437`（题面 UID 57437）
- 计划版本：`plan-v1`（取证基线，批准后只追加证据记录，不回改结论）
- 审计对象：本仓 APScheduler 4.x 源码（种子提交 `f614f0452da0b9e4fc2c2da5a9f55df7cfca5f18`，
  对应上游 `agronholm/apscheduler` `a37e6c970419a29588818dd91bd2052776849b2b`）
- 取证边界：**只读引用** `src/apscheduler/` 与 `tests/` 中的既有契约；不修改任何上游源码、
  不修改既有测试。所有实验代码与产物落在 `forensics/` 下。
- 配套报告：`forensics/AUDIT_REPORT.md`（由 `forensics/reproduce.py` 依据实跑结果生成）
- 只读证据记录：`forensics/evidence/forensic-record-57437.json`（密封后 `chmod 0444`），
  清单哈希：`forensics/evidence/MANIFEST.sha256`

## 1. 审计问题

一次 APScheduler 调度器停机恢复后，审计人员看到一条归档作业（schedule
`archive-hourly-57437`，任务 `archive_job:archive_hourly_archive`）。需要回答：

1. 停机窗口内触发器原计划了哪几个时点（三次触发）？
2. 恢复处理时这些时点如何被 `CoalescePolicy` 合并？保留最早（`earliest`）与
   保留最晚（`latest`，亦是本仓默认策略）分别让哪一个时点真正进入作业队列？
3. 抖动（`max_jitter`）加到哪个阶段？触发器原时间与入队作业的可执行时间如何区分？
4. 哪一个时点因起始期限（Job 的 `start_deadline = 抖动后可执行时间 + misfire_grace_time`）
   在恢复时刻已经过期而不能执行？
5. 合并后调度器记录的 `last_fire_time` 与下一次计划时间 `next_fire_time` 是什么？
   报告必须能逐笔对账到数据存储中的实际队列与事件流。

## 2. 时点证据分类法（三类状态，各有依据）

对停机窗口内的每个触发器原时点 `T_k`，按真实代码阶段赋予且仅赋予一个审计状态：

| 状态 | 含义 | 成立依据（必须同时具备） |
| --- | --- | --- |
| `合并保留` (retained) | 该时点被所选 `CoalescePolicy` 选中，物化为一条 `Job` 进入数据存储队列 | `Job.original_scheduled_time == T_k`（`Job.scheduled_fire_time - Job.jitter`）+ 对应 `JobAdded` 事件 + `merge-*` 运行后 `data_store.get_jobs()` 队列快照 |
| `合并省略` (omitted) | 该时点在恢复枚举中被算出、但被合并策略折叠，没有生成 `Job` | 恢复循环枚举分支（`_schedulers/async_.py` 中 `all`/`latest`/`earliest` 三分支）+ `all` 对照运行中存在同 `T_k` 的作业 + 本策略运行队列中无对应 `JobAdded`/Job |
| `未确认` (unconfirmed_deadline) | 该时点虽被保留入队，但作业在 worker 获取阶段因 `start_deadline` 已过被判定 `missed_start_deadline` 丢弃，归档函数未被调用，执行结果无法确认成功 | `JobReleased.outcome == missed_start_deadline` 且 `started_at is None`（或 `acquire_jobs` 的截止丢弃路径）+ `start_deadline < 固定恢复时钟 R` 的算术证据 |

分类以**实际运行产物**为准，源码行号仅用于解释机制；任何结论都能在
`forensics/out/evidence-bundle.json` 与 `forensics/out/event-ledger.jsonl` 中找到对应记录。

## 3. 固定时钟时间线（全部 UTC，确定性）

| 量 | 值 | 说明 |
| --- | --- | --- |
| 计划锚点/首个触发 `T1` | `2026-12-07T21:07:00Z` | `IntervalTrigger(hours=1, start_time=T1)` 首次 `next()` 返回 `start_time`（`triggers/interval.py:73-75`），即加 schedule 时持久化的 `next_fire_time`（`_schedulers/async_.py:551`） |
| 第二次触发 `T2` | `2026-12-07T22:07:00Z` | 停机期间 |
| 第三次触发 `T3` | `2026-12-07T23:07:00Z` | 停机期间最后一个到期点 |
| 恢复固定时钟 `R` | `2026-12-08T00:00:00Z` | 替换 `async_`/`memory`/`_structures` 三模块的 `datetime.now`；`acquire_schedules` 以 `next_fire_time <= now` 判定到期 |
| 下一次计划 `T4` | `2026-12-08T00:07:00Z` | 枚举中第一个严格晚于 `R` 的触发值，写入释放后的 `Schedule.next_fire_time`（不含抖动） |
| 确定性抖动 `J` | `+17.500 s` | 桩替换 `random.uniform` 为常量（与上游 `tests/test_schedulers.py` 的 `test_jitter` 同一手法）；`max_jitter=30s`，且 1 小时间隔使抖动钳制不生效 |
| 误火宽限 `G` | `2 h` | `add_schedule(..., misfire_grace_time=timedelta(hours=2))`，成为每个 Job 的 `start_deadline` 锚 |

派生的可执行时间与起始期限：

| 原时点 | 可执行时间 `E_k = T_k + J`（`Job.scheduled_fire_time`，含抖动） | 起始期限 `D_k = E_k + G`（`Job.start_deadline`） | 与 `R=00:00:00` 比较 |
| --- | --- | --- | --- |
| `T1 21:07:00` | `21:07:17.500` | `2026-12-07T23:07:17.500` | `D1 < R`（已过期 52m42.5s）→ 阻断 |
| `T2 22:07:00` | `22:07:17.500` | `2026-12-08T00:07:17.500` | `D2 > R`（余 7m17.5s）→ 可执行 |
| `T3 23:07:00` | `23:07:17.500` | `2026-12-08T01:07:17.500` | `D3 > R` → 可执行 |

设计要点：三次触发中**恰好 `T1`** 的起始期限在恢复时刻已过；`T2/T3` 仍在期限内。
因此两种合并策略会导向不同的实际结局——`earliest` 保留 `T1` → 入队后被截止门禁丢弃；
`latest` 保留 `T3` → 入队并由 worker 真实执行归档。`all` 对照让三个时点各生成一个 Job，
一次性暴露三种处置。

## 4. 实验矩阵（`forensics/reproduce.py` 自动执行，全部使用真实 APScheduler 代码）

每个场景使用独立的 `MemoryDataStore` + `LocalEventBroker` + `AsyncScheduler`，
固定时钟与确定性抖动对所有场景一致；事件流全量记录到 `event-ledger.jsonl`。

| 运行 | `coalesce` | `role` | 目的 | 预期 |
| --- | --- | --- | --- | --- |
| `merge-all` | `all` | `scheduler` | 证明触发器恰好枚举 `T1/T2/T3`，并固化三个队列作业的原时间/抖动/期限 | 队列 3 个 Job：原时间 `[T1,T2,T3]`；`next_fire_time=T4`；`last_fire_time=T3` |
| `merge-earliest` | `earliest` | `scheduler` | 保留最早策略的实际队列对账 | 队列 1 个 Job：原时间 `T1`；`next=T4`；`last_fire_time=T1` |
| `merge-latest` | `latest` | `scheduler` | 保留最晚策略（仓默认）的实际队列对账 | 队列 1 个 Job：原时间 `T3`；`next=T4`；`last_fire_time=T3` |
| `exec-all` | `all` | `both` | 三时点在 worker 阶段的完整结局 | `T1` → `missed_start_deadline`（无 `JobAcquired`、`started_at=None`）；`T2/T3` → `success`，归档函数各执行一次 |
| `exec-earliest` | `earliest` | `both` | 验证“保留最早”命中过期起始期限 | 唯一 Job（原 `T1`）→ `missed_start_deadline`；归档函数 0 次执行 |
| `exec-latest` | `latest` | `both` | 验证“保留最晚”真实入队并执行 | 唯一 Job（原 `T3`）→ `success`；归档函数记录 1 次执行，`started_at=R` |

`scheduler` 角色只处理 schedule、不运行 Job（与上游 `tests/test_schedulers.py::test_coalesce_policy`
同法），因此 `get_jobs()` 即合并后、worker 介入前的“实际队列”；`both` 角色用于对账
获取/执行/截止结局。

## 5. 对账契约

报告中的每一行结论都必须可由以下任一产物复核：

- `out/evidence-bundle.json`：六次运行的队列快照、释放后 schedule 状态、事件计数、
  归档执行记录、源码依据、内置断言结果。
- `out/event-ledger.jsonl`：全量事件（`TaskAdded/ScheduleAdded/SchedulerStarted/
  JobAdded/JobAcquired/JobReleased/SchedulerStopped`），每条带序号与固定时钟读数。
- `evidence/forensic-record-57437.json`：密封取证记录（时间线、处置台账、断言、
  源文件与产物 SHA-256）。
- `evidence/MANIFEST.sha256`：`shasum -a 256 -c evidence/MANIFEST.sha256` 可校验。

复现命令（仓库根目录）：

```sh
.venv/bin/python forensics/reproduce.py
shasum -a 256 -c forensics/evidence/MANIFEST.sha256   # 在 forensics/ 目录内执行
```

脚本内置不变量断言（队列数量、`original_scheduled_time`、抖动、`start_deadline`、
`next_fire_time`、事件结局、归档执行次数），任一不符即以非零码退出。

## 6. 只读记录约定

- `PLAN.md` 与 `AUDIT_REPORT.md` 为叙述性产物；`evidence/forensic-record-57437.json`
  为只读取证记录，生成并校验后由审计流程 `chmod 0444` 密封。
- 复现脚本重跑时会先把记录权限恢复为可写再覆盖，保证实验可重复；密封状态不影响复现。
- 不向 `src/`、`tests/` 写入任何内容；本计划与证据包是对上游只读源码的外部取证。

## 7. 只读取证记录附着（plan-v1 执行后追加）

本计划批准的取证执行已完成，证据记录作为本计划的只读附件固化于：

- 记录：`forensics/evidence/forensic-record-57437.json`
  （含固定时钟时间线、三时点处置台账 `point_ledger`、三类状态锚点 `canonical_triage`、
  39 项内置断言结果、17 个上游源码文件/区段 SHA-256、7 个产物 SHA-256；
  生成后 `chmod 0444` 密封）
- 哈希清单：`forensics/evidence/MANIFEST.sha256`（覆盖计划、README、报告、
  三个脚本、证据束、事件台账与记录本身，共 9 个文件）
- 全量事件台账：`forensics/out/event-ledger.jsonl`（6 次运行的全部 APScheduler 事件）
- 结构化证据束：`forensics/out/evidence-bundle.json`（队列快照、事件、执行记录、断言）
- 审计报告：`forensics/AUDIT_REPORT.md`（由 `reproduce.py` 依据实跑结果生成）

校验方式（在 `forensics/` 目录内）：

```sh
shasum -a 256 -c evidence/MANIFEST.sha256
```

记录中的 `checks_passed=true`、`checks_total=39`；复现实验命令见第 5 节与报告第九节。
本附件只追加证据与哈希，不修改第 1–6 节的计划口径；若重跑脚本，作业 UUID 与生成时间
会刷新，但时间线、策略处置与 39 项不变量断言保持确定性一致，且新记录与新清单重新自洽。
