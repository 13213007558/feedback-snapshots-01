# 取证审计报告：APScheduler 恢复后归档作业的触发合并与入队对账

- 案件编号：`FB-20261208-WORK-57437`（题面 UID `57437`）
- 计划基线：`forensics/PLAN.md`（`plan-v1`，只读取证边界）
- 生成时间（真实墙钟）：`2026-12-07T18:18:43.440247+00:00`
- 被测代码：APScheduler `0.0.post1349`，
  可编辑安装自 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261208-0000/jobs/57437/workspace/src/apscheduler/__init__.py`
- 仓库种子提交：`f614f0452da0b9e4fc2c2da5a9f55df7cfca5f18`
  （上游基线 `a37e6c970419`）
- 固定恢复时钟 `R`：`2026-12-08T00:00:00Z`；全部时间为 UTC
- 内置不变量自检：**全部通过**（39 项）

## 一、审计结论

停机窗口内，归档小时作业 `archive-hourly-57437` 的触发器（`IntervalTrigger(hours=1, start_time=T1)`）
共产生 **三个原时点**：`T1=2026-12-07T21:07:00Z`、`T2=22:07:00Z`、`T3=23:07:00Z`；
恢复时刻 `R=2026-12-08T00:00:00Z` 之后的下一次计划为 `T4=2026-12-08T00:07:00Z`。

- **保留最早（`CoalescePolicy.earliest`）**：恢复循环以持久化的 `next_fire_time=T1`
  为唯一 `fire_times` 种子，枚举到的 `T2/T3` 仅用于推进触发器寻找未来点而被丢弃；
  实际队列中只有 **1 个作业**，其 `Job.original_scheduled_time=T1`，加入确定性抖动
  `+17.5s` 后的可执行时间为 `21:07:17.5Z`，`start_deadline=23:07:17.5Z`。
  该期限在恢复时已过期 52 分 42.5 秒，worker 获取队列时直接判定
  `JobOutcome.missed_start_deadline` 并丢弃——**这个时点入了队，但从未启动，执行未确认**。
- **保留最晚（`CoalescePolicy.latest`，也是本仓 `Schedule.coalesce` 的默认值）**：
  枚举循环用每个到期点覆盖 `fire_times[0]`，最终保留 `T3`；队列中只有 **1 个作业**，
  原时间 `T3=23:07:00Z`，可执行时间 `23:07:17.5Z`，`start_deadline=2026-12-08T01:07:17.5Z`
  在 `R` 之后，作业被 worker 获取并由归档函数真实执行成功（`JobReleased.outcome=success`，
  `started_at=R`）。**真正入队并执行的是 `T3`。**
- **`all` 对照**：三个时点各生成一个作业（原时间 `T1/T2/T3`）。worker 阶段 `T1` 被截止门禁
  丢弃（`missed_start_deadline`，无 `JobAcquired`、`started_at=None`），`T2`、`T3` 依次
  执行成功。这直接证明三次触发真实存在，且“一次因起始期限不能执行”精确落在 `T1`。
- 两种合并策略释放后，调度器的 `next_fire_time` 都回到触发器的下一个**原时间** `T4=00:07:00Z`
  （抖动只作用于作业的可执行时间，不回写计划）；`last_fire_time` 则分别为 `T1`（earliest）
  与 `T3`（latest/all），等于各策略实际保留的 `fire_times[-1]`。

## 二、固定时钟时间线：原时间 vs 抖动后可执行时间 vs 起始期限

抖动被确定性桩固定为 `+17.5s`（复刻上游 `tests/test_schedulers.py::test_jitter` 的
`random.uniform` 桩手法）；`misfire_grace_time=2h`。`start_deadline` 锚定在**抖动后**的
可执行时间上（`_schedulers/async_.py:1029-1034`）。

| 时点 | 触发器原时间 T_k | 抖动 | 可执行时间 E_k=T_k+J（Job.scheduled_fire_time） | 起始期限 D_k=E_k+2h（Job.start_deadline） | R=00:00 时状态 |
| --- | --- | --- | --- | --- | --- |
| T1 | 2026-12-07T21:07:00Z | +17.5s | 2026-12-07T21:07:17.500000Z | 2026-12-07T23:07:17.500000Z | 已过期 |
| T2 | 2026-12-07T22:07:00Z | +17.5s | 2026-12-07T22:07:17.500000Z | 2026-12-08T00:07:17.500000Z | 未到期 |
| T3 | 2026-12-07T23:07:00Z | +17.5s | 2026-12-07T23:07:17.500000Z | 2026-12-08T01:07:17.500000Z | 未到期 |

## 三、机制分阶段与源码依据

合并、抖动、起始期限作用于三个不同阶段，只记最终入队时间会同时丢失被省略时点并误判截止：

| 源码位置 | 机制 | 证据文件哈希前缀 |
| --- | --- | --- |
| src/apscheduler/_enums.py:117-137 | CoalescePolicy.earliest（保留最早）/ latest（保留最晚，默认）/ all（每个时点一个作业） | bfeab80f838f… |
| src/apscheduler/_structures.py:160-177 | Schedule.coalesce 默认 latest；max_jitter 字段 | 43670be718d8… |
| src/apscheduler/_structures.py:261-327 | Job.scheduled_fire_time 含抖动、Job.jitter、Job.original_scheduled_time=原时间、Job.start_deadline | 43670be718d8… |
| src/apscheduler/_enums.py:55-88 | JobOutcome.missed_start_deadline 语义：超过 scheduled time + misfire grace 才启动 | bfeab80f838f… |
| src/apscheduler/triggers/interval.py:73-82 | IntervalTrigger.next() 状态化枚举；首次返回 start_time，之后每次加一个 interval | ca0ae1acc16e… |
| src/apscheduler/_schedulers/async_.py:551 | add_schedule 用 trigger.next() 的结果初始化 Schedule.next_fire_time | d44dfe1c833f… |
| src/apscheduler/datastores/memory.py:144-173 | acquire_schedules 以 next_fire_time <= now 判定到期，未来排程之后的 schedule 直接停止扫描 | 2e8e925d54fe… |
| src/apscheduler/_schedulers/async_.py:967-995 | 恢复枚举：fire_times 以持久化 next_fire_time 为种子；all 追加、latest 覆盖为最新、earliest 保留种子 | d44dfe1c833f… |
| src/apscheduler/_schedulers/async_.py:998-1034 | 按 max_jitter 计算确定性/随机抖动并加到可执行时间；start_deadline=抖动后时间+misfire_grace_time | d44dfe1c833f… |
| src/apscheduler/_schedulers/async_.py:1036-1061 | 构造 Job 并 await data_store.add_job 入队；生成 ScheduleResult(last_fire_time=fire_times[-1], next_fire_time) | d44dfe1c833f… |
| src/apscheduler/datastores/memory.py:175-196 | release_schedules 回写 last_fire_time/next_fire_time 并发布 ScheduleUpdated | 2e8e925d54fe… |
| src/apscheduler/datastores/memory.py:212-223 | add_job 写入 _jobs_by_id 实际队列并发布 JobAdded | 2e8e925d54fe… |
| src/apscheduler/datastores/memory.py:236-299 | acquire_jobs：start_deadline < now 的作业直接生成 missed_start_deadline 结果并释放（不入执行） | 2e8e925d54fe… |
| src/apscheduler/datastores/memory.py:301-336 | release_job 将作业移出队列并发布 JobReleased（含 outcome 与 scheduled_start） | 2e8e925d54fe… |
| src/apscheduler/_schedulers/async_.py:1174-1183 | _run_job 启动前再次用固定/真实时钟核对 start_deadline | d44dfe1c833f… |
| tests/test_schedulers.py:585-639 | 上游 test_coalesce_policy 以相对时间断言 all=4 作业、earliest=最早点、latest=最晚点 | 1b97e50c9d99… |
| tests/test_schedulers.py:680-737 | 上游 test_jitter 用 mocker 固定 random.uniform，断言 scheduled_fire_time=原时间+抖动且 original_scheduled_time 还原 | 1b97e50c9d99… |

关键阶段链路（本仓真实代码，未改动）：

1. **到期判定**：`MemoryDataStore.acquire_schedules` 以 `schedule.next_fire_time <= now`
   取到期 schedule（`src/apscheduler/datastores/memory.py:151`）。
2. **枚举与合并**：`_process_schedules` 先放 `fire_times=[schedule.next_fire_time]`
   （`src/apscheduler/_schedulers/async_.py:971`），再反复调用有状态的
   `IntervalTrigger.next()`（`src/apscheduler/triggers/interval.py:73`）枚举后续点，
   直到返回 `None` 或晚于固定时钟 `R` 的 `T4`（`async_.py:987`）。`all` 追加、
   `latest` 覆盖 `fire_times[0]`（`async_.py:992-995`）；`earliest` 无分支，
   种子 `T1` 即保留值。
3. **抖动**：对每个保留的 `fire_time` 计算 `random.uniform(0, max_jitter)` 并
   `fire_time += jitter`（`async_.py:1026-1029`）；作业同时保存 `jitter` 与含抖动的
   `scheduled_fire_time`，`Job.original_scheduled_time` 属性用二者相减还原原时间
   （`src/apscheduler/_structures.py:321`）。
4. **入队**：`Job` 经 `data_store.add_job` 写入 `_jobs_by_id` 并发布 `JobAdded`
   （`src/apscheduler/datastores/memory.py:212`）。本报告队列行来自带快照的
   `ForensicMemoryStore.add_job` 子类，与 `scheduler.get_jobs()` 队列快照一致。
5. **起始期限门禁**：worker `acquire_jobs` 对 `job.start_deadline < now` 的作业直接构造
   `missed_start_deadline` 结果并 `release_job`（`memory.py:253-261`、`301-336`），
   作业不会被获取（无 `JobAcquired`）；`_run_job` 启动前还有一次同样的复核
   （`async_.py:1176-1183`）。
6. **计划回写**：`release_schedules` 把 `ScheduleResult.last_fire_time/next_fire_time`
   写回 schedule 并发布 `ScheduleUpdated`（`memory.py:186-196`）。

## 四、实际队列对账（合并后、worker 介入前）

`merge-*` 三个运行使用 `role=SchedulerRole.scheduler`（只处理 schedule、不跑作业），
因此下表就是恢复合并写入数据存储的**实际队列**；队列作业数与 `JobAdded` 事件数、
`get_jobs()` 快照三者一致（见第六节自检）。

| 运行 | 策略 | 队列 Job ID | 原时间（original_scheduled_time） | 入队可执行时间（含抖动） | jitter | start_deadline | get_jobs 队列长度 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| merge-all | all | 5b010d38… | 2026-12-07T21:07:00Z | 2026-12-07T21:07:17.500000Z | 17.5s | 2026-12-07T23:07:17.500000Z | 3 |
| merge-all | all | 2b58296b… | 2026-12-07T22:07:00Z | 2026-12-07T22:07:17.500000Z | 17.5s | 2026-12-08T00:07:17.500000Z | 3 |
| merge-all | all | d34d4718… | 2026-12-07T23:07:00Z | 2026-12-07T23:07:17.500000Z | 17.5s | 2026-12-08T01:07:17.500000Z | 3 |
| merge-earliest | earliest | fba6f555… | 2026-12-07T21:07:00Z | 2026-12-07T21:07:17.500000Z | 17.5s | 2026-12-07T23:07:17.500000Z | 1 |
| merge-latest | latest | b5f65bc4… | 2026-12-07T23:07:00Z | 2026-12-07T23:07:17.500000Z | 17.5s | 2026-12-08T01:07:17.500000Z | 1 |

## 五、worker 结局对账（获取 / 执行 / 截止）

`exec-*` 三个运行使用 `role=SchedulerRole.both`，事件流逐笔记录 `JobAdded →
JobAcquired → JobReleased`。`started_at` 为 APScheduler 在固定时钟下读到的启动时刻；
截止丢弃路径没有 `JobAcquired` 且 `started_at=None`。

| 运行 | 策略 | Job ID | scheduled_start（含抖动） | JobReleased.outcome | started_at（固定时钟） | 归档函数执行次数 |
| --- | --- | --- | --- | --- | --- | --- |
| exec-all | all | f962fe65… | 2026-12-07T21:07:17.500000Z | missed_start_deadline | —（未启动） | 2 |
| exec-all | all | d66f33d5… | 2026-12-07T22:07:17.500000Z | success | 2026-12-08T00:00:00Z | 2 |
| exec-all | all | 4715e123… | 2026-12-07T23:07:17.500000Z | success | 2026-12-08T00:00:00Z | 2 |
| exec-earliest | earliest | 5b9e8f83… | 2026-12-07T21:07:17.500000Z | missed_start_deadline | —（未启动） | 0 |
| exec-latest | latest | 9bc8cd59… | 2026-12-07T23:07:17.500000Z | success | 2026-12-08T00:00:00Z | 1 |

归档函数 `archive_job.archive_hourly_archive` 通过 `current_job` 上下文记录了每次真实执行
对应的原时点；`exec-latest` 记录 1 次（`T3`），`exec-all` 记录 2 次（`T2`、`T3`），
`exec-earliest` 记录 0 次（`T1` 在获取阶段被丢弃）。明细见
`out/evidence-bundle.json` 的 `results_by_name.<运行名>.executions`。

## 六、三个时点的处置矩阵与三类证据台账

矩阵单元格格式为 `策略处置/worker 结局`；`omitted` 表示合并省略（无 Job），
`retained` 表示合并保留（物化为 Job）。

| 时点（原时间） | all 对照结局 | earliest 策略 | latest 策略 | 起始期限在 R 时 |
| --- | --- | --- | --- | --- |
| T1 21:07 | missed_start_deadline | retained/missed_start_deadline | omitted | expired_before_recovery |
| T2 22:07 | success | omitted | omitted | open_at_recovery |
| T3 23:07 | success | omitted | retained/success | open_at_recovery |

审计要求的三类时点各有独立依据：

| 审计状态 | 锚定时点 | 证据运行 | 依据（产物 + 源码契约） |
| --- | --- | --- | --- |
| 未确认（起始期限阻断） | T1 2026-12-07T21:07:00Z | exec-earliest（并见 exec-all） | earliest 策略保留的作业 fba6f555-c27d-485e-bf47-12ab39674b4a（原时间 T1，可执行 2026-12-07T21:07:17.500000+00:00，start_deadline 2026-12-07T23:07:17.500000+00:00）在 R=2026-12-08T00:00:00+00:00 时已过期；事件 JobReleased(5b9e8f83) outcome=missed_start_deadline、started_at=None、无 JobAcquired；依据 src/apscheduler/datastores/memory.py:253-261 的截止丢弃分支与 src/apscheduler/_enums.py:67-70 的结局定义；归档函数零执行。 |
| 合并省略 | T2 2026-12-07T22:07:00Z | merge-earliest 与 merge-latest（并由 merge-all 对照证实） | 恢复枚举确实算出 T2：all 对照队列中存在作业 2b58296b-fdf4-4526-9afa-20106fc3d8f8（original_scheduled_time=2026-12-07T22:07:00+00:00）；但 earliest 运行队列仅含 T1 作业、latest 运行队列仅含 T3 作业，二者均无 T2 的 JobAdded；依据 src/apscheduler/_schedulers/async_.py:992-995 的合并分支（all 追加 / latest 覆盖；earliest 无保留分支、种子 fire_times[0]=T1）。 |
| 合并保留 | T3 2026-12-07T23:07:00Z | merge-latest + exec-latest（批准计划采用仓默认 latest） | latest 策略把 fire_times[0] 最终覆盖为 T3，队列作业 b5f65bc4-9f64-4469-9f40-7d41ee43bc29 的 original_scheduled_time=2026-12-07T23:07:00+00:00、scheduled_fire_time（含 +17.5s 抖动）=2026-12-07T23:07:17.500000+00:00、start_deadline=2026-12-08T01:07:17.500000+00:00 晚于 R；JobReleased 9bc8cd59 outcome=success、started_at=2026-12-08T00:00:00+00:00；归档函数执行记录原时点=T3。 |

逐时点、逐策略的 Job ID、事件结局与执行记录完整保存在
`out/evidence-bundle.json` 的 `point_ledger` 与 `results_by_name` 各运行记录中；
全量事件在 `out/event-ledger.jsonl`（每行含运行名、序号、固定时钟读数与完整事件字段）。

## 七、下一次计划时间对账

| 运行 | 策略 | Schedule.last_fire_time（回写） | Schedule.next_fire_time（下一次计划） | 触发器内部枚举状态 |
| --- | --- | --- | --- | --- |
| merge-all | all | 2026-12-07T23:07:00Z | 2026-12-08T00:07:00Z | 2026-12-08T00:07:00Z |
| merge-earliest | earliest | 2026-12-07T21:07:00Z | 2026-12-08T00:07:00Z | 2026-12-08T00:07:00Z |
| merge-latest | latest | 2026-12-07T23:07:00Z | 2026-12-08T00:07:00Z | 2026-12-08T00:07:00Z |

六个运行的 `next_fire_time` 均为 `T4=2026-12-08T00:07:00Z`——触发器原时间、不含抖动；
这与“抖动只加在每个 Job 的可执行时间上”的代码路径一致。`earliest` 的 `last_fire_time=T1`
而触发器内部状态已推进到 `T4`，二者分别对应“审计保留的合并点”和“触发器枚举游标”，
取证时不应混为一谈。

## 八、内置不变量自检

| 检查项 | 结果 | 明细 |
| --- | --- | --- |
| timeline_three_points_ordered_before_recovery | PASS | 2026-12-07T21:07:00+00:00 < 2026-12-07T22:07:00+00:00 < 2026-12-07T23:07:00+00:00 < R=2026-12-08T00:00:00+00:00 < 2026-12-08T00:07:00+00:00 |
| deadline_gate_exactly_t1_expired | PASS | D1=23:07:17.5Z expired; D2=00:07:17.5Z and D3=01:07:17.5Z open at R |
| jitter_distinction_original_vs_executable | PASS | every executable time = original + 17.5s deterministic jitter |
| merge-all_queue_job_count | PASS | jobs=3 expected=3 |
| merge-all_retained_original_times | PASS | originals=['2026-12-07T21:07:00+00:00', '2026-12-07T22:07:00+00:00', '2026-12-07T23:07:00+00:00'] expected=['2026-12-07T21:07:00+00:00', '2026-12-07T22:07:00+00:00', '2026-12-07T23:07:00+00:00'] |
| merge-all_jitter_recorded | PASS | jitter_seconds=[17.5, 17.5, 17.5] |
| merge-all_executable_equals_original_plus_jitter | PASS | scheduled_fire_time == original + jitter |
| merge-all_start_deadline_anchored_on_executable | PASS | start_deadline = scheduled_fire_time + 2h |
| merge-all_get_jobs_snapshot_matches_add_queue | PASS | snapshot=3 enqueued=3 |
| merge-all_next_fire_time_is_T4_original | PASS | next=2026-12-08T00:07:00+00:00 expected=2026-12-08T00:07:00+00:00 |
| merge-all_last_fire_time_matches_retained | PASS | last=2026-12-07T23:07:00+00:00 expected=2026-12-07T23:07:00+00:00 |
| merge-all_terminal_condition_and_no_error | PASS | terminal=True error=None |
| merge-all_jobadded_event_count_matches_queue | PASS | JobAdded=3 jobs=3 |
| merge-earliest_queue_job_count | PASS | jobs=1 expected=1 |
| merge-earliest_retained_original_times | PASS | originals=['2026-12-07T21:07:00+00:00'] expected=['2026-12-07T21:07:00+00:00'] |
| merge-earliest_jitter_recorded | PASS | jitter_seconds=[17.5] |
| merge-earliest_executable_equals_original_plus_jitter | PASS | scheduled_fire_time == original + jitter |
| merge-earliest_start_deadline_anchored_on_executable | PASS | start_deadline = scheduled_fire_time + 2h |
| merge-earliest_get_jobs_snapshot_matches_add_queue | PASS | snapshot=1 enqueued=1 |
| merge-earliest_next_fire_time_is_T4_original | PASS | next=2026-12-08T00:07:00+00:00 expected=2026-12-08T00:07:00+00:00 |
| merge-earliest_last_fire_time_matches_retained | PASS | last=2026-12-07T21:07:00+00:00 expected=2026-12-07T21:07:00+00:00 |
| merge-earliest_terminal_condition_and_no_error | PASS | terminal=True error=None |
| merge-earliest_jobadded_event_count_matches_queue | PASS | JobAdded=1 jobs=1 |
| merge-latest_queue_job_count | PASS | jobs=1 expected=1 |
| merge-latest_retained_original_times | PASS | originals=['2026-12-07T23:07:00+00:00'] expected=['2026-12-07T23:07:00+00:00'] |
| merge-latest_jitter_recorded | PASS | jitter_seconds=[17.5] |
| merge-latest_executable_equals_original_plus_jitter | PASS | scheduled_fire_time == original + jitter |
| merge-latest_start_deadline_anchored_on_executable | PASS | start_deadline = scheduled_fire_time + 2h |
| merge-latest_get_jobs_snapshot_matches_add_queue | PASS | snapshot=1 enqueued=1 |
| merge-latest_next_fire_time_is_T4_original | PASS | next=2026-12-08T00:07:00+00:00 expected=2026-12-08T00:07:00+00:00 |
| merge-latest_last_fire_time_matches_retained | PASS | last=2026-12-07T23:07:00+00:00 expected=2026-12-07T23:07:00+00:00 |
| merge-latest_terminal_condition_and_no_error | PASS | terminal=True error=None |
| merge-latest_jobadded_event_count_matches_queue | PASS | JobAdded=1 jobs=1 |
| exec_earliest_T1_discarded_missed_start_deadline | PASS | released=[('missed_start_deadline', None)] acquired=0 executions=0 |
| exec_latest_T3_runs_success | PASS | released=[('success', '2026-12-08T00:00:00+00:00')] exec_originals=['2026-12-07T23:07:00+00:00'] |
| exec_all_T1_deadline_T2_T3_success | PASS | outcomes={'2026-12-07T21:07:17.500000+00:00': 'missed_start_deadline', '2026-12-07T22:07:17.500000+00:00': 'success', '2026-12-07T23:07:17.500000+00:00': 'success'} exec=['2026-12-07T22:07:00+00:00', '2026-12-07T23:07:00+00:00'] |
| exec-all_terminal_and_no_error | PASS | terminal=True error=None |
| exec-earliest_terminal_and_no_error | PASS | terminal=True error=None |
| exec-latest_terminal_and_no_error | PASS | terminal=True error=None |

## 九、复现与证据校验

```sh
# 仓库根目录
.venv/bin/python forensics/reproduce.py
cd forensics
shasum -a 256 -c evidence/MANIFEST.sha256
```

- 脚本幂等：重跑会覆盖 `out/` 与报告，并在写密封记录前自动恢复其可写位。
- 脚本内置断言失败时以退出码 1 结束；控制台打印每项 PASS/FAIL。
- 本报告由脚本依据实跑结果生成；数字与 `out/evidence-bundle.json` 同源。

证据文件哈希（完整清单见 `evidence/MANIFEST.sha256`）：

| 文件 | SHA-256 前缀 | 大小 |
| --- | --- | --- |
| PLAN.md | 7e577c8fe4d09c70… | 10075 B |
| README.md | 0ff454eb6d4a23c5… | 1654 B |
| reproduce.py | 8b0a3ac70ce1a8cd… | 55539 B |
| fixed_clock.py | 3753fd8a52e2a64c… | 2596 B |
| archive_job.py | af0eae221dcba3c9… | 1860 B |
| out/evidence-bundle.json | f63de987669383c2… | 65976 B |
| out/event-ledger.jsonl | 42aa0605b9b03b59… | 12858 B |

## 十、取证结论对审计问题的直接回答

1. **停机间哪几个触发时点**：`T1 21:07`、`T2 22:07`、`T3 23:07`（UTC，2026-12-07），
   由 `all` 对照的三个队列作业与 `IntervalTrigger` 枚举序列双重证明。
2. **哪些被合并**：`earliest` 折叠 `T2/T3`，保留 `T1`；`latest` 折叠 `T1/T2`，保留 `T3`；
   合并省略的时点在对应策略运行中没有 `JobAdded`/队列行，其存在性由 `all` 对照与源码分支背书。
3. **哪一个真的入队**：按批准计划所采用的 `latest`（仓默认）策略，唯一入队作业对应 `T3`
   （Job ID 见第四节），且在固定恢复时钟下成功执行；若改用 `earliest`，入队的是 `T1`，
   但该作业因起始期限 `D1` 已过被 `missed_start_deadline` 丢弃，归档未执行——这正是
   “只看最终队列会误判”的反例。
4. **原时间与可执行时间**：所有作业均同时记录 `original_scheduled_time`（触发器原时间，
   如 `T3=23:07:00Z`）与 `scheduled_fire_time`（加 `+17.5s` 抖动后的可执行时间
   `23:07:17.5Z`），差值即 `Job.jitter`。
5. **下一次计划**：`next_fire_time=T4=2026-12-08T00:07:00Z`，与实际队列/事件流逐笔对账一致。
