# 双 Redis 结果后端跨代完成 Celery chord（迁移演练实验室）

题目 `SS-261208-T11`：一批 Celery 汇总（chord）任务跨过 Redis 结果后端切换点，
部分子任务终态写在旧端、其余写在新端。需要在**写操作不中断**的前提下，按每组
**真实成员与状态核对回执**，保证：

- 同一窗口内发生：成功组最后一个子任务完成、旧端回复丢失后重试、失败组上报；
- 成功组**只产生一次**完整汇总；失败组显示**对应错误**且没有成功输出；
- 两个**真实 Redis**、独立生产端与 worker 全程运行；
- 256 个子任务在两端的**实际结果键与终态对齐**；
- 跨端核对带来的**额外汇总等待 < 500 ms**。

## 1. 为什么朴素做法会失败（与本仓库机制对应）

Celery 5.7 的 Redis 后端把一个 chord 的全部状态放在**单个结果后端实例**里
（`celery/backends/redis.py:969` `on_chord_part_return` 与其中的
`CHORD_PART_RETURN_LUA`）：

- `celery-taskset-meta-<gid>.j`：按 `group_index` 排序的结果 ZSET（或 list）；
- `.d`：`tid:score` 成员去重集合；
- `.s`：chord 大小（`canvas.py` 在发布 header 时 `set_chord_size`）；
- `.c`：回调派发认领 / `done` 标记（`CHORD_CLAIM_EXTEND_LUA`、
  `CHORD_CLEANUP_LUA`）；
- 这些键与 TTL 都属于**当前后端实例**；无原生 chord 的后端才走
  `celery/app/builtins.py:37` 的 `celery.chord_unlock` 轮询。

切换到两个后端后：

1. **汇总一直不出**：每个后端只看到自己那部分 `.j`，各自的
   `readycount == size` 永远不成立（size 是整组大小），没有任何一端派发 body。
2. **相加两个计数会提前完成**：计数的是“part 返回事件”而不是“唯一成员”。
   重试任务（同一 `task_id` 的再次执行，或落在另一代后端上的副本）在新端的
   `.d` 里没有记录，会被当成新成员再计一次；`old_count + new_count >= N`
   在真实最后一个成员尚未写终态时就可能成立，汇总缺项。
3. **重发两次**：旧端回复/触发丢失后重试、chord unlock 重试或重复触发都会
   再次进入完成判定；没有跨进程、跨后端的永久认领时，body 会被派发多次。

## 2. 方案：成员清单 + 双端回执核对 + 永久决策台账

```
                         ┌──────────────────────────────┐
                         │  Plan / Manifest (Redis)      │
                         │  每组 gid、256 个真实 tid、    │
                         │  顺序、期望值、故障锚点         │
                         └──────────────┬───────────────┘
        生产端进程 producer_main        │ 发布前写入
  真实 Celery chord ×2（160 成功 + 96 失败）
                         │
        ┌────────────────┴────────────────┐
        ▼                                 ▼
 Celery worker 进程（prefork×6）     独立 reconciler 进程（20ms 轮询）
 CrossGenerationBackend               Reconciler
  · store_result 按 live gate 路由     · 对每个 tid 用 pipeline 读
    旧/新 Redis 的真实                old/new 两端 celery-task-meta-<tid>
    RedisBackend 写入                  · 只认清单里的唯一成员 + 终态
  · 原始 meta 字节镜像到另一端          · 全部终态才决策（FAILURE 优先）
  · on_chord_part_return 触发核对      · SET NX mig:decision:<gid> 永久认领
    （故障键可丢弃这次触发=回复丢失）   · 认领者恰好派发一次 summary 任务
        │                                 │
        └──────────────┬──────────────────┘
                       ▼
        Aligner 持续/收尾双向复制缺失或分叉的结果键
                       ▼
   两端 Redis：celery-task-meta-<256 tid> 字节一致、终态一致
   证据：mig:decision / mig:summary-runs / summaries.jsonl / events / report
```

关键性质：

- **以真实成员为准，不以计数相加为准**：清单由生产端在提交前生成，成员 id
  显式固定（`mem-<run>-ok-0000…`），核对的是每个 `celery-task-meta-<tid>`
  的真实文档（`status`/`result`/异常字典）。重试只覆盖同一 tid，不会膨胀
  成员集合。
- **写不中断的切换**：两个 Redis 在演练开始前都在线；worker 的
  `CrossGenerationBackend` 每次写入读 `mig:gate:<run>`（`old`/`new`），
  生产端在旧端路由数达到阈值时翻转 gate；任务生产与消费全程不暂停。
  每次写入同时把 Celery 原始 meta 镜像到另一端，aligner 再做收敛修复。
- **恰好一次汇总**：每组一个 `mig:decision:<run>:<gid>`，用
  `SET … NX` 原子认领；只有认领成功者发布确定性 task id
  `summary-<gid>` 的 `miglab.aggregate_summary`。另有
  `mig:dispatched` 发布守卫、summary 任务内 `SET NX` 执行守卫和
  `mig:summary-runs` 执行计数做纵深防御。worker 钩子与独立 reconciler
  是不同进程，靠同一把 Redis 认领互斥。
- **失败组语义**：任一成员为 `FAILURE` 时决策为 `error`，记录清单顺序中
  第一个失败成员的 `tid/exc_type/exc_message`；summary 任务先写错误回执
  （`summaries.jsonl`、`mig:outcome`、`mig:outputs`），再抛出重建的
  `ValueError`，使 Celery 在 `celery-task-meta-summary-<gid>` 留下
  **FAILURE** 终态与对应错误；该组绝不写 `status=ok` 输出。
- **延迟预算**：核对是每组成员键的两次 pipeline GET + 一次 NX 认领，
  本机/实验网络下扫描毫秒级；20 ms 轮询 + 事件钩子双路径。报告记录
  `extra_wait_ms = decided_at - max(成员终态写入时间)`，硬判据 `<500 ms`。

## 3. 同一窗口的故障编排（确定性锚点）

一次运行固定 256 个成员：成功组 `ok-<run>` 160 个（返回下标 0..159，
期望总和 12720），失败组 `fail-<run>` 96 个（返回 1000+i，第 42 号成员
抛出带 `MIGLAB_INJECTED_FAILURE` 与自身 tid 的 `ValueError`）。

时间线（全部由真实进程与真实 Redis 完成，事件写入 `mig:events:<run>`）：

1. 启动旧 Redis（`LAB_OLD_HOST:6379`，旧结果库 db11、broker db12）、
   新 Redis（`LAB_NEW_HOST:6379`，新结果库 db11、协调库 db12）；
   启动 Celery worker 与 reconciler，再启动独立 producer。
2. producer 写清单、gate=`old`；给成功组最后一个成员
   `ok-0159`（额外睡眠 170 ms，保证最后完成）下两个一次性钻头：
   路由钉 `routepin=old`（其终态强制写旧端）与触发丢弃
   `droptrigger=1`（模拟旧端回复/通知丢失，worker 钩子不触发核对）；
   给失败组 42 号下 `routepin=new`（失败上报落在新端）。
3. 提交两个真实 chord（共 256 条成员消息，JSON 序列化，prefork×6）。
4. 当旧端路由回执 ≥ 32，producer 把 gate 翻成 `new` —— 切换在持续写入中
   发生，前后两端都有真实终态（报告断言 `route_counts.old>=1`、`new>=1`）。
5. 最后成功成员在旧端写 SUCCESS；其 chord 钩子被故障键丢弃；
   20 ms 轮询的 reconciler 从双端回执判定整组完成并 NX 认领，
   成功汇总**第一次**发出（此时没有任何重复）。
6. 约 0.7 s 后（“过一会儿”）producer 用**同一 task id** 重新发布受害成员
   （Celery 重试语义），worker 再执行一次（执行计数=2，总执行=257）；
   重复触发与重复核对全部被决策台账拦截，summary 执行计数保持 1。
7. 同一窗口内失败组 42 号的 FAILURE 被核对为 error，产生一次错误汇总；
   报告断言四个锚点（最后成功终态、丢回复、重试发布、失败上报）时间跨度
   ≤ 30 s 且顺序合理。

## 4. 运行方式

### 批量 Linux 夹具（本任务的验收环境，两个真实 Redis 由夹具提供）

在仓库根目录（macOS 宿主）执行：

```sh
.venv/bin/python .feedback/lab.py --seconds 240 -- \
  python3 /work/migration_lab/run_lab.py --timeout 90
```

夹具容器内自带 Celery 5.7.0 / redis-py 8.2.0 / pytest；
`LAB_OLD_HOST=10.4.1.2`、`LAB_NEW_HOST=10.4.1.3` 已注入，
runner 自动使用这两个真实 Redis（db11 结果、db12 broker/协调）。
退出码 0 表示全部判据通过；完整 JSON 报告在共享工作树
`migration_lab/evidence/latest-report.json` 与
`migration_lab/evidence/report-<run_id>.json`，各进程日志在
`migration_lab/runs/<run_id>/logs/`。

### 任意装有 redis-server 的主机（自动拉起两个真实 Redis）

```sh
python3 -m migration_lab.run            # 自动 spawn redis-server（TCP，失败回退 UDS）
# 或指定外部端点：
MIGLAB_OLD_REDIS_URL=redis://h1:6379/11 \
MIGLAB_NEW_REDIS_URL=redis://h2:6379/11 \
python3 -m migration_lab.run
bash migration_lab/run.sh --timeout 90
```

> 本会话的 macOS 沙箱禁止 `bind()`（TCP 与 Unix socket 均 EPERM），
> 因此本机逻辑测试用 `tests/fake_redis.py` 跑；完整双真实 Redis 演练通过
> `.feedback/lab.py` 在 Linux 夹具中执行（已验证该路径可达两个 Redis 7.4）。

### 测试

```sh
.venv/bin/python -m pytest migration_lab/tests/test_core.py -q     # 纯逻辑，6 项
# 夹具内（有 LAB_* 端点）额外跑真实 Redis 集成测试：
python3 -m pytest migration_lab/tests -q
```

## 5. 验收判据 → 证据映射

| 题目要求 | 自动检查（`verify.py`） | 证据字段 |
| --- | --- | --- |
| 两个真实 Redis | `infra.two-real-redis`：PING/版本/PID/端点不同 | `endpoints` |
| 独立生产端与 worker 一直工作 | `processes.independent-producer-worker`：进程存活、worker 日志 ready、producer/reconciler 心跳 | `processes`、`logs/*.log` |
| 256 个子任务 | `plan.256-members`：160+96、tid 唯一；`execution.*`：256 成员各执行、受害成员 2 次、总执行 257 | `metrics.execution` |
| 写不中断、两端都写过 | `migration.both-generations-written`：路由计数 old/new ≥1 | `metrics.route_counts`、事件 `cutover`/`result-stored` |
| 同一窗口三事件 | `window.combined-scenario`：四锚点齐全且跨度 ≤30 s、重试晚于丢回复 | `metrics.window_anchors`、`timeline` |
| 成功组一次完整汇总 | `ok.summary-exactly-once-complete`：决策 total=12720、160 值正确、summary 任务双端 SUCCESS、runs=1、派发事件=1、jsonl/Redis 输出各 1 | 同名 check |
| 按真实成员状态核对 | `ok.receipts-match-manifest`：160 个 tid 双端 meta 状态/值与清单一致 | `migration_lab/runs/<id>/plan.json` |
| 失败组显示对应错误、无成功输出 | `fail.error-and-no-success-output`：error 决策含 bad tid/ValueError/标记；summary 双端 FAILURE 且错误文本匹配；该组 ok 输出为 0；runs=1 | 同名 check |
| 256 键与终态两端对齐 | `alignment.256-keys-and-terminal-states`：256 键双端存在且**字节相同**、终态符合预期；2 个 summary 键也对齐 | `metrics.alignment`、`align` |
| 额外汇总等待 <500 ms | `perf.extra-aggregation-wait-under-500ms`：两组 `extra_wait_ms` 最大值 | `metrics.ok_extra_wait_ms` 等 |

## 6. 代码地图

- `migration_lab/plan.py`：256 成员权威清单与故障锚点。
- `migration_lab/endpoints.py`：LAB_*/MIGLAB_* 端点解析、本地/外部拓扑。
- `migration_lab/store.py`：Redis 键布局、事件日志、Celery meta 解码与错误提取。
- `migration_lab/coordinator.py`：双端回执核对、NX 决策台账、派发恢复、对齐器、轮询循环。
- `migration_lab/backend.py`：`CrossGenerationBackend`（路由写入 + 字节镜像 + chord 钩子）。
- `migration_lab/celery_app.py` / `tasks.py`：真实 Celery app、`miglab.member`、`miglab.aggregate_summary`。
- `migration_lab/producer_main.py`：独立生产端与窗口编排/重试。
- `migration_lab/reconciler_main.py`：独立核对/对齐进程。
- `migration_lab/run.py` / `run_lab.py`：编排与验收入口；`verify.py`：判据与报告。
- `migration_lab/redis_process.py`：无外部端点时拉起两个真实 redis-server。
- `migration_lab/tests/`：FakeRedis 逻辑测试与真实 Redis 集成测试。

## 7. 实测记录（Linux 夹具 + 两个真实 Redis 7.4）

两次独立端到端演练均由 `.feedback/lab.py` 在批量夹具中执行
（每个请求由 worker 拉起一对全新的真实 Redis 容器：旧 `10.4.1.2:6379`、
新 `10.4.1.3:6379`，镜像 `redis:7.4-alpine`；runner 与 worker/producer/
reconciler 为同一容器内的独立进程），`verify.py` 的 11 项判据全部 PASS：

| 指标 | 第 1 次 `lab-20261208-171644-2b2900` | 第 2 次 `lab-20261208-172740-7006a7` |
| --- | --- | --- |
| 总成员 / 唯一 tid | 256 / 256（成功 160 + 失败 96） | 256 / 256 |
| 两端路由写入计数 old/new | 43 / 216 | 35 / 224 |
| 窗口锚点跨度 | 1.808 s | 2.007 s |
| 受害成员执行次数 / 总执行 | 2 / 257 | 2 / 257 |
| 成功组汇总执行次数 / 派发事件 | 1 / 1（total=12720，双端 SUCCESS） | 1 / 1 |
| 失败组 summary 终态 | 双端 FAILURE，错误含 `ValueError`+注入标记+成员 tid | 同左 |
| 256 键双端字节一致 / 终态正确 | 256 / 256，summary 键对齐 | 256 / 256 |
| 额外汇总等待 ok / fail | 12.58 ms / 17.54 ms | 14.78 ms / 10.66 ms |
| 256 键 pipeline 核对扫描最大值 | 16.84 ms | — |

第 1 次的关键时序（UTC，`mig:events`）：切 gate `17:16:46.681` →
最后成功成员 `ok-0159` 旧端终态 `17:16:47.574`、丢回复故障
`17:16:47.575` → 成功决策 NX 认领 `17:16:47.588`（chord-hook 路径，
`extra_wait=12.58ms`）→ 汇总任务成功输出 `17:16:47.901` →
失败组错误输出 `17:16:48.071` → 同 id 重试发布 `17:16:48.289`
→ 重试执行 `17:16:48.290`。重试之后决策台账与执行守卫保证
`mig:summary-runs` 始终为 1，没有第二次汇总。

完整结构化报告：`migration_lab/evidence/report-lab-20261208-171644-2b2900.json`、
`migration_lab/evidence/report-lab-20261208-172740-7006a7.json`
（`latest-report.json` 指向最近一次）；进程日志与 `summaries.jsonl`、
`plan.json` 在 `migration_lab/runs/<run-id>/`。

本地（无服务）逻辑测试：`7 passed`（FakeRedis 覆盖一次认领、重复触发、
失败语义、对齐、延迟与朴素计数相加的提前完成反例）；夹具内
`python3 -m pytest migration_lab/tests -q` 额外执行真实双 Redis 集成测试。
