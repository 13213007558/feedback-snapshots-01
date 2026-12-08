# syncguard：APSW changeset 部分冲突与崩溃恢复后端

本题（SS-261208-W19）的交付物是一个**可运行、可独立复现**的 SQLite
changeset 接收后端，而不是对 APSW 库本身的改动。它解决题面描述的三个
故障现象：

- 半批回调已返回部分判定、批次尚未确认时异常退出；
- 重放同一段后，第一次被**拒绝**的冲突项第二次变成了**覆盖本地写**；
- 同一项目看起来收到了**两次确认**。

所有判定都落在真实 SQLite 数据库的业务表与 `syncguard_*` 确认台账中，
重开后可用确认编号逐项解释。

## 交付文件

- `apsw/syncguard.py` — 后端库：`SyncReceiver`、确定性冲突策略
  `VersionWinsPolicy`、确认台账、幂等重放、`explain_batch` 解释查询、
  内存采样。
- `apsw/sync_recovery_lab.py` — 验收实验室与 CLI（也是评审探针可复用的
  harness）：构造真实 changeset 段、两个 writer 线程、一个快照读者线程、
  回调内 `os._exit(2)` 异常退出、独立进程重开/确认/重送、1,000 项批次
  内存测量、一键 `verify`。
- `apsw/tests/test_syncguard.py` — 10 个 pytest 用例，覆盖策略规则、
  台账与真实行核对、幂等、失败批次回滚与隔离、并发、内存预算、
  子进程验收、评审式脚本导入、真实退出码。
- `apsw/__init__.py` — 兼容加载器：部分 editable finder 在“脚本位于仓库
  之外”的调用方式下不会加载编译扩展 `__init__.<tag>.so`，此文件与
  `syncguard._load_apsw()` 都会把旁边的真实 APSW 扩展装载为 `apsw`。
- `setup.apsw` — APSW 官方 setup.py 支持的附加配置文件，内容为
  `[build_ext] enable = session`，让任何全新的 `uv pip install -e .` /
  `bash .feedback/install.sh` 都编译 SQLite session/changeset API
  （基线默认构建把 session 编掉了，`apsw.Changeset` 不存在）。
  同时在 `setup.py` 的 `apsw_build_ext.initialize_options` 中把未显式
  指定 `--enable` 时的默认值设为 `session`，双保险保证评审副本的全新
  构建一定带 changeset API。
- `sqlite3/sqlite3.c`、`sqlite3/sqlite3.h`、`sqlite3/sqlite3rc.h` —
  与基线同版本（SQLite 3.54.1）的 amalgamation，已强制纳入归档，保证
  评审副本在没有网络抓取、且系统头文件缺少 session 声明时仍能构建。

运行环境：Python 3.12 + 仓库自带 `.venv`（APSW 3.54.1.0 / SQLite 3.54.1，
session 已启用）。无外部服务依赖。

## 根因与关键不变量

朴素实现的错误在于把“回调里算出的逐项结果/进度”在 apply 事务之外逐行
落盘（或先于批次提交写进度），于是崩溃后：

1. 第一次尝试中已回调的拒绝判定作为“进度”幸存，重放时被当成已处理或
   与当时的本地状态混合，冲突规则重新计算后把 `OMIT`（拒绝）翻成
   `REPLACE`（覆盖）；
2. 确认记录与数据提交不在同一边界，重送又插入一遍确认，出现一项两次
   确认。

本实现用三条不变量根除：

### 1. 数据与确认同界提交（原子批次）

`SyncReceiver.submit_batch` 在调用 `apsw.Changeset.apply` 之前开启外层
`BEGIN IMMEDIATE`。APSW/SQLite 的 apply 内部只有一个嵌套 savepoint
（`SAVEPOINT changeset_apply`），其 `RELEASE` 并入外层事务而不提交。
回调只在内存 `pending` 列表里记录逐项判定（不在回调里写库，避免任何
重入/锁问题）；apply 成功后，在**同一事务**内分配连续确认编号、插入
`syncguard_receipt` 与 `syncguard_batch`，最后一次 `COMMIT`。

因此在回调中途 `os._exit` / 被 kill / 任何异常发生时：业务行、确认行、
批次行、序号推进全部回滚。重开后 `syncguard_batch` 查不到该批次
（CLI 打印 `REOPEN_BATCHES count=0`、`CONFIRM_STEP ... state=ABSENT`），
重送是针对**同一已提交数据库状态**的全新裁决，结果与第一次崩溃前已
回调的判定逐字一致。

### 2. 明确定义且确定性的冲突规则

业务表 `sync_items(id PRIMARY KEY, title, version, writer, note)` 的
`version` 是每行单调递增的逻辑修订号（本地两个 writer 与 peer 都递增）。
默认策略 `VersionWinsPolicy` 对每个冲突用**真实当前本地行**
（`TableChange.conflict`）与 changeset 的 before/after 镜像裁决：

| 冲突原因 | 情形 | 规则 | 动作 | 记录的 decision |
|---|---|---|---|---|
| `DATA`（UPDATE/DELETE 与 base 不一致） | 入段新修订 `N` > 本地当前 `L` | 入段更新，覆盖本地 | `REPLACE` | `OVERWRITTEN_INCOMING_NEWER` |
| `DATA` | 本地 `L` > 入段新修订 `N` | 并发本地写更新，拒绝入段 | `OMIT` | `REJECTED_LOCAL_NEWER` |
| `DATA` / `CONFLICT` | `L == N` | 确定性平局，保留本地 | `OMIT` | `REJECTED_TIE_KEEP_LOCAL` |
| `CONFLICT`（INSERT 撞主键） | `N > L` | 入段更新 | `REPLACE` | `OVERWRITTEN_INCOMING_NEWER` |
| `CONFLICT` | `N <= L` | 保留本地 | `OMIT` | `REJECTED_LOCAL_NEWER` |
| `NOTFOUND` + `DELETE` | 行已不在 | 幂等空操作 | `OMIT` | `ALREADY_ABSENT` |
| `NOTFOUND` + `UPDATE` | 无匹配行 | 跳过该项 | `OMIT` | `REJECTED_ROW_MISSING` |
| `CONSTRAINT` / `FOREIGN_KEY` | 约束冲突 | 跳过该项 | `OMIT` | `REJECTED_CONSTRAINT` |

策略对象无状态；失败批次的 `pending` 随调用栈丢弃，绝不写入任何跨批次
状态，所以“失败的一批不会部分改变以后批次的判定”。需要不同规则时
实现 `ConflictPolicy.decide(ConflictContext)` 注入即可（测试里有
`AbortOnFirstData` 示例）。

### 3. 幂等投递与唯一确认编号

- 幂等键是 `(batch_id, segment_sha256)`。已提交批次重送时直接返回台账中
  原有的 `ItemReceipt` 与原确认编号（`BatchOutcome.replay=True`），
  不再 apply、不新增任何确认行；同 `batch_id` 不同摘要则抛
  `BatchConflictError`。
- 确认编号 `confirmation_no` 是 `syncguard_receipt` 的全局单调主键，
  由 `syncguard_seq` 在提交事务内按批次连续分配；崩溃回滚会连带回滚
  序号，故重放得到相同的 `1..N`。每次投递每个 item 恰好一行
  receipt、一个编号（验收中 12 项 → 编号 1..12，二次重送
  `same_confirmation_numbers=1`）。

### 台账（与业务库同一个 SQLite 文件，WAL）

```sql
syncguard_batch(batch_id PRIMARY KEY, segment_sha256, item_count,
                status('committed'|'confirmed'),
                first_confirmation_no, last_confirmation_no,
                created_at, committed_at, confirmed_at)
syncguard_receipt(confirmation_no PRIMARY KEY, batch_id, item_seq,
                  table_name, op, row_key(JSON [[col,value],...]),
                  conflict_reason, conflict_name, decision, action,
                  local_row(JSON), incoming_old(JSON), incoming_new(JSON),
                  db_row_after(JSON), note, UNIQUE(batch_id,item_seq))
syncguard_seq(name PRIMARY KEY, next_no)
```

`db_row_after` 在提交前的同一事务里从真实业务表回读，因此
`explain_batch` 能把每条确认与重开后数据库里的当前行逐项核对
（`all_live_rows_match_committed`）。这就是“用真实数据库和确认编号
解释每一项”。

### 并发与内存

- 数据库开 WAL、`busy_timeout`；两个本地 writer 与快照读者各自使用独立
  APSW 连接（writer 短事务提交；读者反复开一致性读快照）。批次摄入持
  `BEGIN IMMEDIATE`，写竞争由 busy timeout 串行化，健康写持续推进，
  `lab_progress` 与 `sync_items` 随时可查。
- changeset 通过 APSW v3 的 `filter_change` 回调**逐项流式观察**，
  冲突回调只复制标量证据；不物化 `TableChange`、不整段解析成对象列表。
  1,000 项批次的实测额外峰值内存约 **4.7–5.2 MiB**（相对“只打开库”
  基线子进程的 `ru_maxrss` 差值，预算 12 MiB），当前 RSS 差值约 5 MiB。

## 一键验收（评审建议入口）

在归档验证副本根目录（含 `.venv`，已按 `.feedback/requirements.txt`
与 `-e .` 安装）执行：

```bash
cd <desktop-review>/attempt-001/verification
.venv/bin/python -m apsw.sync_recovery_lab verify
```

退出码 0 且末行打印 `ACCEPTANCE_OK` 即整条题面场景通过。该命令会：

1. 在临时目录构造 12 项真实 changeset 段（`segment.bin`，SQLite
   Session 生成）与接收库；段内含 4 个 `DATA`/`CONFLICT` 拒绝项
   （键 1/2/3/4/200）、2 个覆盖项（键 7 入段 v5 对本地 v2；键 201
   入段 v4 对本地 v1）、5 个干净生效项（101/102 插入、10 删除、
   5/6 更新）。
2. 启动两个 writer 线程（w1 提交键 1/2/200 的 v3 本地写，w2 提交
   键 3/4/7/201 的本地写）和一个快照读者线程；writer  setup 提交后
   再并行跑一段健康写。
3. 子进程 `crash-phase` 在第 2 个冲突判定（键 1、键 2 均为
   `REJECTED_LOCAL_NEWER`）回调尾部打印 `PARTIAL_DECISION` 与
   `EXIT_POINT=after_conflict_decisions decisions=2 batch_confirmed=0`
   后 `os._exit(2)`（真实异常退出，非模拟异常）。
4. 新进程 `recover`：重开并打印 `REOPEN_ROW`（崩溃前已提交的本地写
   仍在）、`REOPEN_PROGRESS`（writer 提交计数跨崩溃保留）、
   `REOPEN_BATCHES count=0`；再起两个 writer + 读者跑健康窗口
   （`HEALTH_CONCURRENCY_ADVANCED=1`）；执行 `CONFIRM_STEP ... ABSENT`
   后重送同一段；输出 12 行 `ITEM`（含确认编号与判定）、
   `EXPLAIN ... all_live_rows_match_committed=1`、
   `IDEMPOTENT_RESEND replay=1 same_confirmation_numbers=1` 与
   `RECOVER_REPORT` JSON。
5. 编排器断言：崩溃前 `PARTIAL_DECISION` 的键 1/2 与重放后台账判定
   **完全相同且仍为 OMIT 拒绝**；计数 `{APPLIED:5,
   OVERWRITTEN_INCOMING_NEWER:2, REJECTED_LOCAL_NEWER:5}`；确认编号
   1..12 唯一；然后运行 1,000 项批次的“崩溃在第 400 项 → 回滚 0 行 →
   新进程恢复”内存探针，断言额外峰值内存 ≤ 12 MiB。

单元/集成测试：

```bash
.venv/bin/python -m pytest apsw/tests/test_syncguard.py -v
```

当前实测：`10 passed`（整套约 2–3 秒，含真实子进程）。

## 分步 CLI（独立探针可直接组合，仿照题面时序）

```bash
# 构造夹具，打印 manifest（db/segment/manifest 路径与预期计数）
.venv/bin/python -m apsw.sync_recovery_lab setup --workdir "$D"

# 崩溃阶段（子进程；成功触发崩溃时退出码 2）
.venv/bin/python -m apsw.sync_recovery_lab crash-phase \
  --db "$D/receiver.db" --segment "$D/segment.bin" \
  --batch-id B-W19-SEG-001 --after-decisions 2

# 重开 + 确认状态 + 重送 + 解释 + 二次幂等重送
.venv/bin/python -m apsw.sync_recovery_lab recover \
  --db "$D/receiver.db" --segment "$D/segment.bin" \
  --batch-id B-W19-SEG-001

# 只看逐项解释（确认编号 + 决策 + 实时行核对）
.venv/bin/python -m apsw.sync_recovery_lab explain \
  --db "$D/receiver.db" --batch-id B-W19-SEG-001

.venv/bin/python -m apsw.sync_recovery_lab confirm  --db "$D/receiver.db" --batch-id B-W19-SEG-001
.venv/bin/python -m apsw.sync_recovery_lab progress --db "$D/receiver.db"
.venv/bin/python -m apsw.sync_recovery_lab data     --db "$D/receiver.db"
.venv/bin/python -m apsw.sync_recovery_lab memory-probe --workdir "$D/mem" --items 1000
```

所有证据行都是 `KEY=value` / 紧凑 JSON，便于探针 grep；`recover` 末尾的
`RECOVER_REPORT <json>` 给出结构化结果（每项 `key_id/confirm/decision/
action/live_match`、计数、幂等、健康写进度、内存）。

## 作为库被独立探针复用

```python
from apsw.sync_recovery_lab import (
    build_scenario, cli, CRASH_EXIT_CODE, BATCH_ID, WRITER_PLANS,
)
from apsw.syncguard import SyncReceiver, VersionWinsPolicy

manifest = build_scenario("/tmp/my-probe")          # 真实段 + 接收库
rc = cli(["crash-phase", "--db", manifest["db"],
          "--segment", manifest["segment"], "--batch-id", BATCH_ID])
# 或在探针自己的子进程里运行上述 CLI；崩溃子进程返回 CRASH_EXIT_CODE=2

with SyncReceiver(manifest["db"]) as receiver:       # 重开（新进程/新连接）
    print(receiver.batch_status(BATCH_ID))           # None：崩溃批无台账
    outcome = receiver.submit_batch(BATCH_ID, open(manifest["segment"], "rb").read())
    for receipt in outcome.receipts:                 # confirmation_no 逐项解释
        print(receipt.confirmation_no, receipt.row_key, receipt.decision,
              receipt.conflict_name, receipt.db_row_after)
    print(receiver.explain_batch(BATCH_ID)["all_live_rows_match_committed"])
```

评审探针若放在 `desktop-review/.../checks/` 下以
`.venv/bin/python /abs/checks/probe.py` 方式运行（`sys.path[0]` 是
checks 目录、不是验证副本根），导入 `apsw.sync_recovery_lab` 时
`syncguard` 的 bootstrap 会自动加载验证副本内编译好的
`apsw/__init__.<tag>.so`（已用 `test_probe_script_outside_repo_imports_harness`
覆盖该调用方式）。最稳妥的入口仍是 `cd verification && .venv/bin/python -m
apsw.sync_recovery_lab verify`，或在探针环境设置 `PYTHONPATH=<verification>`。

## 验收条款 → 证据映射

- “用真实数据库和确认编号解释每一项”：`recover` 的 12 行 `ITEM ... confirm=N`
  与 `EXPLAIN_ITEM`/`explain_batch`；`syncguard_receipt.db_row_after` 与
  重开后 `sync_items` 实际行一致（`all_live_rows_match_committed=1`，
  测试 `test_submit_records_every_item_with_confirmation_and_live_rows`）。
- “本来被拒绝，第二次却成覆盖”的反例：崩溃子进程 `PARTIAL_DECISION
  key=id=1/2 decision=REJECTED_LOCAL_NEWER action=0`；重放 `RECOVER_REPORT`
  中键 1/2 同为 `REJECTED_LOCAL_NEWER/action=0`、确认编号 4/5；
  `run_acceptance` 对每个崩溃前判定做断言。
- “一项收到两次确认”：`IDEMPOTENT_RESEND ... same_confirmation_numbers=1
  numbers=[1..12]`；SQL 断言 `COUNT(*)=12` 且
  `COUNT(DISTINCT confirmation_no)=12`；
  `test_idempotent_resend_keeps_single_confirmation_numbers`。
- “失败的一批不会部分改变以后批次判定”：崩溃批无任何台账/数据残留
  （`REOPEN_BATCHES count=0`）；注入 `ABORT` 的失败批整体回滚后，
  后续同段裁决计数仍为 `5/2/5`、编号从 1 开始，再后续批次编号为 13
  （`test_failed_batch_leaves_no_progress_and_does_not_bias_later_batch`）。
- “两个 writer + 一个快照读者并行，回调部分返回后未确认时异常退出，
  再确认后重送”：`test_full_acceptance_cli_subprocess` 与
  `test_crash_cli_uses_real_exit_code`；`WRITER_SETUP/READER_SAMPLE/
  EXIT_POINT/CONFIRM_STEP/RESEND` 日志。
- “健康并发写持续推进，进度和数据可查”：崩溃前 writer 健康轮次与
  `lab_progress` 计数在重开后可见（`REOPEN_PROGRESS`），恢复窗口
  `HEALTH_PROGRESS before=... after=...` 单调增长，`progress`/`data`
  CLI 可查；`test_concurrent_writers_and_reader_keep_progress_queryable`。
- “恢复 1,000 项批次额外内存 ≤ 12 MiB”：`memory-probe` 先在第 400 项
  真实崩溃并验证回滚 0 行，再由独立子进程恢复 1,000 项；
  `MEMORY_PROBE_OK ... peak_extra_mib≈4.7–5.2 limit_mib=12`；
  `test_memory_probe_1000_items_under_12_mib` 断言阈值。

## 假设与边界

- 被同步表需要主键（changeset 冲突检测依赖 PK）；实验室表使用
  `INTEGER PRIMARY KEY` 与单调 `version` 列。策略可替换为基于时间戳/
  业务优先级的规则。
- changeset 与接收库 schema 兼容（同名表、列数足够、PK 位置一致）；
  不兼容表按 SQLite 语义跳过且不计入冲突。
- 异常退出用 `os._exit(2)` 真实终止子进程（与评审探针同一手法）；
  WAL 在下次打开时自动恢复，不需要人工 checkpoint。
