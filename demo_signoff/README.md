# 迁移预演—签收—恢复演练（SQLite + sqlite-utils）

这套演练把“维护员先预演、再交签收记录给执行者”的流程落成可重复运行的
工具与证据包。核心实现是仓库内的新模块
[`sqlite_utils/migration_signoff.py`](../sqlite_utils/migration_signoff.py)，
它复用 `sqlite_utils.Migrations` 的 `_sqlite_migrations` 台账和
`Database.schema` 模式 introspection，不另造迁移机制。

## 跑一遍

```sh
# 仓库根目录，使用已安装的 .venv（editable 安装了 sqlite-utils）
.venv/bin/python demo_signoff/run_demo.py
# 或
./demo_signoff/run.sh
```

脚本会重建 `demo_signoff/evidence/`，依次跑两个场景，最终写出
`evidence/verification.json`（51 项断言）和 `evidence/RECONCILIATION.md`
（中文对账报告，含时间线、关键 ID、逐项校验和证据目录树）。退出码非 0
表示有验收检查失败。

测试：

```sh
.venv/bin/python -m pytest tests/test_migration_signoff.py -q -o addopts=
```

## 两项短迁移

- `migrations/001_add_priority.sql`：`work_orders` 增加 `priority` 列。
- `migrations/002_add_assignee.sql`：`work_orders` 增加 `assignee` 列并建
  `idx_work_orders_status` 索引。

文件名前缀决定实际脚本顺序；每个脚本的 sha256 与顺序一起写进计划和签收
记录。`external-adjustment.sql` 是“其他来源”（接入团队，用系统 `sqlite3`
CLI 执行）对同一张表的正常加列改表，**不在**签收脚本清单内。

## 两个场景

- `evidence/scenario-drift/`：预演 → `plan.json` → 签收 `signoff-v1.json`
  （绑定审批时模式指纹 + 脚本顺序/哈希）→ 外部正常加列 `source` →
  执行者用旧签收执行被阻断（CLI 退出码 2），原签收被写入
  `dispositions/*.json`，处置为 `DRIFTED_REQUIRES_REVIEW` /
  `OLD_SIGNOFF_INVALIDATED_EXECUTION_BLOCKED`，并附 schema unified diff →
  对新基线重新预演 `plan-rereview.json` → 复核签收 `signoff-v2.json`
  （`replaces_signoff_id` 指向 v1）→ 闭环处置 → v2 执行成功 → 对账。
- `evidence/scenario-recovery/`：预演 → 签收 → 第一次执行在第 2 项脚本
  SQL 后注入故障（`--fault-at 002_add_assignee --fault-phase after_sql`，
  演练钩子；事务回滚 002，001 已提交入台账）→ `status` 读回
  `applied=[001] pending=[002]`，schema 快照证明 001 生效、002 未生效 →
  用**同一份** `plan.json` 和 `signoff-v1.json` 续跑，预检重放
  “基线 + 已提交前缀”确认无外部漂移后只执行 002 → 完成；`plan.json`
  字节哈希前后不变。

## 签收绑定了什么

`signoff-v*.json` 的 `approval_binding` 包含：

- `schema_fingerprint`：审批时刻目标库**业务模式**的规范指纹
  （对 `sqlite_master` 中用户对象的 DDL 按类型/名称排序后取 sha256；
  `_sqlite_migrations` 等引擎台账对象不计入，避免台账自身造成假漂移）。
- `script_order` 与 `scripts`：有序脚本清单（`order`/`name`/`filename`/
  `sha256`/`bytes`）和整单 `scripts_manifest_sha256`。
- `signoff_sha256`：整份签收记录（除自身摘要字段外）的完整性摘要；
  `plan_sha256` / `plan_id` 回链不可变计划。

执行前的两类校验：

1. 尚无已提交步骤：当前模式指纹必须等于签收基线，否则按
   `pre_execution_baseline` 漂移处置。
2. 已有部分提交（续跑）：把计划中的基线 DDL 快照与已提交脚本前缀在临时
   库上重放，得到“批准基线 + 已生效步骤”的期望指纹，与当前实际模式比对；
   不一致按 `resume_committed_prefix` 漂移处置——这能在恢复期间辨认其他
   来源的改表。

脚本内容/顺序被改动、签收记录被篡改、台账顺序与脚本顺序不符，分别以
`SCRIPT_MANIFEST_MISMATCH`、`RECORD_INTEGRITY`、`LEDGER_STATE_MISMATCH`
拒绝执行（CLI 退出码 3）。

## 命令行

```sh
python -m sqlite_utils.migration_signoff rehearse \
  --db work/app.db --scripts demo_signoff/migrations --records records \
  --by "维护员" [--plan-name plan.json]

python -m sqlite_utils.migration_signoff approve \
  --plan records/plan.json --db work/app.db --scripts demo_signoff/migrations \
  --signoff records/signoff-v1.json --approver "维护负责人" \
  [--replaces records/signoff-old.json]

python -m sqlite_utils.migration_signoff execute \
  --db work/app.db --signoff records/signoff-v1.json --plan records/plan.json \
  --records records --scripts demo_signoff/migrations [--executor "执行者"] \
  [--fault-at 002_add_assignee --fault-phase after_sql]   # 仅演练用

python -m sqlite_utils.migration_signoff status \
  --db work/app.db --signoff records/signoff-v1.json --plan records/plan.json \
  --records records --scripts demo_signoff/migrations
```

退出码：`0` 成功（含幂等无待办）；`1` 某步迁移失败（已提交前缀可查）；
`2` 模式漂移、旧签收被阻断并已写处置；`3` 记录完整性/脚本清单/状态错误。

## 证据包索引（`evidence/<scenario>/records/`）

- `plan.json` / `plan-rereview.json`：最初（及复核后）计划，含脚本顺序、
  哈希、基线与预期模式指纹、计划摘要；不会被后续步骤改写。
- `signoff-v*.json`：签收记录（含绑定与摘要）；旧签收原样保留。
- `dispositions/*.json` + `schema/disposition-*.diff`：旧签收的明确处置与
  模式差异；`resolution` 记录复核重签后的闭环。
- `logs/migration-log.jsonl`：追加式迁移日志（plan/signoff/run/step 事件，
  含每步前后指纹与检查点路径）。
- `logs/cli-*.log`：每条 CLI 命令的完整命令行、退出码、stdout/stderr。
- `schema/plan/<plan-stem>/`：每次预演的目标基线与预期结构 dump；
  `schema/checkpoint-*.sql`：每步提交/失败回滚后的实际结构；
  `schema/98-*partial.sql`、`99-final.sql`：关键对账快照。
- `ledger/migrations-ledger.json`、`ledger/ledger-after-attempt-1.json`、
  `ledger/ledger-final.json`：`_sqlite_migrations` 台账转储。
- `rehearsal/<plan-stem>/rehearsed.db`：预演实际使用的副本库。
- `reconciliation.json`：交叉对账结果；上层 `../../verification.json` 汇总
  全部 51 项断言，`../../RECONCILIATION.md` 为人工签收用报告。
