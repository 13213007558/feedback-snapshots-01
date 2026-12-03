# SQLite 迁移预演—签收—恢复 对账报告

- 生成时间（UTC）：2026-12-03T18:32:40.213955+00:00
- Python：3.12.11；SQLite：3.50.4
- 迁移脚本：`demo_signoff/migrations/001_add_priority.sql`、`002_add_assignee.sql`（两项短迁移，按文件名顺序）
- 运行方式：`.venv/bin/python demo_signoff/run_demo.py`（可重复运行，会重建 `evidence/`）

## 需求与证据对照

| 需求 | 机制 | 留存证据 |
| --- | --- | --- |
| 先预演再交签收 | 预演在目标库副本上按序跑两项脚本，产出不可变计划 | `scenario-*/records/plan.json`、`schema/plan/00-target-baseline.sql`、`schema/plan/01-rehearsal-expected.sql`、`rehearsal/plan/rehearsed.db` |
| 审批绑定当时模式与实际脚本顺序 | 签收记录内嵌业务 schema 指纹 + 有序脚本清单（文件名/顺序/sha256）及整单摘要 | `scenario-*/records/signoff-v*.json` |
| 部分成功后确认哪些步骤生效 | 仓库 `_sqlite_migrations` 台账按步提交，JSONL 迁移日志逐事件记录，schema 检查点快照 | `records/ledger/ledger-after-attempt-1.json`、`records/status-after-attempt-1.json`、`records/schema/98-after-attempt-1-partial.sql`、`records/logs/migration-log.jsonl` |
| 旧批准遇其他来源改表要求复核 | 执行前比对“签收基线（或基线+已提交前缀）”与实际 schema，漂移即阻断并写处置记录 | `scenario-drift/records/dispositions/*.json`、`schema/disposition-*.diff`、`logs/cli-03-execute-v1-blocked.log` |
| 预演后表被别人正常调整，原签收有明确处置 | 处置判定 `DRIFTED_REQUIRES_REVIEW` / 旧签收失效；复核重签 v2 并闭环处置 | `scenario-drift/records/signoff-v1.json`（保留）、`signoff-v2.json`（`replaces_signoff_id`）、处置记录 `resolution` |
| 中途失败后只重试未完成部分并保留最初计划 | 每步事务+台账原子提交；续跑读回前缀并做前缀重放校验，仅执行 pending 的 002；`plan.json` 字节哈希不变 | `scenario-recovery/records/logs/cli-03-attempt-1-failed.log`、`cli-05-attempt-2-resume.log`、`plan.json`、`status-final.json`、`reconciliation.json` |
| 保留最初计划、实际表结构、迁移日志供对账 | 计划/签收/处置/日志/快照/台账全部落盘，`reconcile_scenario` 交叉校验 | 两个场景各自的 `records/reconciliation.json` 与本文件、`verification.json` |

## 场景一：预演签收后被其他来源正常改表 → 原签收明确处置 → 复核重签后执行

### 时间线

- `2026-12-03T18:32:39.158257+00:00` 初始化目标库 work/app.db（work_orders 基础表 + 3 行种子数据）
- `2026-12-03T18:32:39.170801+00:00` 维护员对目标库副本预演两项迁移，生成不可变的最初计划 plan.json
- `2026-12-03T18:32:39.250197+00:00` CLI rehearse plan.json: exit=0 (log scenario-drift/records/logs/cli-01-rehearse-plan.log)
- `2026-12-03T18:32:39.250424+00:00` 维护负责人签发签收记录 signoff-v1.json，绑定当时模式指纹与实际脚本顺序/哈希
- `2026-12-03T18:32:39.324130+00:00` CLI approve signoff-v1: exit=0 (log scenario-drift/records/logs/cli-02-approve-v1.log)
- `2026-12-03T18:32:39.324326+00:00` 签收后，外部接入团队用 sqlite3 CLI 对 work_orders 做一次正常加列改表
- `2026-12-03T18:32:39.340669+00:00` 执行者持旧签收 v1 执行：预检发现模式漂移，必须阻断并给原签收明确处置
- `2026-12-03T18:32:39.414485+00:00` CLI execute with stale signoff-v1: exit=2 (log scenario-drift/records/logs/cli-03-execute-v1-blocked.log)
- `2026-12-03T18:32:39.415270+00:00` 复核人针对被外部调整后的当前模式重新预演，生成 plan-rereview.json（原始 plan.json 保留不动）
- `2026-12-03T18:32:39.495407+00:00` CLI rehearse plan-rereview: exit=0 (log scenario-drift/records/logs/cli-04-rehearse-rereview.log)
- `2026-12-03T18:32:39.496111+00:00` 复核后签发 signoff-v2，并声明取代 v1；随后闭环 v1 的处置记录
- `2026-12-03T18:32:39.570805+00:00` CLI approve signoff-v2: exit=0 (log scenario-drift/records/logs/cli-05-approve-v2.log)
- `2026-12-03T18:32:39.571241+00:00` 执行者持复核后的 signoff-v2 执行两项迁移
- `2026-12-03T18:32:39.652835+00:00` CLI execute signoff-v2: exit=0 (log scenario-drift/records/logs/cli-06-execute-v2-success.log)
- `2026-12-03T18:32:39.730553+00:00` CLI status final drift scenario: exit=0 (log scenario-drift/records/logs/cli-07-status-final.log)

### 关键记录

- `plan_v1_id`: `plan-20261203T183239-67950555-2b1437`
- `plan_v1_sha256`: `212359b908b0aea4e759307f7cfda49530b1596a8364f3264f7dd7d3eaa64457`
- `baseline_fingerprint`: `0d7422311fb664604a4a5896af021f0d2f9a832c1f0c8cd8a9dcbff1c25cebf9`
- `rehearsed_expected_fingerprint`: `109551ea76ff248aaf90285e1b1abd64bc14060214f4d3627bba6dcddf752158`
- `signoff_v1_id`: `signoff-20261203T183239-5f1f5c`
- `signoff_v1_sha256`: `999edb520b6ca71dca1032e6250d8ba69545a6f37006090b58846d07b20263dd`
- `external_change_record`: `work/external-change-record.json`
- `external_fingerprint`: `64f0c5ec225d8c82ae6f9cbb6e9d122b36a18918bd81e28badab63a7234a87a9`
- `disposition_v1_file`: `scenario-drift/records/dispositions/signoff-20261203T183239-5f1f5c--disp-20261203T183239-6321e7.json`
- `disposition_v1_id`: `disp-20261203T183239-6321e7`
- `plan_v2_id`: `plan-20261203T183239-67950555-134e76`
- `plan_v2_sha256`: `0b59eacd8d61d3308323b663f0194d7eb8435a554068b1e7f2201006d26b794f`
- `signoff_v2_id`: `signoff-20261203T183239-418dfc`
- `reconciliation_overall_ok`: `True`

### 校验项

| 结果 | 检查 | 证据 |
| --- | --- | --- |
| ✅ | `scenario-drift:two-short-migrations` 签收绑定的脚本恰好是两项短迁移且顺序固定 | 001_add_priority, 002_add_assignee |
| ✅ | `scenario-drift:rehearse-rc0` 预演 CLI 成功 | {   "ok": true,   "plan_id": "plan-20261203T183239-67950555-2b1437",   "plan_file": "plan.json",   "baseline_fingerprint": "0d7422311fb664604a4a5896af021f0d2f9a832c1f0c8cd8a9dcbff1c25cebf9",   "expect |
| ✅ | `scenario-drift:original-plan-preserved` 最初的计划 plan.json 含脚本顺序/哈希、基线与预期模式指纹 | plan-20261203T183239-67950555-2b1437 |
| ✅ | `scenario-drift:approve-v1-rc0` v1 签收 CLI 成功 | {   "ok": true,   "signoff_id": "signoff-20261203T183239-5f1f5c",   "signoff_file": "signoff-v1.json",   "schema_fingerprint": "0d7422311fb664604a4a5896af021f0d2f9a832c1f0c8cd8a9dcbff1c25cebf9",   "sc |
| ✅ | `scenario-drift:signoff-binds-schema-and-order` v1 签收绑定审批时模式指纹、脚本顺序与每个脚本 sha256 | signoff-20261203T183239-5f1f5c |
| ✅ | `scenario-drift:external-change-applied` 外部来源用 sqlite3 CLI 正常执行改表脚本 | ALTER TABLE + CREATE INDEX applied |
| ✅ | `scenario-drift:external-drift-visible` 外部调整后实际模式指纹变化且包含 source 列/索引 | 64f0c5ec225d |
| ✅ | `scenario-drift:stale-signoff-blocked-exit2` 旧批准执行被阻断，CLI 退出码 2 且报 SCHEMA_DRIFT_REQUIRES_REVIEW | exit=2 |
| ✅ | `scenario-drift:disposition-record-written` 已为原签收写出 disposition 处置记录 | signoff-20261203T183239-5f1f5c--disp-20261203T183239-6321e7.json |
| ✅ | `scenario-drift:old-signoff-explicit-disposition` 原签收处置明确为 DRIFTED_REQUIRES_REVIEW / 旧签收失效并阻断执行，且附 schema diff | disp-20261203T183239-6321e7 |
| ✅ | `scenario-drift:blocked-run-left-db-untouched` 阻断发生在任何迁移之前：目标库无迁移台账行、两项迁移列均未生效 | ledger_rows=0 |
| ✅ | `scenario-drift:rerehearse-rc0` 复核后重新预演成功 | {   "ok": true,   "plan_id": "plan-20261203T183239-67950555-134e76",   "plan_file": "plan-rereview.json",   "baseline_fingerprint": "64f0c5ec225d8c82ae6f9cbb6e9d122b36a18918bd81e28badab63a7234a87a9",  |
| ✅ | `scenario-drift:rereview-baseline-includes-external-change` 新计划基线承认外部正常调整，且预演预期模式同时包含外部列与两项迁移结果 | plan-20261203T183239-67950555-134e76 |
| ✅ | `scenario-drift:approve-v2-rc0` v2 复核签收成功 | {   "ok": true,   "signoff_id": "signoff-20261203T183239-418dfc",   "signoff_file": "signoff-v2.json",   "schema_fingerprint": "64f0c5ec225d8c82ae6f9cbb6e9d122b36a18918bd81e28badab63a7234a87a9",   "sc |
| ✅ | `scenario-drift:v2-replaces-v1-link` signoff-v2 显式链接并取代旧签收 v1 | signoff-20261203T183239-418dfc |
| ✅ | `scenario-drift:disposition-closed-by-v2` 原签收处置记录被 v2 闭环（resolution 指向新签收） |  |
| ✅ | `scenario-drift:execute-v2-rc0` v2 执行退出码 0 |  |
| ✅ | `scenario-drift:v2-both-steps-applied` 两项迁移按脚本顺序全部生效 | ['001_add_priority', '002_add_assignee'] |
| ✅ | `scenario-drift:drift-final-reconciles-to-rerehearsal` 最终实际模式指纹与重新预演的预期一致，且无漂移 | b39153221c44 |
| ✅ | `scenario-drift:drift-final-schema-contains-all-changes` 最终表结构同时保留外部调整与两项迁移的成果 |  |
| ✅ | `scenario-drift:reconcile-active_plan_integrity` 对账 active_plan_integrity | plan-20261203T183239-67950555-134e76 digest valid |
| ✅ | `scenario-drift:reconcile-preserved_plan:plan.json` 对账 preserved_plan:plan.json | original plan record plan-20261203T183239-67950555-2b1437 intact |
| ✅ | `scenario-drift:reconcile-active_signoff_integrity` 对账 active_signoff_integrity | signoff-20261203T183239-418dfc digest valid (approver=维护负责人 林岚（复核签收 v2）) |
| ✅ | `scenario-drift:reconcile-preserved_signoff:signoff-v1.json` 对账 preserved_signoff:signoff-v1.json | original sign-off signoff-20261203T183239-5f1f5c retained intact |
| ✅ | `scenario-drift:reconcile-signoff_binds_plan` 对账 signoff_binds_plan | sign-off references the active plan id and plan digest |
| ✅ | `scenario-drift:reconcile-scripts_match_signed_manifest` 对账 scripts_match_signed_manifest | on-disk script order and sha256 match the approval binding |
| ✅ | `scenario-drift:reconcile-ledger_matches_script_order` 对账 ledger_matches_script_order | _sqlite_migrations committed order: ['001_add_priority', '002_add_assignee'] |
| ✅ | `scenario-drift:reconcile-live_schema_matches_rehearsal_expected` 对账 live_schema_matches_rehearsal_expected | live business schema fingerprint equals the rehearsed expected fingerprint |
| ✅ | `scenario-drift:reconcile-migration_log_records_every_committed_step` 对账 migration_log_records_every_committed_step | step_committed events: ['001_add_priority', '002_add_assignee'] |
| ✅ | `scenario-drift:reconcile-old_signoff_disposition_resolved` 对账 old_signoff_disposition_resolved | disposition disp-20261203T183239-6321e7 closed by a new sign-off |
| ✅ | `scenario-drift:reconcile-old_signoff_has_explicit_disposition` 对账 old_signoff_has_explicit_disposition | 1 disposition record(s) for old sign-off signoff-20261203T183239-5f1f5c |

## 场景二：第二项迁移中途失败 → 读回已生效步骤 → 用原计划/原签收续跑完成

### 时间线

- `2026-12-03T18:32:39.734116+00:00` 初始化目标库 work/app.db（同一基础表与种子数据）
- `2026-12-03T18:32:39.737352+00:00` 预演两项短迁移，生成最初计划 plan.json（后续失败与续跑均不修改它）
- `2026-12-03T18:32:39.820120+00:00` CLI rehearse plan.json: exit=0 (log scenario-recovery/records/logs/cli-01-rehearse-plan.log)
- `2026-12-03T18:32:39.820392+00:00` 签发 signoff-v1，绑定当时模式指纹与两项脚本的真实顺序和哈希
- `2026-12-03T18:32:39.899738+00:00` CLI approve signoff-v1: exit=0 (log scenario-recovery/records/logs/cli-02-approve.log)
- `2026-12-03T18:32:39.899929+00:00` 第一次执行：在第 2 项脚本 SQL 执行后注入故障（演练中途失败）；第 1 项已提交
- `2026-12-03T18:32:39.978561+00:00` CLI attempt 1 with injected failure at step 002: exit=1 (log scenario-recovery/records/logs/cli-03-attempt-1-failed.log)
- `2026-12-03T18:32:40.052205+00:00` CLI status after partial failure: exit=0 (log scenario-recovery/records/logs/cli-04-status-after-failure.log)
- `2026-12-03T18:32:40.053324+00:00` 第二次执行（续跑）：同一计划、同一签收、无故障；预检按“基线+已提交前缀”核验后只跑未完成的 002
- `2026-12-03T18:32:40.134280+00:00` CLI attempt 2 resume: exit=0 (log scenario-recovery/records/logs/cli-05-attempt-2-resume.log)
- `2026-12-03T18:32:40.210863+00:00` CLI status final recovery scenario: exit=0 (log scenario-recovery/records/logs/cli-06-status-final.log)

### 关键记录

- `plan_id`: `plan-20261203T183239-67950555-f95e25`
- `plan_file_sha256_before_resume`: `3435e86b9a8d665174cc63b3d725e9925991c0a58bc0a7b7c20c793a78f88937`
- `signoff_id`: `signoff-20261203T183239-029ab7`
- `migration_log_events`: `11`
- `reconciliation_overall_ok`: `True`

### 校验项

| 结果 | 检查 | 证据 |
| --- | --- | --- |
| ✅ | `scenario-recovery:rehearse-rc0` 预演 CLI 成功 | {   "ok": true,   "plan_id": "plan-20261203T183239-67950555-f95e25",   "plan_file": "plan.json",   "baseline_fingerprint": "0d7422311fb664604a4a5896af021f0d2f9a832c1f0c8cd8a9dcbff1c25cebf9",   "expect |
| ✅ | `scenario-recovery:approve-rc0` 签收 CLI 成功 | {   "ok": true,   "signoff_id": "signoff-20261203T183239-029ab7",   "signoff_file": "signoff-v1.json",   "schema_fingerprint": "0d7422311fb664604a4a5896af021f0d2f9a832c1f0c8cd8a9dcbff1c25cebf9",   "sc |
| ✅ | `scenario-recovery:attempt1-exit1` 失败执行退出码 1（步骤失败而非漂移） | exit=1 |
| ✅ | `scenario-recovery:attempt1-step1-committed-step2-failed` 部分成功状态可确认：001 已生效入台账，002 失败并随事务回滚 | committed=['001_add_priority'] failed=002_add_assignee |
| ✅ | `scenario-recovery:partial-status-readback` 状态读回区分已提交与待审：applied=[001] pending=[002] 且无外部漂移 | applied=['001_add_priority'] pending=['002_add_assignee'] |
| ✅ | `scenario-recovery:partial-schema-evidence` 实际表结构证明 001 的 priority 列已存在、002 的 assignee/索引不存在（回滚干净） | schema/98-after-attempt-1-partial.sql |
| ✅ | `scenario-recovery:resume-rc0` 续跑 CLI 成功 |  |
| ✅ | `scenario-recovery:resume-only-pending-step` 续跑只执行实际未完成的 002；001 不重复执行 | this_run=['002_add_assignee'] |
| ✅ | `scenario-recovery:recovery-final-complete` 最终两项全部生效，实际模式指纹等于最初预演预期 | 109551ea76ff |
| ✅ | `scenario-recovery:recovery-final-schema-and-ledger` 最终表结构含 priority/assignee/状态索引，台账按顺序保留两行 | ["001_add_priority", "002_add_assignee"] |
| ✅ | `scenario-recovery:original-plan-unchanged-across-failure-and-resume` 中途失败与续跑全程未改写最初的 plan.json（字节哈希不变） | 3435e86b9a8d |
| ✅ | `scenario-recovery:migration-log-shows-failure-and-resume` 迁移日志记录 002 失败一次，并在后续 run 中提交；001 仅提交一次 | commits={'001_add_priority': 1, '002_add_assignee': 1} failures=1 |
| ✅ | `scenario-recovery:reconcile-active_plan_integrity` 对账 active_plan_integrity | plan-20261203T183239-67950555-f95e25 digest valid |
| ✅ | `scenario-recovery:reconcile-active_signoff_integrity` 对账 active_signoff_integrity | signoff-20261203T183239-029ab7 digest valid (approver=维护负责人 林岚（签收 v1）) |
| ✅ | `scenario-recovery:reconcile-signoff_binds_plan` 对账 signoff_binds_plan | sign-off references the active plan id and plan digest |
| ✅ | `scenario-recovery:reconcile-scripts_match_signed_manifest` 对账 scripts_match_signed_manifest | on-disk script order and sha256 match the approval binding |
| ✅ | `scenario-recovery:reconcile-ledger_matches_script_order` 对账 ledger_matches_script_order | _sqlite_migrations committed order: ['001_add_priority', '002_add_assignee'] |
| ✅ | `scenario-recovery:reconcile-live_schema_matches_rehearsal_expected` 对账 live_schema_matches_rehearsal_expected | live business schema fingerprint equals the rehearsed expected fingerprint |
| ✅ | `scenario-recovery:reconcile-migration_log_records_every_committed_step` 对账 migration_log_records_every_committed_step | step_committed events: ['001_add_priority', '002_add_assignee'] |
| ✅ | `scenario-recovery:reconcile-partial_failure_then_resume_logged` 对账 partial_failure_then_resume_logged | step 002 failed in an earlier run and was committed in a later resume run; step 001 stayed committed |

## 证据目录树

```text
scenario-drift/records/dispositions/signoff-20261203T183239-5f1f5c--disp-20261203T183239-6321e7.json
scenario-drift/records/ledger/migrations-ledger.json
scenario-drift/records/ledger/plan-rehearsal-ledger.json
scenario-drift/records/ledger/plan-rereview-rehearsal-ledger.json
scenario-drift/records/logs/cli-01-rehearse-plan.log
scenario-drift/records/logs/cli-02-approve-v1.log
scenario-drift/records/logs/cli-03-execute-v1-blocked.log
scenario-drift/records/logs/cli-04-rehearse-rereview.log
scenario-drift/records/logs/cli-05-approve-v2.log
scenario-drift/records/logs/cli-06-execute-v2-success.log
scenario-drift/records/logs/cli-07-status-final.log
scenario-drift/records/logs/migration-log.jsonl
scenario-drift/records/plan-rereview.json
scenario-drift/records/plan.json
scenario-drift/records/reconciliation.json
scenario-drift/records/rehearsal/plan/rehearsed.db
scenario-drift/records/rehearsal/plan-rereview/rehearsed.db
scenario-drift/records/schema/99-final.sql
scenario-drift/records/schema/checkpoint-committed-001_add_priority-run-20261203T183239-dc59e6.sql
scenario-drift/records/schema/checkpoint-committed-002_add_assignee-run-20261203T183239-dc59e6.sql
scenario-drift/records/schema/disposition-disp-20261203T183239-6321e7.diff
scenario-drift/records/schema/plan/00-target-baseline.sql
scenario-drift/records/schema/plan/01-rehearsal-expected.sql
scenario-drift/records/schema/plan-rereview/00-target-baseline.sql
scenario-drift/records/schema/plan-rereview/01-rehearsal-expected.sql
scenario-drift/records/schema/run-final-run-20261203T183239-dc59e6.sql
scenario-drift/records/scripts-snapshot/001_add_priority.sql
scenario-drift/records/scripts-snapshot/002_add_assignee.sql
scenario-drift/records/scripts-snapshot-manifest.json
scenario-drift/records/signoff-v1.json
scenario-drift/records/signoff-v2.json
scenario-drift/records/status-final.json
scenario-drift/work/00-bootstrap.sql
scenario-drift/work/app.db
scenario-drift/work/external-adjustment.sql
scenario-drift/work/external-change-record.json
scenario-recovery/records/ledger/ledger-after-attempt-1.json
scenario-recovery/records/ledger/ledger-final.json
scenario-recovery/records/ledger/migrations-ledger.json
scenario-recovery/records/ledger/plan-rehearsal-ledger.json
scenario-recovery/records/logs/cli-01-rehearse-plan.log
scenario-recovery/records/logs/cli-02-approve.log
scenario-recovery/records/logs/cli-03-attempt-1-failed.log
scenario-recovery/records/logs/cli-04-status-after-failure.log
scenario-recovery/records/logs/cli-05-attempt-2-resume.log
scenario-recovery/records/logs/cli-06-status-final.log
scenario-recovery/records/logs/migration-log.jsonl
scenario-recovery/records/plan.json
scenario-recovery/records/reconciliation.json
scenario-recovery/records/rehearsal/plan/rehearsed.db
scenario-recovery/records/schema/98-after-attempt-1-partial.sql
scenario-recovery/records/schema/99-final.sql
scenario-recovery/records/schema/checkpoint-committed-001_add_priority-run-20261203T183239-ab5aff.sql
scenario-recovery/records/schema/checkpoint-committed-002_add_assignee-run-20261203T183240-dc23f6.sql
scenario-recovery/records/schema/checkpoint-failed-002_add_assignee-run-20261203T183239-ab5aff.sql
scenario-recovery/records/schema/plan/00-target-baseline.sql
scenario-recovery/records/schema/plan/01-rehearsal-expected.sql
scenario-recovery/records/schema/run-final-run-20261203T183240-dc23f6.sql
scenario-recovery/records/scripts-snapshot/001_add_priority.sql
scenario-recovery/records/scripts-snapshot/002_add_assignee.sql
scenario-recovery/records/scripts-snapshot-manifest.json
scenario-recovery/records/signoff-v1.json
scenario-recovery/records/status-after-attempt-1.json
scenario-recovery/records/status-final.json
scenario-recovery/work/00-bootstrap.sql
scenario-recovery/work/app.db
verification.json
```

**总体结论：全部校验通过**
