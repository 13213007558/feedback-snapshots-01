# forensics/ — FB-20261208-WORK-57437 恢复合并取证包

本目录是对 APScheduler 4（本仓 `src/`，种子提交 `f614f04`）恢复调度时
触发合并、抖动与起始期限行为的只读取证复现包。

- `PLAN.md` — 已批准的取证计划（时间线、实验矩阵、三类时点分类法、对账契约）
- `AUDIT_REPORT.md` — 审计报告（由脚本实跑生成，含队列/事件/下一次计划对账）
- `reproduce.py` — 复现脚本：固定时钟 + 确定性抖动，跑 6 个真实调度场景并做 39 项断言
- `fixed_clock.py` — 固定时钟夹具（替换三个决策模块的 `datetime.now`）
- `archive_job.py` — 被审计的归档作业调用体（经 `current_job` 记录执行时点）
- `out/evidence-bundle.json` — 结构化证据束（队列快照、事件、处置台账、断言、哈希）
- `out/event-ledger.jsonl` — 六次运行的全量事件流
- `evidence/forensic-record-57437.json` — 只读取证记录（密封，`chmod 0444`）
- `evidence/MANIFEST.sha256` — 全部产物的 SHA-256 清单

复现与校验（仓库根目录）：

```sh
.venv/bin/python forensics/reproduce.py
(cd forensics && shasum -a 256 -c evidence/MANIFEST.sha256)
```

核心结论：三次触发为 `T1=2026-12-07T21:07Z`、`T2=22:07Z`、`T3=23:07Z`，
恢复时钟 `R=2026-12-08T00:00Z`，下一次计划 `T4=00:07Z`；
`earliest` 保留 `T1`（其 `start_deadline=23:07:17.5Z` 已过期 →
`missed_start_deadline`，归档未执行），`latest`（仓默认）保留 `T3`
（含 `+17.5s` 抖动的可执行时间 `23:07:17.5Z`，期限 `01:07:17.5Z` 未到 →
真实入队并执行成功）。
