# FTS5 列授权迁移演练（sqlite-utils 管理的内容表）

本目录是一套可重复执行、带故障演练与独立核对的迁移演练工程，对应交付文档
[`PLAN.md`](./PLAN.md)（可审核迁移计划 + 执行核对结论）。

## 一键运行

```sh
bash fts_migration_drill/run_drill.sh
```

脚本使用仓库自带 `.venv/bin/python`（sqlite-utils 4.2.2 可编辑安装），依次完成：

1. 用 sqlite-utils 建立旧状态：`articles` 6 条记录 + 旧 FTS（`title,body,legacy_keywords`）+ `articles_ai/_ad/_au` 同步触发器。
2. 演练 A：暂存重建完成、只注册 `_ai` 触发器时注入 DDL 失败；第二连接验证旧入口搜索与增改删同步。
3. 演练 B：切换事务删除旧对象后、建新对象前注入失败；验证 `ROLLBACK` 完整恢复旧入口。
4. 正式迁移：暂存重建 + 三触发器 + 单事务原子切换 + 14 项目录审计。
5. 反例对照：在独立库上“只换 FTS 定义、保留旧触发器”，证明 INSERT/UPDATE/DELETE 全部失败且审计拒绝。
6. 独立进程运行 `fts_drill.verify`：第二连接 41 项核对（目录/列授权/匹配矩阵/改增删/sqlite-utils 入口与 `rebuild_fts`）。

退出码 `0` 且 `reports/run_result.json` 中五项检查均为 `true` 即通过。最近一次完整运行：演练 A/B 与正式迁移均 PASS，独立核对 `41/41`，反例 `approach_rejected=true`。

## 目录结构

- `PLAN.md` — 迁移计划、故障演练与核对结果（审核入口）。
- `config/fts_authorization.json` — 列授权清单（旧列/获准列/失权列/分词器/授权单号）。
- `sql/FTS_MIGRATION.sql` — 可供人工评审的成套切换 SQL；`sql/rendered_migration.sql` 为最近一次运行实际执行的逐句留痕。
- `fts_drill/` — 演练代码：
  - `seed.py` 旧状态夹具；`authorization.py` 清单加载与目录/触发器列审计；
  - `migration.py` 迁移运行器（备份、台账、暂存、故障注入、事务切换）；
  - `checks.py` 匹配/LIKE 预言/备份辅助；`verify.py` 第二连接独立核对（输出 JSON+Markdown）；
  - `negative_control.py` 错误做法反例；`run_demo.py` 编排；`run_drill.sh` 入口。
- `work/app.db` — 演练后的最终数据库（已迁移并经第二连接写入核对）；`work/negative_control.db` — 反例库；`work/backups/` — 一致性备份。
- `reports/` — 全部证据：`01_legacy_catalog.json`、`02_drill_build_failure.json`、`03_drill_cutover_rollback.json`、`04_migration_audit.json`（含库内台账全量）、`05_verification_report.json/.md`、`06_negative_control.json`、`run_result.json`、`demo_console.log`。

## 单独运行核对器

```sh
cd fts_migration_drill
../.venv/bin/python -m fts_drill.verify --db work/app.db \
  --manifest config/fts_authorization.json \
  --json reports/05_verification_report.json --md reports/05_verification_report.md
```

注意：`verify` 会在目标库上执行改/增/删核对写入；如需复现其完整基线，请重新运行 `run_drill.sh` 生成干净库。
