# report_guard — 延迟 Tortoise QuerySet 的执行处字段授权

报表层把 `tortoise.queryset.QuerySet` 当作**可延迟执行对象**交给 worker：
预览 SQL 时确认字段许可，之后许可可能被撤下；同一个 QuerySet 还会被 clone
出带 `prefetch_related` 关联与 `annotate` 注解的新查询。本包在**实际执行
处**重新解析最终字段集合并做授权，并用 SQLite 边界的语句录制器作为验收
证据。

这是一个自包含的功能 + 验收样例，不修改 `tortoise/` 核心代码；它依赖仓库
现有的真实契约：`QuerySet` 的链式 clone（`only / prefetch_related /
annotate`）、`sql()` 预览、`_make_query()` 构建 pypika 语句、
`QuerySet._execute → BaseExecutor.execute_select → SqliteClient.execute_query`
执行链，以及预取内部派生 QuerySet 的路径。

## 运行

```sh
# 仓库根目录（.venv 已按 .feedback/requirements.txt 安装 tortoise 运行依赖）
.venv/bin/python -m report_guard.scenario
# 或直接运行脚本（会自动把仓库根加入 sys.path）
.venv/bin/python report_guard/scenario.py
# 或用 pytest（需要 pytest + pytest-asyncio）
pytest tests/test_report_field_guard.py
```

脚本使用内存 SQLite 与两张表，跑完打印 16 项检查与完整语句时间线，退出码
`0` 表示全部验收通过；证据写入：

- `report_guard/evidence/VERIFICATION_REPORT.md` — 检查表格、每条实际 SQL、
  返回列、行数、时间线标记与返回数据快照
- `report_guard/evidence/verification_result.json` — 同内容的机器可读结果
- `report_guard/evidence/console_transcript.txt` — 一次完整运行的控制台记录

## 文件

- `report_guard/models.py` — 两张表：`report_author`（含可撤列
  `sensitive_note`）与 `report_book`（`author_id` 外键，`related_name="books"`）。
- `report_guard/guard.py` — `FieldPolicy`（版本化实时列许可，`revoke_model_field`
  撤列）、`Permit`（已开始执行的冻结快照）、`FieldAccessDenied`、
  `FieldGuard`（`preview()` 只构建 SQL；`resolve_usage()` 解析最终字段集；
  `execute()` 是 worker 的受保护入口；`install_chokepoint()` 包装
  `QuerySet._execute` 覆盖 Tortoise 内部预取 QuerySet）。
- `report_guard/recorder.py` — 包装已初始化的 `SqliteClient.execute_query` /
  `execute_query_dict`，记录数据库**实际收到**的 SQL、参数、`sqlite3.Row`
  返回列与行数；`Barrier` 可在真实语句执行并取回行之后暂停，形成无竞态的
  “已开始读取” rendezvous。
- `report_guard/worker.py` — 单消费者 `ReportWorker` 队列，作业经
  `FieldGuard.execute` 提交。
- `report_guard/scenario.py` — 题述端到端场景与 16 条断言。
- `tests/test_report_field_guard.py` — 同一场景的 pytest 入口。

## 授权语义

1. **预览不等于放行。** `guard.preview(qs)` 调用 `qs.sql()` 并解析字段，
   但不发送任何语句；预览只留下当时的字段集与 SQL 证据。
2. **提交时按最终字段集判定。** worker 调用 `guard.execute(qs, label)` 时，
   `resolve_usage()` 会重新构建 QuerySet 并合并：`.only()` 投影（含
   `a__b` 跨表路径）、无 `only` 时的全部物理列、注解/Join 在 pypika 语句
   中实际引用的列、`select_related` 路径，以及每个延迟 `prefetch_related`
   目标表的全部列（含嵌套 Prefetch）。任何一列不在**当前** `FieldPolicy`
   中即抛 `FieldAccessDenied`，发生在 `await qs` / 数据库调用之前，因此
   不会有任何语句到达 SQLite。
3. **已开始的读取冻结约定。** 一次通过校验的外层执行会在
   `contextvars` 中持有 `Permit`（策略允许集的不可变快照）；Tortoise
   预取通过 `asyncio.gather` 派生的内部 QuerySet 复制同一上下文，在
   chokepoint 处按冻结快照校验。撤权只修改实时策略，不影响在途读取。
4. **纵深防御。** `install_chokepoint()` 包装类级 `QuerySet._execute`，
   即使绕过 worker 直接 `await` 一个未授权派生 QuerySet，也会在派发执行器
   前被拒绝（场景第 15–16 项验证语句序号不变）。

## 本次场景的实际语句时间线（一次通过运行）

| 顺序 | 作业标签 | 数据库实际收到的语句要点 | 结果 |
| --- | --- | --- | --- |
| #1 | `inflight-frozen` | `SELECT ..., report_author.sensitive_note, SUM(report_book.pages) total_pages FROM report_author LEFT OUTER JOIN report_book ... GROUP BY ...`（在取回 2 行后被 Barrier 暂停） | 返回列含 `sensitive_note`、`total_pages` |
| 标记 | — | `revoke permission for report_author.sensitive_note`（策略 v2→v3） | 该列实时失权 |
| #2 | `inflight-frozen` | `SELECT id, author_id, pages, title FROM report_book WHERE author_id IN (?,?)`（撤权后、冻结 permit 下） | 3 行预取，Ada 2 本、Grace 1 本 |
| #3 | `plain-readonly` | `SELECT id, name, email FROM report_author` | 2 行，返回列恰为获准子集 |
| #4 | `prefetch-ok` | `SELECT id, name, email FROM report_author` | 2 行，无撤下列 |
| #5 | `prefetch-ok` | `SELECT ... FROM report_book WHERE author_id IN (?,?)` | 3 行，关联结果正确 |
| — | `derived-unauthorized` | **无语句**：执行处拒绝，`denied=[report_author.sensitive_note]` | Future 收到 `FieldAccessDenied` |
| — | `direct-chokepoint` | **无语句**：`QuerySet._execute` chokepoint 拒绝 | 语句序号保持 5 |

关键验收对应：

- 普通只读查询 → `plain-readonly`（#3，返回字段 `{id,name,email}`）。
- 包含延迟预取的查询 → `prefetch-ok`（#4 主查询 + #5 预取结果）。
- 已开始且不应改变约定的读取 → `inflight-frozen`（#1 先于撤权到达并暂停，
  撤权后 #2 预取完成，仍返回 `sensitive_note` 与注解/关联结果）。
- 未经许可的派生查询 → `derived-unauthorized` 与 `direct-chokepoint`
  均零语句。
