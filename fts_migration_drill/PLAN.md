# sqlite-utils 内容表 FTS5 列授权切换：可审核迁移计划与执行核对

- 授权单：`FTS-COL-AUTH-2026-1206-01`（`config/fts_authorization.json`，本次运行文件 sha256 前缀 `d0c8ba21e8903c79a4d4afe8…`）
- 目标库（演练）：`fts_migration_drill/work/app.db`
- 管理工具：sqlite-utils 4.2.2（工作区可编辑安装，源码即本仓库 `sqlite_utils/`），SQLite 3.50.4（Python）/ CLI 3.51.0，FTS5 + `trigram` 分词器可用
- 演练运行：`bash fts_migration_drill/run_drill.sh`（退出码 0，五道闸门全绿）
- 最近一次记录运行：演练 A `20261206T190257-60bc666f`、演练 B `20261206T190257-7863da9d`、正式切换 `20261206T190257-fdaec86f`（完整台账见 `reports/04_migration_audit.json` 的 `ledger`）

## 1. 任务口径与验收标准

维护者要把 sqlite-utils 管理的内容表 `articles` 的 FTS5 索引从旧列授权切换到新列授权，旧索引、历史触发器、新列授权必须**一起切换**，并满足：

1. 产出可审核的迁移计划与执行核对（本文件 + `reports/` 下 JSON/Markdown 证据 + 库内 `fts_migration_audit` 台账）。
2. 实际生效的 FTS 虚表定义与全部触发器只引用获准列；失权列不得出现在索引或触发器 SQL 中。
3. 迁移过程中一部分 DDL 失败时，**原搜索入口 `articles_fts` 仍可搜索、仍能随写入同步**。
4. 先建立带已有记录和同步触发器的内容表；先演练“重建完成、触发器尚未全注册”时失败，再正常执行迁移。
5. 用第二连接重新打开数据库，核对已有匹配，以及修改、插入、删除后实际命中的行和触发器作用范围。
6. 反例红线：**只改 FTS 虚表定义而保留错误触发器的做法判定为不通过**，并给出实测失败证据（`reports/06_negative_control.json`）。

## 2. 列授权切换定义

| 项 | 旧授权（迁移前） | 新授权（迁移后） |
| --- | --- | --- |
| FTS 列 | `title`, `body`, `legacy_keywords` | `title`, `body`, `tags` |
| 新纳入 | — | `tags`（新增授权列，种子数据已含标签） |
| 退出索引 | `legacy_keywords`（历史内部字段） | 不再索引；**基表列保留不删** |
| 搜索入口名 | `articles_fts`（保持不变，sqlite-utils `Table.search()`/`detect_fts()` 约定） | 同名，定义换新 |
| 触发器 | `articles_ai` / `articles_ad` / `articles_au`（sqlite-utils 4.2.x 命名） | 同名三件套，函数体只含新三列 |
| 分词器 | `trigram`（中英混合子串匹配，≥3 字符探针稳定） | 不变 |
| 外部内容 | `content="articles"`（与 sqlite-utils `enable_fts` 生成形态一致，支持 `rebuild_fts()`） | 不变 |

授权清单是唯一事实源：`config/fts_authorization.json`。迁移器启动时校验内容表具备 `approved_columns ∪ legacy_columns`，并把清单文件 sha256 写入台账与核对报告。

## 3. 迁移前现状（阶段 0 自动建立）

`fts_drill/seed.py` 用 sqlite-utils 建表并写入 6 条中英混合记录（id 1–6），随后：

```python
db["articles"].enable_fts(
    ["title", "body", "legacy_keywords"],
    fts_version="FTS5", create_triggers=True, tokenize="trigram",
)
```

实际落库 DDL（证据 `reports/01_legacy_catalog.json`）：

```sql
CREATE VIRTUAL TABLE "articles_fts" USING FTS5 (
    "title", "body", "legacy_keywords",
    tokenize='trigram',
    content="articles"
);

CREATE TRIGGER "articles_ai" AFTER INSERT ON "articles" BEGIN
  INSERT INTO "articles_fts" (rowid, "title", "body", "legacy_keywords")
  VALUES (new.rowid, new."title", new."body", new."legacy_keywords");
END;

CREATE TRIGGER "articles_ad" AFTER DELETE ON "articles" BEGIN
  INSERT INTO "articles_fts" ("articles_fts", rowid, "title", "body", "legacy_keywords")
  VALUES('delete', old.rowid, old."title", old."body", old."legacy_keywords");
END;

CREATE TRIGGER "articles_au" AFTER UPDATE ON "articles" BEGIN
  INSERT INTO "articles_fts" ("articles_fts", rowid, "title", "body", "legacy_keywords")
  VALUES('delete', old.rowid, old."title", old."body", old."legacy_keywords");
  INSERT INTO "articles_fts" (rowid, "title", "body", "legacy_keywords")
  VALUES (new.rowid, new."title", new."body", new."legacy_keywords");
END;
```

旧索引的基线语义（演练 A 第二连接实测）：`oldkeyword`（仅存在于 `legacy_keywords`）命中 `[1,2]`；`governance`（仅存在于新列 `tags`）在旧索引命中 `[]`。

## 4. 安全迁移设计：并行暂存 + 单事务原子切换

核心不变量：**在新索引与新触发器全部建好并验证之前，绝不破坏旧入口的任何对象。**

```
articles (基表, 始终不动数据与列)
 ├── articles_fts        旧规范入口（旧三列）+ articles_ai/ad/au（旧列触发器）  ← 失败窗口内继续服务
 └── articles_fts_new     暂存新索引（新三列，回填）+ articles_fts_new_ai/ad/au（新列触发器，逐个注册）
```

步骤（实现：`fts_drill/migration.py`；逐句渲染 SQL 留痕：`sql/rendered_migration.sql`；人工评审脚本：`sql/FTS_MIGRATION.sql`）：

1. **台账与备份**：建 `fts_migration_audit` 台账；用 SQLite Backup API 生成一致性备份到 `work/backups/`（本轮含 `00_legacy_pristine.db` 与三次运行前备份）。
2. **预检**：校验授权列在基表存在；快照旧 FTS/触发器目录。
3. **清理同名暂存**（幂等/可重入）：`DROP TRIGGER IF EXISTS articles_fts_new_*`、`DROP TABLE IF EXISTS articles_fts_new`，清除上次失败残留。
4. **重建暂存索引**：`CREATE VIRTUAL TABLE articles_fts_new USING fts5("title","body","tags", tokenize='trigram', content="articles")`，随后 `INSERT … SELECT id,title,body,tags FROM articles` 回填，并核对基表行数 == 暂存索引行数。
5. **逐个注册暂存触发器**：先 `_ai`，再 `_ad`，最后 `_au`（每步独立提交并记台账）。双写期间，基表写入会同时维护旧入口与已注册的暂存索引；部分注册不影响旧入口。
6. **原子切换（一个显式事务 `BEGIN IMMEDIATE`）**：
   - `DROP TRIGGER articles_ai / articles_ad / articles_au`（历史触发器，旧列）；
   - `DROP TABLE articles_fts`（旧虚表及其影子表；外部内容表的基表 `articles` 不受影响）；
   - 用获准列重建规范名 `articles_fts` 并从基表回填；
   - 以 sqlite-utils 约定名重建 `articles_ai/_ad/_au`，函数体只含 `title/body/tags`；
   - `COMMIT`。任一步异常即 `ROLLBACK`，旧 FTS 与旧触发器（含函数体）整体恢复。
7. **收尾与审计**：删除暂存触发器与暂存虚表；用 `authorization.evaluate_catalog` 做 14 项目录审计（FTS 列逐项相等、触发器三件套齐全、每个触发器的 NEW/OLD 引用集合恰为获准列、SQL 文本不含失权列标识符、无暂存残留）；`PRAGMA integrity_check`。

为什么不能“只改虚表定义”：FTS 列清单改变后，旧触发器的 `INSERT INTO articles_fts(…,"legacy_keywords")` 与新虚表列不匹配，所有触发写都会失败（见第 6 节反例）。因此**索引定义与三个触发器必须在同一切换中成套替换**；本方案的切换事务正是这一“成套切换”的落点。

## 5. 两次故障演练（先失败、后正常）

编排器 `fts_drill/run_demo.py` 在同一个 `work/app.db` 上按顺序执行；每次故障后都用**全新 `sqlite3.connect` 第二连接**复核。

### 演练 A：重建完成、触发器尚未全注册时失败（题目指定场景）

- 注入点：暂存索引已建、已回填、行数一致，且仅注册 `articles_fts_new_ai` 后抛出 `MigrationFault`（`FAULT_BUILD_PARTIAL`）；`_ad/_au` 未创建。
- 失败后目录实测（`reports/02_drill_build_failure.json`，`passed=true`）：
  - 规范入口 `articles_fts` 仍是旧定义 `[title, body, legacy_keywords]`；旧三件套 `articles_ai/ad/au` 全部在场，且 SQL 仍提及 `legacy_keywords`；
  - 暂存侧恰好只有 `articles_fts_new_ai` 一个触发器（“尚未全注册”的直接证据），暂存对象残留被如实记录；
  - 第二连接只读核对：`oldkeyword → [1,2]`，`governance → []`（旧授权语义）；
  - 第二连接写入并经**旧触发器**同步：`UPDATE id=5` 追加 `drillabuildmarker` → MATCH 命中 `[5]`；插入临时行（自增 id=7，标记 `drillainsertmarker`）→ 命中 `[7]`；删除该临时行 → 命中 `[]`；`UPDATE id=3` 的失权列 `legacy_keywords` 追加 `drilllegacywrite` → 旧索引命中 `[3]`（证明旧触发器作用范围仍是旧授权列）。
- 结论：**非破坏阶段的 DDL 失败对原搜索入口零影响**；失败尝试的台账状态为 `injected_fault`，残留暂存对象由正式运行的幂等清理步骤接管。

### 演练 B：切换事务中途 DDL 失败（加严的原子性验证）

- 注入点：切换事务内已删除旧三件套与旧 `articles_fts`、尚未创建新对象时抛错（`FAULT_CUTOVER_MIDWAY`），运行器执行 `ROLLBACK`。
- 第二连接实测（`reports/03_drill_cutover_rollback.json`，`passed=true`）：
  - 回滚后 `articles_fts` 列恢复为 `[title, body, legacy_keywords]`，DDL 仍含 `content="articles"` 与 `legacy_keywords`；
  - 规范三件套按名与按函数体完整恢复（三个触发器 SQL 均再次包含 `legacy_keywords`）；
  - `oldkeyword → [1,2]`；第二连接 `UPDATE id=4` 追加 `drillcutovermarker` 后经恢复的旧 `_au` 命中 `[4]`；
  - 台账中该次运行留下 4 条 `rolled_back` 步骤与 1 条 `rollback` 完成记录。
- 该探针在 SQLite 3.50.4 上额外验证了 FTS5 虚表的 `DROP/CREATE` 参与事务回滚（最小探针见会话过程，结论与正式演练一致）。

### 正式迁移

无故障重跑同一数据库：自动清理 A/B 残留暂存对象 → 完整重建暂存与三触发器 → 原子切换 → 清理暂存 → 目录审计 **14/14 PASS**；台账 `production-cutover` 30 条步骤全部 `ok`。演练期间写入的标记（`drillabuildmarker@id5`、`drillcutovermarker@id4`、`drilllegacywrite@legacy_keywords@id3`）被正式回填从基表带入新索引或按授权排除，形成跨失败窗口的数据连续性证据。

## 6. 反例对照：只换 FTS 定义、保留错误触发器（红线不通过）

`fts_drill/negative_control.py` 在独立库 `work/negative_control.db` 上复现错误做法：只 `DROP/CREATE articles_fts` 为新三列并回填，**保留**旧 `articles_ai/ad/au`。报告 `reports/06_negative_control.json`（`approach_rejected=true`）：

- 回填后表面搜索可用：`governance → [3]`、`oldkeyword → []`——这正是该做法的迷惑性；
- 三类写入全部失败且语句回滚，错误完全一致：

```
INSERT  -> OperationalError: table articles_fts has no column named legacy_keywords
UPDATE  -> OperationalError: table articles_fts has no column named legacy_keywords
DELETE  -> OperationalError: table articles_fts has no column named legacy_keywords
```

- 回滚核对：失败 INSERT 后标记行持久化计数 0；失败 UPDATE 后标记串在基表计数 0；失败 DELETE 后 id=3 仍在（计数 1）；
- 目录审计拒绝该状态：三个旧触发器各触发 3 项失败（NEW/OLD 引用集合 ≠ 获准列、引用失权列、SQL 文本含失权列标识符），共 9 条拒绝项。

结论：**“只变更 FTS 虚表定义而保留错误触发器”会让所有写路径失效，审核不予通过**；本迁移的成套切换（第 4 节）是唯一通过路径。

## 7. 第二连接独立执行核对（`fts_drill/verify.py`，独立进程，41/41 PASS）

正式迁移后，编排器以**子进程**运行 `python -m fts_drill.verify`，它新建自己的 `sqlite3` 连接（并另开 sqlite-utils 连接），产出 `reports/05_verification_report.json` 与 `reports/05_verification_report.md`。最近一次运行 **41/41 全部 PASS**。

### 7.1 实际对象与列授权（目录审计）

- `PRAGMA table_info(articles_fts)` = `["title","body","tags"]`，与授权清单逐项相等；
- `sqlite_master` 中触发器恰为 `articles_ai / articles_ad / articles_au`（无 `_fts_new` 残留、无历史异名）；
- 三个触发器的 NEW/OLD 引用集合均恰为 `{title,body,tags}`；SQL 文本中 `legacy_keywords` 出现次数均为 0（CLI 独立复核同样为 0）；
- `PRAGMA integrity_check = ok`。

### 7.2 已有匹配：新 FTS 命中行 vs 获准列 `LIKE '%词%'` 独立预言

| 探针 | 语义/所在列 | 新 FTS 实际命中 | LIKE 预言 |
| --- | --- | --- | --- |
| `migration` | tags，id1 | `[1]` | `[1]` |
| `governance` | tags，id3 | `[3]` | `[3]` |
| `authorization` | tags，id3 | `[3]` | `[3]` |
| `triggers` | body/tags，id4 | `[4]` | `[4]` |
| `audit` / `scope` | tags，id4 | `[4]` / `[4]` | 一致 |
| `rollback` | tags，id5 | `[5]` | `[5]` |
| `drillabuildmarker` | 演练 A 写入 body，id5 | `[5]` | `[5]` |
| `drillcutovermarker` | 演练 B 写入 body，id4 | `[4]` | `[4]` |
| `officemarker` | body，id6（删除前） | `[6]` | `[6]` |
| `迁移指南` | title，id1 | `[1]` | `[1]` |
| `触发器` | title/body：id1、id5 | `[1,5]` | `[1,5]` |
| `全文索引` | body，id1 | `[1]` | `[1]` |
| `失败演练` | title，id5 | `[5]` | `[5]` |

授权边界（失权列词必须为空）：`oldkeyword → []`、`legacygamma → []`、`drilllegacywrite → []`（这些串仍在基表 `legacy_keywords` 中，数据未丢，只是不再入索引）。

### 7.3 修改 / 插入 / 删除后实际命中与触发器范围（同一第二连接实时写入）

| 操作 | 核对 | 实测 |
| --- | --- | --- |
| `UPDATE id=2`，body 追加 `verifyupdatemarker` | `_au` 同步后 MATCH | 命中 `[2]`；`articles_fts` 中 rowid=2 仅 1 条（delete+insert 无重复） |
| `UPDATE id=3`，仅改失权列 `legacy_keywords` 追加 `verifyunauthwrite` | 触发器不报错且索引不被污染 | MATCH `verifyunauthwrite → []`；同次 `_au` 重建后 `governance → [3]` 仍正确 |
| `INSERT` 新行（body 含 `verifyinsertmarker`） | `_ai` 同步 | 新 id=7，MATCH 命中 `[7]` |
| `DELETE id=6`（含 `officemarker`） | `_ad` 移除索引项 | 删除前 `officemarker → [6]`；删除后 `→ []`；`articles_fts` rowid=6 计数 0；基表 id=6 计数 0 |

最终库内数据形态（CLI 复核）：`articles` 剩 id 1–5 与新插入 id 7（id 6 已按核对删除）；FTS 与基表一致。

### 7.4 sqlite-utils 原搜索入口兼容性

- `sqlite_utils.Database(work/app.db)["articles"].detect_fts()` 返回 `articles_fts`；
- `table.search("verifyupdatemarker") → [2]`、`search("governance") → [3]`、`search("verifyinsertmarker") → [7]`（sqlite-utils 独立连接，读到第二连接已提交写入）；
- 调用 `table.rebuild_fts()`（FTS5 `'rebuild'`，按新列定义从 `content="articles"` 重建）后：`verifyupdatemarker → [2]`、`verifyinsertmarker → [7]`、`officemarker → []`、`oldkeyword → []`。

## 8. 审计台账与备份

- 库内台账表 `fts_migration_audit(seq, run_id, run_label, phase, step, status, sql_text, detail, created_at)` 记录全部运行；最近一轮汇总（CLI 分组计数）：
  - `drill-A-build-partial`：11 `ok` + 1 `injected_fault`；
  - `drill-B-cutover-rollback`：15 `ok` + 4 `rolled_back` + 1 `rollback`；
  - `production-cutover`：30 `ok`。
- 结构化证据：`reports/02_drill_build_failure.json`、`reports/03_drill_cutover_rollback.json`、`reports/04_migration_audit.json`（含每次运行的完整台账与目录快照）、`reports/05_verification_report.json/.md`、`reports/06_negative_control.json`、`reports/run_result.json`、`reports/demo_console.log`。
- 备份（SQLite 在线备份 API，`work/backups/`）：`00_legacy_pristine.db`（原始种子）、`app.before-drill-A-*.bak`、`app.before-drill-B-*.bak`、`app.before-production-cutover-*.bak`（正式切换前的演练后状态）。

## 9. 回滚预案

| 失败位置 | 机制 | 恢复方式 |
| --- | --- | --- |
| 暂存构建/触发器注册阶段（演练 A 类） | 旧入口对象全程未动；失败仅留下 `articles_fts_new*` 暂存对象 | 原入口无需恢复；重跑迁移器会先 `DROP IF EXISTS` 暂存对象再重建（已验证幂等）。如需手工清理：`DROP TRIGGER articles_fts_new_ai/ad/au; DROP TABLE articles_fts_new;` |
| 切换事务执行中（演练 B 类） | 全部切换语句在一个 `BEGIN IMMEDIATE` 事务内，异常即 `ROLLBACK` | 旧 FTS 与旧触发器（含函数体）由事务回滚完整恢复，第二连接搜索/写入同步已实测 |
| 切换提交后、核对发现异常 | 事务已提交，暂存已清理 | 停写并恢复 `work/backups/app.before-production-cutover.<run_id>.bak`（生产环境应在变更前做文件级/快照备份并保留旧索引至核对通过）；或按 `reports/01_legacy_catalog.json` 中的旧 DDL 重建旧 FTS 与旧触发器后回填 |

生产建议：在低峰窗口执行；执行前对库文件做一次冷备份或 Litestream/快照；迁移期间避免长写事务；若表很大，暂存回填可改用分批 `INSERT … SELECT … LIMIT/OFFSET` 或先建表再 `INSERT` 后建触发器（本演练数据量小，采用一次性回填）；`trigram` 要求 SQLite ≥ 3.34，且查询词长度建议 ≥ 3 字符（短词可评估 `unicode61` + 中文分词或 `porter`）。

## 10. 复现方式

```sh
# 一键：重建演示库 -> 演练 A -> 演练 B -> 正式迁移 -> 反例 -> 第二连接核对
bash fts_migration_drill/run_drill.sh

# 或分步
cd fts_migration_drill
../.venv/bin/python -m fts_drill.run_demo
../.venv/bin/python -m fts_drill.verify --db work/app.db \
  --manifest config/fts_authorization.json \
  --json reports/05_verification_report.json --md reports/05_verification_report.md
../.venv/bin/python -m fts_drill.negative_control --db work/negative_control.db
```

仅运行仓库自带原子性基线（未改动 `sqlite_utils/` 源码）：`.venv/bin/python -m pytest -q -o addopts= tests/test_atomic.py` → 29 passed。

## 11. 本次执行结论

- 五道闸门 `run_result.json` 全部 `true`：演练 A 原入口存活、演练 B 回滚恢复、正式迁移目录审计通过、反例被拒绝、第二连接行为核对 41/41。
- 实际 `articles_fts` 与 `articles_ai/ad/au` 均只使用授权列 `title/body/tags`；失权列 `legacy_keywords` 已从索引与触发器中彻底移除，基表数据保留。
- 两次 DDL 失败演练分别覆盖“重建后触发器未注册”和“切换事务中途”两个窗口，原搜索入口在失败期间与回滚后均经第二连接验证可搜索、可同步。
- 仅替换虚表定义而保留旧触发器的错误路径已被独立反例证明会导致全部写操作失败并被审计拒绝，满足题目红线。
