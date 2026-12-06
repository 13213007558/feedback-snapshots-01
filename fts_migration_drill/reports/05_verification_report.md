# FTS 迁移独立核对报告（第二连接）

- 数据库：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/57374/workspace-002/fts_migration_drill/work/app.db`
- SQLite：3.50.4
- 授权单：`FTS-COL-AUTH-2026-1206-01` sha256 `d0c8ba21e8903c79…`
- 获准列：`title, body, tags`
- 总体结论：**全部通过 ✅**

## 核对项

| 结果 | 核对项 | 证据 |
| --- | --- | --- |
| ✅ | 内容表 articles 存在 | `"articles"` |
| ✅ | 规范搜索入口 articles_fts 存在 | `"articles_fts"` |
| ✅ | FTS 虚表实际列与授权清单逐项一致 | `{"actual": ["title", "body", "tags"], "approved": ["title", "body", "tags"]}` |
| ✅ | 同步触发器为 sqlite-utils 约定的 _ai/_ad/_au 三件套且无历史残留 | `{"actual": ["articles_ad", "articles_ai", "articles_au"], "expected": ["articles_ad", "articles_ai", "articles_au"]}` |
| ✅ | 触发器 articles_ad 的 NEW/OLD 引用恰好是获准列 | `{"referenced": ["body", "tags", "title"], "approved": ["title", "body", "tags"]}` |
| ✅ | 触发器 articles_ad 未通过 NEW./OLD. 引用失权列 | `{"deauthorized_references": []}` |
| ✅ | 触发器 articles_ad 的 SQL 文本不包含任何失权列标识符 | `{"deauthorized_mentions": []}` |
| ✅ | 触发器 articles_ai 的 NEW/OLD 引用恰好是获准列 | `{"referenced": ["body", "tags", "title"], "approved": ["title", "body", "tags"]}` |
| ✅ | 触发器 articles_ai 未通过 NEW./OLD. 引用失权列 | `{"deauthorized_references": []}` |
| ✅ | 触发器 articles_ai 的 SQL 文本不包含任何失权列标识符 | `{"deauthorized_mentions": []}` |
| ✅ | 触发器 articles_au 的 NEW/OLD 引用恰好是获准列 | `{"referenced": ["body", "tags", "title"], "approved": ["title", "body", "tags"]}` |
| ✅ | 触发器 articles_au 未通过 NEW./OLD. 引用失权列 | `{"deauthorized_references": []}` |
| ✅ | 触发器 articles_au 的 SQL 文本不包含任何失权列标识符 | `{"deauthorized_mentions": []}` |
| ✅ | 切换后无 fts_new 暂存对象残留 | `[]` |
| ✅ | PRAGMA integrity_check 返回 ok | `"ok"` |
| ✅ | 基线 MATCH 'migration' 与获准列 LIKE 预言一致 | `{"match": [1], "oracle": [1], "error": null}` |
| ✅ | 基线 MATCH 'governance' 与获准列 LIKE 预言一致 | `{"match": [3], "oracle": [3], "error": null}` |
| ✅ | 基线 MATCH 'authorization' 与获准列 LIKE 预言一致 | `{"match": [3], "oracle": [3], "error": null}` |
| ✅ | 基线 MATCH 'triggers' 与获准列 LIKE 预言一致 | `{"match": [4], "oracle": [4], "error": null}` |
| ✅ | 基线 MATCH 'audit' 与获准列 LIKE 预言一致 | `{"match": [4], "oracle": [4], "error": null}` |
| ✅ | 基线 MATCH 'scope' 与获准列 LIKE 预言一致 | `{"match": [4], "oracle": [4], "error": null}` |
| ✅ | 基线 MATCH 'rollback' 与获准列 LIKE 预言一致 | `{"match": [5], "oracle": [5], "error": null}` |
| ✅ | 基线 MATCH 'drillabuildmarker' 与获准列 LIKE 预言一致 | `{"match": [5], "oracle": [5], "error": null}` |
| ✅ | 基线 MATCH 'drillcutovermarker' 与获准列 LIKE 预言一致 | `{"match": [4], "oracle": [4], "error": null}` |
| ✅ | 基线 MATCH 'officemarker' 与获准列 LIKE 预言一致 | `{"match": [6], "oracle": [6], "error": null}` |
| ✅ | 基线 MATCH '迁移指南' 与获准列 LIKE 预言一致 | `{"match": [1], "oracle": [1], "error": null}` |
| ✅ | 基线 MATCH '触发器' 与获准列 LIKE 预言一致 | `{"match": [1, 5], "oracle": [1, 5], "error": null}` |
| ✅ | 基线 MATCH '全文索引' 与获准列 LIKE 预言一致 | `{"match": [1], "oracle": [1], "error": null}` |
| ✅ | 基线 MATCH '失败演练' 与获准列 LIKE 预言一致 | `{"match": [5], "oracle": [5], "error": null}` |
| ✅ | 失权列词 'oldkeyword' 不进入新索引 | `{"match": [], "base_rows_with_term": []}` |
| ✅ | 失权列词 'legacygamma' 不进入新索引 | `{"match": [], "base_rows_with_term": []}` |
| ✅ | 失权列词 'drilllegacywrite' 不进入新索引 | `{"match": [], "base_rows_with_term": []}` |
| ✅ | 删除前 officemarker 命中第 6 行 | `[6]` |
| ✅ | 修改获准列后新标记实际命中 id=2（_au 触发器生效） | `{"hits": [2], "error": null}` |
| ✅ | 更新后 FTS 中 rowid=2 仍只有一条索引记录（delete+insert 模式） | `{"fts_rows_for_rowid_2": 1}` |
| ✅ | 写失权列 legacy_keywords 不报错且不污染新索引（触发器范围=获准列） | `{"hits": [], "error": null}` |
| ✅ | 同一 UPDATE 触发新 _au 后，获准列索引保持正确（governance -> [3]） | `{"hits": [3], "error": null}` |
| ✅ | 第二连接插入新行后经 _ai 触发器立即命中 | `{"new_id": 7, "hits": [7], "error": null}` |
| ✅ | 删除 id=6 后 _ad 触发器移除索引项，officemarker 不再命中 | `{"before": [6], "after": [], "fts_rowid_6": 0, "base_row_6": 0, "error": null}` |
| ✅ | sqlite-utils .search() 仍指向迁移后的 articles_fts 且跨连接读到写入 | `{"detect_fts": "articles_fts", "verifyupdatemarker": [2], "governance": [3], "verifyinsertmarker": [7]}` |
| ✅ | sqlite-utils rebuild_fts() 按新列定义重建后搜索矩阵仍正确 | `{"verifyupdatemarker": [2], "verifyinsertmarker": [7], "officemarker": [], "oldkeyword": []}` |

## 基线匹配矩阵

| 检索词 | 新 FTS 命中 rowid | 获准列 LIKE 预言 | 备注 |
| --- | --- | --- | --- |
| `migration` | [1] | [1] |  |
| `governance` | [3] | [3] |  |
| `authorization` | [3] | [3] |  |
| `triggers` | [4] | [4] |  |
| `audit` | [4] | [4] |  |
| `scope` | [4] | [4] |  |
| `rollback` | [5] | [5] |  |
| `drillabuildmarker` | [5] | [5] |  |
| `drillcutovermarker` | [4] | [4] |  |
| `officemarker` | [6] | [6] |  |
| `迁移指南` | [1] | [1] |  |
| `触发器` | [1, 5] | [1, 5] |  |
| `全文索引` | [1] | [1] |  |
| `失败演练` | [5] | [5] |  |
| `oldkeyword` | [] | [] |  |
| `legacygamma` | [] | [] |  |
| `drilllegacywrite` | [] | [] |  |
| `sqlite` | [1] | [1] |  |
| `safety` | [2] | [2] |  |
| `legacydelta` | [] | [] |  |
| `legacyepsilon` | [] | [] |  |
| `legacyzeta` | [] | [] |  |
| `office` | [6] | [6] |  |

## 实际生效的 FTS DDL

```sql
CREATE VIRTUAL TABLE "articles_fts" USING FTS5 (
    "title",
    "body",
    "tags",
    tokenize='trigram',
    content="articles"
)
```

## 实际生效的触发器 SQL

### `articles_ad`

```sql
CREATE TRIGGER "articles_ad" AFTER DELETE ON "articles" BEGIN
  INSERT INTO "articles_fts" ("articles_fts", rowid, "title", "body", "tags") VALUES('delete', old.rowid, old."title", old."body", old."tags");
END
```

### `articles_ai`

```sql
CREATE TRIGGER "articles_ai" AFTER INSERT ON "articles" BEGIN
  INSERT INTO "articles_fts" (rowid, "title", "body", "tags") VALUES (new.rowid, new."title", new."body", new."tags");
END
```

### `articles_au`

```sql
CREATE TRIGGER "articles_au" AFTER UPDATE ON "articles" BEGIN
  INSERT INTO "articles_fts" ("articles_fts", rowid, "title", "body", "tags") VALUES('delete', old.rowid, old."title", old."body", old."tags");
  INSERT INTO "articles_fts" (rowid, "title", "body", "tags") VALUES (new.rowid, new."title", new."body", new."tags");
END
```

## sqlite-utils 入口核对

- sqlite-utils：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261207-0000/jobs/57374/workspace-002/sqlite_utils/__init__.py`
- 重建前：`{"detect_fts": "articles_fts", "verifyupdatemarker": [2], "governance": [3], "verifyinsertmarker": [7]}`
- 重建后：`{"verifyupdatemarker": [2], "verifyinsertmarker": [7], "officemarker": [], "oldkeyword": []}`
