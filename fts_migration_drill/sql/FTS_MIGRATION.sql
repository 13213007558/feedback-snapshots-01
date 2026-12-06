-- ============================================================================
-- FTS5 列授权切换评审脚本（articles：title,body,legacy_keywords -> title,body,tags）
-- 授权单: FTS-COL-AUTH-2026-1206-01
-- 本脚本与 fts_drill/migration.py 渲染并实际执行的语句一致；
-- 机器执行留痕见 reports/04_migration_audit.json 与 sql/rendered_migration.sql。
-- 安全策略：先建并行暂存索引（不触碰 articles_fts 旧入口），验证后在单个事务内
-- 完成“删旧触发器 -> 删旧 FTS -> 建新 FTS -> 回填 -> 建新触发器”的成套切换。
-- SQLite >= 3.34（trigram）；演练环境 3.50.4。
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 0. 执行前核对（只读）
-- ----------------------------------------------------------------------------
-- PRAGMA table_info(articles);                 -- 必须同时存在 title/body/tags/legacy_keywords
-- SELECT name, sql FROM sqlite_master WHERE type='trigger' AND tbl_name='articles';
-- SELECT count(*) FROM articles;
-- 备份：sqlite3 work/app.db ".backup work/backups/app.pre-fts-switch.bak"

-- ----------------------------------------------------------------------------
-- 1. 非破坏阶段：暂存新索引 + 回填 + 新触发器（失败可直接 DROP 暂存对象，旧入口不受影响）
-- ----------------------------------------------------------------------------
DROP TRIGGER IF EXISTS "articles_fts_new_ai";
DROP TRIGGER IF EXISTS "articles_fts_new_ad";
DROP TRIGGER IF EXISTS "articles_fts_new_au";
DROP TABLE IF EXISTS "articles_fts_new";

CREATE VIRTUAL TABLE "articles_fts_new" USING FTS5 (
    "title",
    "body",
    "tags",
    tokenize='trigram',
    content="articles"
);

INSERT INTO "articles_fts_new" (rowid, "title", "body", "tags")
SELECT "id", "title", "body", "tags" FROM "articles";

-- 回填行数必须等于基表行数：
-- SELECT (SELECT count(*) FROM articles) AS base_rows,
--        (SELECT count(*) FROM articles_fts_new) AS staging_rows;

CREATE TRIGGER "articles_fts_new_ai" AFTER INSERT ON "articles" BEGIN
  INSERT INTO "articles_fts_new" (rowid, "title", "body", "tags")
  VALUES (new.rowid, new."title", new."body", new."tags");
END;

CREATE TRIGGER "articles_fts_new_ad" AFTER DELETE ON "articles" BEGIN
  INSERT INTO "articles_fts_new" ("articles_fts_new", rowid, "title", "body", "tags")
  VALUES('delete', old.rowid, old."title", old."body", old."tags");
END;

CREATE TRIGGER "articles_fts_new_au" AFTER UPDATE ON "articles" BEGIN
  INSERT INTO "articles_fts_new" ("articles_fts_new", rowid, "title", "body", "tags")
  VALUES('delete', old.rowid, old."title", old."body", old."tags");
  INSERT INTO "articles_fts_new" (rowid, "title", "body", "tags")
  VALUES (new.rowid, new."title", new."body", new."tags");
END;

-- 暂存冒烟：SELECT rowid FROM articles_fts_new WHERE articles_fts_new MATCH 'governance';  -- 期望 3

-- ----------------------------------------------------------------------------
-- 2. 原子切换事务：旧索引/旧触发器与新授权定义成套替换；任一语句失败则 ROLLBACK
-- ----------------------------------------------------------------------------
BEGIN IMMEDIATE;

DROP TRIGGER IF EXISTS "articles_ai";
DROP TRIGGER IF EXISTS "articles_ad";
DROP TRIGGER IF EXISTS "articles_au";
DROP TABLE "articles_fts";

CREATE VIRTUAL TABLE "articles_fts" USING FTS5 (
    "title",
    "body",
    "tags",
    tokenize='trigram',
    content="articles"
);

INSERT INTO "articles_fts" (rowid, "title", "body", "tags")
SELECT "id", "title", "body", "tags" FROM "articles";

CREATE TRIGGER "articles_ai" AFTER INSERT ON "articles" BEGIN
  INSERT INTO "articles_fts" (rowid, "title", "body", "tags")
  VALUES (new.rowid, new."title", new."body", new."tags");
END;

CREATE TRIGGER "articles_ad" AFTER DELETE ON "articles" BEGIN
  INSERT INTO "articles_fts" ("articles_fts", rowid, "title", "body", "tags")
  VALUES('delete', old.rowid, old."title", old."body", old."tags");
END;

CREATE TRIGGER "articles_au" AFTER UPDATE ON "articles" BEGIN
  INSERT INTO "articles_fts" ("articles_fts", rowid, "title", "body", "tags")
  VALUES('delete', old.rowid, old."title", old."body", old."tags");
  INSERT INTO "articles_fts" (rowid, "title", "body", "tags")
  VALUES (new.rowid, new."title", new."body", new."tags");
END;

COMMIT;

-- ----------------------------------------------------------------------------
-- 3. 切换后清理暂存对象（确认新入口核对通过后执行）
-- ----------------------------------------------------------------------------
DROP TRIGGER IF EXISTS "articles_fts_new_ai";
DROP TRIGGER IF EXISTS "articles_fts_new_ad";
DROP TRIGGER IF EXISTS "articles_fts_new_au";
DROP TABLE IF EXISTS "articles_fts_new";

-- ----------------------------------------------------------------------------
-- 4. 审核核对（应全部满足）
-- ----------------------------------------------------------------------------
-- PRAGMA table_info(articles_fts);
--   -> name 依次为 title, body, tags
-- SELECT name, sql FROM sqlite_master WHERE type='trigger' AND tbl_name='articles' ORDER BY name;
--   -> 仅 articles_ai/ad/au，且 SQL 中不再出现 legacy_keywords
-- SELECT rowid FROM articles_fts WHERE articles_fts MATCH 'governance';  -> 3
-- SELECT rowid FROM articles_fts WHERE articles_fts MATCH 'oldkeyword';  -> 空（失权列已退出）
-- PRAGMA integrity_check;                                                -> ok
