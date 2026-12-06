-- Rendered exact DDL/DML executed by the successful migration run
-- run_id=20261206T190257-fdaec86f manifest_sha256=d0c8ba21e8903c79a4d4afe8a3aaf8e45408306bc8a6e099e2067016ff4be634

-- [cleanup/drop-staging-trigger_ai] status=ok
DROP TRIGGER IF EXISTS "articles_fts_new_ai";

-- [cleanup/drop-staging-trigger_ad] status=ok
DROP TRIGGER IF EXISTS "articles_fts_new_ad";

-- [cleanup/drop-staging-trigger_au] status=ok
DROP TRIGGER IF EXISTS "articles_fts_new_au";

-- [cleanup/drop-staging-fts] status=ok
DROP TABLE IF EXISTS "articles_fts_new";

-- [build/create-staging-fts] status=ok
CREATE VIRTUAL TABLE "articles_fts_new" USING FTS5 (
    "title",
    "body",
    "tags",
    tokenize='trigram',
    content="articles"
);

-- [build/backfill-staging] status=ok
INSERT INTO "articles_fts_new" (rowid, "title", "body", "tags") SELECT "id", "title", "body", "tags" FROM "articles";

-- [build/register-staging-insert-trigger] status=ok
CREATE TRIGGER "articles_fts_new_ai" AFTER INSERT ON "articles" BEGIN
  INSERT INTO "articles_fts_new" (rowid, "title", "body", "tags") VALUES (new.rowid, new."title", new."body", new."tags");
END;

-- [build/register-staging-delete-trigger] status=ok
CREATE TRIGGER "articles_fts_new_ad" AFTER DELETE ON "articles" BEGIN
  INSERT INTO "articles_fts_new" ("articles_fts_new", rowid, "title", "body", "tags") VALUES('delete', old.rowid, old."title", old."body", old."tags");
END;

-- [build/register-staging-update-trigger] status=ok
CREATE TRIGGER "articles_fts_new_au" AFTER UPDATE ON "articles" BEGIN
  INSERT INTO "articles_fts_new" ("articles_fts_new", rowid, "title", "body", "tags") VALUES('delete', old.rowid, old."title", old."body", old."tags");
  INSERT INTO "articles_fts_new" (rowid, "title", "body", "tags") VALUES (new.rowid, new."title", new."body", new."tags");
END;

-- [cutover/drop-historical-trigger_ai] status=ok
DROP TRIGGER IF EXISTS "articles_ai";

-- [cutover/drop-historical-trigger_ad] status=ok
DROP TRIGGER IF EXISTS "articles_ad";

-- [cutover/drop-historical-trigger_au] status=ok
DROP TRIGGER IF EXISTS "articles_au";

-- [cutover/drop-old-fts] status=ok
DROP TABLE "articles_fts";

-- [cutover/create-canonical-fts] status=ok
CREATE VIRTUAL TABLE "articles_fts" USING FTS5 (
    "title",
    "body",
    "tags",
    tokenize='trigram',
    content="articles"
);

-- [cutover/backfill-canonical] status=ok
INSERT INTO "articles_fts" (rowid, "title", "body", "tags") SELECT "id", "title", "body", "tags" FROM "articles";

-- [cutover/create-canonical-trigger_ai] status=ok
CREATE TRIGGER "articles_ai" AFTER INSERT ON "articles" BEGIN
  INSERT INTO "articles_fts" (rowid, "title", "body", "tags") VALUES (new.rowid, new."title", new."body", new."tags");
END;

-- [cutover/create-canonical-trigger_ad] status=ok
CREATE TRIGGER "articles_ad" AFTER DELETE ON "articles" BEGIN
  INSERT INTO "articles_fts" ("articles_fts", rowid, "title", "body", "tags") VALUES('delete', old.rowid, old."title", old."body", old."tags");
END;

-- [cutover/create-canonical-trigger_au] status=ok
CREATE TRIGGER "articles_au" AFTER UPDATE ON "articles" BEGIN
  INSERT INTO "articles_fts" ("articles_fts", rowid, "title", "body", "tags") VALUES('delete', old.rowid, old."title", old."body", old."tags");
  INSERT INTO "articles_fts" (rowid, "title", "body", "tags") VALUES (new.rowid, new."title", new."body", new."tags");
END;

-- [cleanup/drop-staging-trigger_ai] status=ok
DROP TRIGGER IF EXISTS "articles_fts_new_ai";

-- [cleanup/drop-staging-trigger_ad] status=ok
DROP TRIGGER IF EXISTS "articles_fts_new_ad";

-- [cleanup/drop-staging-trigger_au] status=ok
DROP TRIGGER IF EXISTS "articles_fts_new_au";

-- [cleanup/drop-staging-fts] status=ok
DROP TABLE IF EXISTS "articles_fts_new";
