# 延迟 QuerySet 字段授权 — 验收证据

- 结果: **ALL CHECKS PASSED**
- 撤下列: `report_author.sensitive_note`

## 验收检查

| # | 检查 | 结果 | 细节 |
| --- | --- | --- | --- |
| 1 | 预览基础 QuerySet 的 SQL 包含获准的敏感列 | PASS | sql=SELECT "id" "id","name" "name","email" "email","sensitive_note" "sensitive_note" FROM "report_author" |
| 2 | clone 派生查询预览包含关联 JOIN、聚合注解与敏感列 | PASS | refs=['report_author.email', 'report_author.id', 'report_author.name', 'report_author.sensitive_note', 'report_book.author_id', 'report_book.id', 'report_book.pages', 'report_book.title']; sql=SELECT "report_author"."id" "id","report_author"."name" "name","report_author"."email" "email","report_author"."sensitive_note" "sensitive_note",SUM("report_book"."pages") "total_pages" FROM "report_author" LEFT OUTER JOIN "report_book" ON "report_author"."id"="report_book"."author_id" GROUP BY "report_author"."name","report_author"."sensitive_note","report_author"."email","report_author"."id" |
| 3 | 预览只构建 SQL，未向 SQLite 发送任何语句 | PASS | records=0 |
| 4 | 已开始的获准查询主语句已被 SQLite 实际接收并在边界暂停 | PASS | record=#1 cols=['id', 'name', 'email', 'sensitive_note', 'total_pages'] |
| 5 | 撤权后实时策略不再允许该列 | PASS | policy_version=3 |
| 6 | 已开始查询在撤权后仍按冻结约定完成并返回两行 | PASS | rows=2 |
| 7 | 冻结范围保留了注解结果（跨表 SUM） | PASS | ada=320 grace=80 |
| 8 | 已开始查询的延迟预取在撤权后仍返回正确关联结果 | PASS | books={'Ada Lovelace': [('Analytical Engine Notes', 120), ('QuerySet Patterns', 200)], 'Grace Hopper': [('Compiler Design', 80)]} |
| 9 | 时间线：含撤下列的主语句先于撤权标记到达，预取语句在撤权之后发出 | PASS | main_seq=1 marker_seq=1 prefetch_seqs=[2] |
| 10 | 撤权后的预取语句查询的是仍获准的关联表字段并返回 3 行书 | PASS | prefetch=[(2, 3, ['pages', 'author_id', 'id', 'title'])] |
| 11 | 普通只读查询撤权后成功，且数据库返回字段恰好是获准子集 | PASS | columns=['id', 'name', 'email']; sql=SELECT "id" "id","name" "name","email" "email" FROM "report_author" |
| 12 | 包含延迟预取的获准查询撤权后成功：主查询无撤下列，预取返回关联数据 | PASS | main_cols=['id', 'name', 'email']; book_sql=['SELECT "pages","author_id","id","title" FROM "report_book" WHERE "author_id" IN (?,?)']; books={'Ada Lovelace': [('Analytical Engine Notes', 120), ('QuerySet Patterns', 200)], 'Grace Hopper': [('Compiler Design', 80)]} |
| 13 | 预览派生的未授权查询在执行处被拒绝（最终字段集合含已撤列） | PASS | error=FieldAccessDenied("Field access denied for report job 'derived-unauthorized' (live-policy v3): unpermitted column(s) [report_author.sensitive_note]") |
| 14 | 未经许可的派生查询没有向 SQLite 发送任何语句 | PASS | records=[] |
| 15 | 执行 Chokepoint 对绕过 worker 的直接 await 同样拒绝 | PASS | error=FieldAccessDenied("Field access denied for report job 'direct-chokepoint' (live-policy v3): unpermitted column(s) [report_author.sensitive_note]") |
| 16 | Chokepoint 拒绝发生在数据库调用之前（语句序号不变） | PASS | seq_before=5 seq_after=5 |

## 数据库实际收到的语句（按时间顺序）

### #01 — `inflight-frozen`

- kind: `execute_query`; rows: 2; returned columns: `['id', 'name', 'email', 'sensitive_note', 'total_pages']`; barrier: True

```sql
SELECT "report_author"."id" "id","report_author"."name" "name","report_author"."email" "email","report_author"."sensitive_note" "sensitive_note",SUM("report_book"."pages") "total_pages" FROM "report_author" LEFT OUTER JOIN "report_book" ON "report_author"."id"="report_book"."author_id" GROUP BY "report_author"."name","report_author"."sensitive_note","report_author"."email","report_author"."id"
```

### #02 — `inflight-frozen`

- kind: `execute_query`; rows: 3; returned columns: `['pages', 'author_id', 'id', 'title']`; barrier: False
- params: `[1, 2]`

```sql
SELECT "pages","author_id","id","title" FROM "report_book" WHERE "author_id" IN (?,?)
```

### #03 — `plain-readonly`

- kind: `execute_query`; rows: 2; returned columns: `['id', 'name', 'email']`; barrier: False

```sql
SELECT "id" "id","name" "name","email" "email" FROM "report_author"
```

### #04 — `prefetch-ok`

- kind: `execute_query`; rows: 2; returned columns: `['id', 'name', 'email']`; barrier: False

```sql
SELECT "id" "id","name" "name","email" "email" FROM "report_author"
```

### #05 — `prefetch-ok`

- kind: `execute_query`; rows: 3; returned columns: `['pages', 'author_id', 'id', 'title']`; barrier: False
- params: `[1, 2]`

```sql
SELECT "pages","author_id","id","title" FROM "report_book" WHERE "author_id" IN (?,?)
```

## 时间线标记

- after statement #01: revoke permission for report_author.sensitive_note

## 返回数据快照

```json
{
  "inflight_frozen": [
    {
      "id": 1,
      "name": "Ada Lovelace",
      "email": "ada@example.com",
      "sensitive_note": "ADA-SECRET-1",
      "total_pages": 320,
      "books": [
        [
          "Analytical Engine Notes",
          120
        ],
        [
          "QuerySet Patterns",
          200
        ]
      ]
    },
    {
      "id": 2,
      "name": "Grace Hopper",
      "email": "grace@example.com",
      "sensitive_note": "GRACE-SECRET-2",
      "total_pages": 80,
      "books": [
        [
          "Compiler Design",
          80
        ]
      ]
    }
  ],
  "plain_readonly": [
    {
      "id": 1,
      "name": "Ada Lovelace",
      "email": "ada@example.com"
    },
    {
      "id": 2,
      "name": "Grace Hopper",
      "email": "grace@example.com"
    }
  ],
  "prefetch_ok": [
    {
      "id": 1,
      "name": "Ada Lovelace",
      "email": "ada@example.com",
      "books": [
        [
          "Analytical Engine Notes",
          120
        ],
        [
          "QuerySet Patterns",
          200
        ]
      ]
    },
    {
      "id": 2,
      "name": "Grace Hopper",
      "email": "grace@example.com",
      "books": [
        [
          "Compiler Design",
          80
        ]
      ]
    }
  ],
  "revoked_ref": "report_author.sensitive_note",
  "policy_version_after_revoke": 3,
  "statement_count_total": 5,
  "statement_count_by_label": {
    "inflight-frozen": 2,
    "plain-readonly": 1,
    "prefetch-ok": 2,
    "derived-unauthorized": 0,
    "direct-chokepoint": 0
  }
}
```