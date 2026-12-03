# 取证收据迁移演示

`forensic_migration.py` 演示一次 SQLite 重建式迁移(建影子表 → 复制 → 删旧表 → 改名),
并为每次运行写一份独立 JSON 收据到 `receipts/`。

## 迁移内容(同一次完成)
- 撤下两列:`score INTEGER`、`tmp_flag`
- 重用历史列名:`legacy_code` 改名为 `score`(新 `score` 与旧 `score` 无关)
- 新列默认值:`review_state TEXT NOT NULL DEFAULT 'pending'`

## 收据要点
- 每个普通(非主键)值标注来源:`retained:`(保留列)、`renamed:`(改名列,含旧列名)、
  `default:`(新列默认值);来源用 `表@schema指纹.列` 限定,共享列名也能独立解释。
- 每次运行写独立文件,互不覆盖;`supersedes` 只在提交后指向旧表指纹。
- 未提交的重建:`committed=false`,staged 值记入 `staged_but_uncommitted`,
  并注明对旧表的结论仍以基线收据为准。

## 运行
```
python3 forensic_migration.py
```
- run0/run2-baseline:旧表基线收据
- run1:正常提交(`demo_commit.db`)
- run2:复制后按预设条件中止并回滚(`demo_abort.db`,旧表结构与数据不变,无残留影子表)
