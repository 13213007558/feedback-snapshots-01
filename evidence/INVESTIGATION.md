# DiskCache 残留文件与 GET 为空：证据清单

本次调查只使用仓库内独立目录，不改动既有缓存或库源码。可重复生成全部证据：

```sh
.venv/bin/python evidence/two_shard_probe.py
```

脚本位于 `evidence/two_shard_probe.py`。最新运行目录是 `evidence/run-20261128-165023-035369`；重跑会生成带微秒后缀的新目录。

## 1. 源码事实

- 大对象写入时，文件名由随机 16 字节生成两级目录和 `.val` 后缀，路径不包含业务键：`diskcache/core.py:286`、`diskcache/core.py:305`、`diskcache/core.py:308`。
- GET 先把业务键序列化并查询当前分片 SQLite 的 `Cache` 表；没有未过期行就直接返回默认值：`diskcache/core.py:1149`、`diskcache/core.py:1151`、`diskcache/core.py:1167`。
- 只有查到数据库行后，GET 才按行内 `mode/filename/value` 打开文件：`diskcache/core.py:1170`、`diskcache/core.py:1173`、`diskcache/core.py:269`。
- Fanout 写入和读取都按同一 `hash(key) % shards` 路由：`diskcache/fanout.py:121`、`diskcache/fanout.py:282`；实际路由记录在 `04-get-and-routes.json`。
- 库自带 `check(fix=False)` 仍进入 `BEGIN IMMEDIATE` 写事务：`diskcache/core.py:1925`、`diskcache/core.py:721`，所以它不是严格只读检查。
- `check(fix=True)` 遍历分片目录，凡不是 `cache.db` 且不在当前数据库 `filename` 集合内的文件都报 unknown，并在修复时删除：`diskcache/core.py:1965`、`diskcache/core.py:1967`、`diskcache/core.py:1973`、`diskcache/core.py:1977`。
- 数据库行存在但文件缺失时，修复会删除该数据库行：`diskcache/core.py:1958`、`diskcache/core.py:1960`；大小不符时修复会改写 `Cache.size`：`diskcache/core.py:1944`、`diskcache/core.py:1949`。

## 2. 严格只读检查的边界

脚本中的自定义审计用 `sqlite3.connect('file:...?mode=ro', uri=True)` 只读打开数据库，并在审计前后记录路径、大小、mtime、SHA-256。最新结果：

- `03-readonly-audit.json`：`manifest_unchanged_by_readonly_audit=true`，`content_manifest_unchanged_by_readonly_audit=true`。
- `05-origin-after-readonly-audit-manifest.json` 与 `02-origin-manifest.json` 完全一致。
- 能可靠证明：当前数据库引用了哪些 `.val`、磁盘上实际有哪些 `.val`、哪些引用缺失、哪些文件无引用、文件大小和哈希、业务键会路由到哪个分片。
- 不能可靠证明：无引用文件原来属于哪个业务键、是否还有业务外部程序在用、是否应该恢复索引而不是删除。随机文件名和只存值文件没有可逆键信息，依据见 `diskcache/core.py:286`。
- 对照 `10-readonly-builtin-result.json`：库自带 `check(fix=False)` 不改业务文件，但两个 `cache.db` 的哈希发生变化；生产取证不要把它当严格只读操作。

## 3. GET 为空的可重复证明

GET 测试运行在 `04-get-copy`，避免默认 LRU 策略的访问时间更新污染原始证据。

- `healthy-0` 路由到分片 `001`，数据库行存在，GET 返回 2048 字节，SHA-256 前缀 `3a34c8dc4aec1554`。
- `healthy-1` 路由到分片 `000`，数据库行存在，GET 返回同样的 2048 字节。
- `lost-index-0` 路由到分片 `001`，对应 `.val` 仍在磁盘但 `Cache` 行已删除，GET 返回 `<EMPTY>`。
- `lost-index-1` 路由到分片 `000`，对应 `.val` 仍在磁盘但 `Cache` 行已删除，GET 返回 `<EMPTY>`。

实际结果保存在 `04-get-and-routes.json`，数据库行保存在 `02-origin-sqlite-rows.json`。这证明“磁盘还有文件”和“业务 GET 可命中”是两件事：GET 的必要入口是 SQLite 行，不是单独存在的 `.val`。

## 4. 两分片逐文件核对

### 分片 `000`

| 文件 | 大小 | SHA-256 前缀 | 数据库核对 | 结论 |
| --- | ---: | --- | --- | --- |
| `000/8d/cd/3831e298cd21309a38d0f2428d35.val` | 2048 | `3a34c8dc4aec1554` | 对应数据库键 `healthy-1`，见 `02-origin-sqlite-rows.json` | 保留 |
| `000/e3/fb/01bedfb270a72fd50ef44237aa0d.val` | 2048 | `3a34c8dc4aec1554` | 不在当前 `Cache.filename`；`03-readonly-audit.json` 列为 unreferenced；对应 `lost-index-1` | 可修复，定向删除 |
| `000/7f/7f/orphan-000.val` | 69 | `c707ca022cca374c` | 不在当前 `Cache.filename`；内容带实验 orphan 标记 | 可修复，定向删除 |
| `000/cache.db` | 32768 | `6f9ab77ae6b31afd` | 当前分片索引 | 保留；只读审计不改写 |

### 分片 `001`

| 文件 | 大小 | SHA-256 前缀 | 数据库核对 | 结论 |
| --- | ---: | --- | --- | --- |
| `001/78/37/05bb9507ea2ba1ee70b5e26313b5.val` | 2048 | `3a34c8dc4aec1554` | 对应数据库键 `healthy-0`，见 `02-origin-sqlite-rows.json` | 保留 |
| `001/47/e4/9d7cd855255bcc02a3923fab2277.val` | 2048 | `3a34c8dc4aec1554` | 不在当前 `Cache.filename`；`03-readonly-audit.json` 列为 unreferenced；对应 `lost-index-0` | 应修复样本，定向删除 |
| `001/7f/7f/orphan-001.val` | 69 | `60affa470ebefdd1` | 不在当前 `Cache.filename`；内容带实验 orphan 标记 | 可修复，定向删除 |
| `001/external-shard-manual-claim.notes` | 90 | `ff056dec2a5e65a0` | 非 `.val` 命名，非 SQLite 元数据 | 人工认领，保留 |
| `001/cache.db` | 32768 | `b55e28be87eb56e5` | 当前分片索引 | 保留；只读审计不改写 |

根目录还有 `external-manual-claim.notes`：85 字节，SHA-256 前缀 `7a90740994badab5`。它不属于任一分片的 Cache 文件契约，保留待人工确认。

## 5. 样本选择与理由

### 应修复样本

选择 `001/47/e4/9d7cd855255bcc02a3923fab2277.val`。

- 证据：`03-readonly-audit.json` 证明该文件不在分片 `001` 的当前 `Cache.filename` 集合；`04-get-and-routes.json` 证明 `lost-index-0` 路由到 `001` 且 GET 已稳定返回 `<EMPTY>`。
- 修复动作：只删除这个已核对的无引用 `.val`，不触碰 `cache.db`、健康键文件或非 `.val` 文件。
- 修复结果：`12-protected-result.json` 中该分片 unreferenced 列表变为空，健康文件仍保留且哈希不变。

### 仍需人工认领样本

保留 `001/external-shard-manual-claim.notes`。

- 文件事实：90 字节，SHA-256 前缀 `ff056dec2a5e65a0`。
- 理由：它位于分片目录内，但后缀和命名不符合 DiskCache 的随机 `.val` 契约；只读证据只能证明当前 Cache 行不引用它，不能证明没有其他用途。
- 风险对照：内置 `check(fix=True)` 会把它当成 unknown file 删除；警告见 `11-builtin-result.json`，修复后清单见 `13-after-builtin-manifest.json`。

## 6. 开启修复会改变什么

- 内置 `Cache.check(fix=True)`：执行 `VACUUM`，删除数据库引用缺失的行，更新错误的 `Cache.size`，删除所有未被当前数据库行引用的非 `cache.db` 文件，删除空目录，并重算 count/size 元数据。
- 本实验副本 `07-builtin-copy` 中，它删除 4 个无引用 `.val`，同时误删 `001/external-shard-manual-claim.notes`；根目录外部文件因不属于任一分片遍历根而未被逐分片检查看到。
- 安全修复副本 `08-protected-copy` 只删除经当前分片 SQLite 证明无引用的 `.val`，保留两个 `.notes` 外部文件；结果见 `12-protected-result.json`。
- 原始目录 `01-origin` 在实验结束后与 `02-origin-manifest.json` 完全一致，证明修复只发生在副本。
