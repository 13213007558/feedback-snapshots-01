# DiskCache 作业残留：只读检查证据清单与修复影响评估

环境：Python 3.12.11，diskcache **5.6.3**（仓库内可编辑安装），FanoutCache `shards=2`。
复现脚本：`investigation/experiment.py`（每次运行在 `$TMPDIR` 下新建独立目录，不触碰任何既有路径）。
原始输出：`investigation/experiment-output.txt`。

> 说明：文件名中的随机 hex 每次运行不同（`core.py:305` 用 `os.urandom(16)`），
> 因此“行引用 + 结构 + 大小 + 数据库归属”才是稳定证据，hex 本身不是。下文以已保存的
> 一次运行（`experiment-output.txt`，临时根 `…-f36xg32c`）的实际文件为例，并给出可在
> 任意一次复现中重新核对的方法；再次运行只会改变 hex，不改变结论。

---

## 1. 根因（源码事实）

- 权威索引是 SQLite，不是文件系统。GET 只查 `Cache` 表：
  `SELECT … FROM Cache WHERE key=? AND raw=? AND (expire_time IS NULL OR expire_time > ?)`
  见 `diskcache/core.py:1151`；查不到行直接 `return default`，见 `diskcache/core.py:1167`。
- 大于 32 KiB（`disk_min_file_size = 2**15`，`diskcache/core.py:59`）的值才落盘成
  `xx/yy/zzzz….val`（bytes 分支 `diskcache/core.py:206`，命名 `diskcache/core.py:305`），其相对路径仅保存在
  该行的 `filename` 列（建表见 `diskcache/core.py:523`）。小值内联在 `value` 列，根本没有文件。
- 因此“磁盘有 `.val`、GET 全空”只有一个含义：**承载这些 key 的 `Cache` 行已经不存在**
  （被删除/提交丢失/库回滚），而 `.val` 文件没被一并 `unlink`。文件对业务不可达，纯属孤儿。
- 反向不一致（行还在、文件已丢）同样 GET 为空：`fetch` 打开文件抛 `IOError` 被吞掉并
  `return default`，见 `diskcache/core.py:1174`。

## 2. 两分片归属（可重复的行引用）

分片目录：`fanout.py:45` 用 `%03d` 建 `000/`、`001/`；选片公式 `index = hash(key) % shards`
（`diskcache/fanout.py:121`），hash 为 adler32（`diskcache/core.py:130`）。

实测 `shards=2`：

| key | adler32 | `%2` 分片 | 健康时 Cache 行 | 实际落盘文件（已保存运行） |
|---|---|---|---|---|
| `gamma` | 101581316 | **000** | rowid=1, size=40023 | `job-cache/000/dc/2c/c93593dafe5ac912fe08f688af43.val` |
| `alpha` | 102433287 | **001** | rowid=1, size=40023 | `job-cache/001/f5/02/f87a3132d05391cb08f78b156675.val` |
| `beta`  | 67371421  | **001** | rowid=2, size=40023 | `job-cache/001/f1/9d/2782213c083c1235c945569e5d80.val` |

任意一次复现重新核对（脚本 STEP 1 已自动打印）：
`SELECT rowid,key,size,filename FROM Cache ORDER BY rowid;`（对应 `check()` 自身的查询
`diskcache/core.py:1930`）。

## 3. 只读 `check(fix=False)` 能可靠证明的事实

对照 `Cache.check`（`diskcache/core.py:1890`），只读分支只 `warnings.warn`，不调用任何
`os.remove/rmdir/DELETE/VACUUM`。脚本 STEP 5/5b 实证：

1. **库完整性**：每分片 `PRAGMA integrity_check`（`core.py:1916`）= `ok` —— 库本身没坏，
   问题是逻辑孤儿，不是损坏的 SQLite。
2. **哪些文件无主**：`os.walk` 得到的文件集 − `Cache.filename` 引用集，再排除 `cache.db`
   （`core.py:1965`、`core.py:1967`、`core.py:1970`），逐个发 `UnknownFileWarning`
   （`core.py:1973`）。本次报出全部 3 个孤儿 `.val` + 1 个外部分放文件。
3. **反向缺失**：行引用的文件不存在时报 `file not found`（`core.py:1958`）。
4. **空目录**：报 `EmptyDirWarning`（`core.py:1983`）。
5. **元数据偏差**：`Settings.count/size` 与实际行数/大小之和不符（`core.py:1994`、`core.py:2010`）。
6. **零副作用**：脚本断言运行前后 `.val` 集合完全一致，外部文件原样保留，GET 行为不变。

只读检查**不能**证明的事：无法判断一个“无主文件”是 diskcache 孤儿，还是别的用途恰好放进
该目录的文件——两者在 `error` 集合里完全同构（见第 5 节风险）。它也不会让任何 key 重新可读。

## 4. 开启 `check(fix=True)` 会改什么（同一 `check`，fix 分支）

| 不一致 | 只读 | fix=True 的写动作 | 源码 |
|---|---|---|---|
| 文件大小不符 | warn | `UPDATE Cache SET size` | `core.py:1951` |
| 行在、文件丢 | warn | `DELETE FROM Cache WHERE rowid=?` | `core.py:1961` |
| 任何无主文件（含非 `.val`） | warn | **`os.remove(full_path)`** | `core.py:1977` |
| 空目录 | warn | `os.rmdir` | `core.py:1987` |
| count/size 偏差 | warn | `UPDATE Settings` | `core.py:2000`、`core.py:2016` |
| integrity 非 ok | warn | `VACUUM` | `core.py:1923` |

脚本 STEP 6 实测：3 个孤儿 `.val` 全删，两级空子目录被 `rmdir`，`cache.db` 保留；
GET 依旧全空（删文件不可能恢复 key）。另据专项验证，fix 会把与孤儿同处一个子目录的
人工文件一并删除并删除该目录——它对 shard 目录内**任何未被引用的文件**无差别下手，
唯一豁免是路径里含 `cache.db`（`core.py:1970`）。

残留空目录的边界情况：空目录检查基于一次 `os.walk` 快照（`core.py:1981`）。当一级目录
（如 `dc/`）在快照时仍含子目录 `2c/`，它不会被判定为空；待 `2c/` 在同一次遍历后段被
`rmdir` 时，`dc/` 已不会再被复查，因此首次 fix 后可能留下空的一级目录。实测再跑一次
`check(fix=True)` 即报 `EmptyDirWarning` 并清空，证明残留确为空目录、是快照时序产物而非
保留的数据；对 GET 与容量统计无影响。

## 5. 两个样本：一个建议修复，一个需人工认领

判别准则：文件是否位于某分片目录内、是否符合 `xx/yy/<24hex>.val` 布局、且在该分片
`Cache.filename` 中无引用。分片目录**之外**的文件 `check()` 根本不会遍历，天然安全。

### 样本 A —— 建议直接修复（孤儿，可删）
- 文件：`job-cache/000/dc/2c/c93593dafe5ac912fe08f688af43.val`（key `gamma`，分片 000）。
- 依据：标准 diskcache 两层 hex + `.val` 命名（`core.py:305`）；分片 000 的
  `SELECT filename FROM Cache` 返回 0 行引用（脚本 STEP 5b）；`integrity_check=ok`；
  GET(`gamma`) 已稳定返回默认值，业务上不可达。
- 处置：纳入 `check(fix=True)` 删除范围安全；删除后不影响任何现存 key。

### 样本 B —— 仍需人工认领（不可让 fix 自动删）
- 文件：`job-cache/001/audit-notes.txt`（人工放置的审计说明，非 diskcache 值文件）。
- 依据：它位于分片 `001/` 内，故会被 `os.walk` 扫到；但不符合 `.val` 命名，且
  `check()` 不区分来源，只读时同样发 `UnknownFileWarning`，fix 时同样 `os.remove`
  （脚本 STEP 6 实证它被删除）。read-only 无法把它与孤儿区分开。
- 处置：**先人工确认归属再动**。确认是误放的无用文件才允许删；若是他人数据，应迁到
  分片目录之外（如 `ROOT/sister-app.state`，实测 fix 完全不碰），从根上避免被误删。

### 修复后应保留的文件及理由
- 各分片的 `cache.db`（`job-cache/000/cache.db`、`job-cache/001/cache.db`）：唯一权威索引，
  且被 `DBNAME` 豁免（`core.py:1970`）；后续所有 GET 仍依赖它。
- `ROOT/sister-app.state` 及分片目录之外的一切：不在 `os.walk(shard_dir)` 范围内，
  属于其他用途，必须原样保留。
- 人工认领通过的 `audit-notes.txt`（若确认要留）：迁出分片目录后保留，理由同样本 B。

## 6. 可重复性

```sh
cd <workspace>
.venv/bin/python investigation/experiment.py            # 新建独立临时目录，全量打印
.venv/bin/python investigation/experiment.py | tee investigation/experiment-output.txt
```
每次运行 hex 文件名变化，但分片号、rowid、size、`UnknownFileWarning` 数量与处置结论不变。
调查环境的 `$TMPDIR` 含其他作业目录；脚本只用 `tempfile.mkdtemp(prefix='diskcache-orphan-exp-')`
自建隔离根，绝不读取或修改既有目录。
