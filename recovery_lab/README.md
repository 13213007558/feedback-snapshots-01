# 可恢复分段导入：持久进度与并发快照演练（SS-261208-W23）

基于仓库自带的 **sqlite-utils 4.2.2 / Python 3.12 / SQLite 3.50 (WAL)** 实现的
采集器与一套**独立进程**验收演练。任务对应题目 `SS-261208-W23`
（WAL/LSM 并发与崩溃恢复）。

## 1. 故障机制与设计对策

现场两起事故是同一个时序问题的两个方向，且都发生在 WAL 尚未合入
主文件的窗口：

- **数据库比现场进度日志少一段**：调用方先记录源 offset/进度，SQLite 段事务
  尚未持久（或提交还停在 WAL、主文件副本未含该段）。重开后按“进度”续读，
  被跳过的段永久缺失。
- **恢复重读后多入库一段**：段数据已提交（WAL 中已 durable），但进度报告
  还没写；进程在“写入后、尚未报告”窗口死亡。重启按旧进度重读该段，
  朴素实现无主键/台账，于是重复入库一段。
- **截断尾段（torn tail）**：只追加源文件最后一段可能只写了一半。若把
  半段 JSON 行当作合法段提交，读者快照里就会出现“没成功的段”。

对策（见 `store.py` / `importer.py`）：

1. **段帧自描述**（`frame.py`）：每段 = 36 字节定长头
   `magic/seq/seg_id/payload_len/row_count/crc32/flags` + JSONL 载荷；
   每段带精确 `[start, end)` 源范围与 CRC-32/SHA-256。帧不完整或 CRC 不符
   即判定为尾段/损坏，绝不提交。
2. **数据与进度同一事务**：每段的 `events` 行与 `segment_ledger` 台账行
   在**同一个** `sqlite-utils` `db.atomic()` 事务里提交（批量 `insert_all`
   的分片事务降级为 savepoint）。WAL + `synchronous=FULL`，提交即落盘。
   读者在 WAL 快照里要么看到整段（含台账），要么看不到。
3. **恢复只信数据库台账**：`progress.json` 只是提交*之后*用临时文件+
   `os.replace` 原子重写的派生报告，可由台账完整重建。启动时校验台账
   seq 连续，续读偏移 = 最大已提交段的 `source_end`；另有
   `INSERT ... SELECT 1 FROM segment_ledger WHERE seq=?` 防御性跳过。
   因此“已提交未报告”的段在恢复时不会重读 → 不重复；“进度超前”在本设计
   中不可能发生，因为进度报告永远不先于提交。
4. **WAL 合入**：每段提交后执行 `PRAGMA wal_checkpoint(PASSIVE)`
   （best-effort，记录 busy/frames），使主文件尽量即时包含已提交段；
   对照实验 `naive.wal_copy_demo` 量化了“只拷主文件丢末段 / 连 WAL 一起拷
   或先 checkpoint 不丢”的机制。
5. **流式有界内存**：源文件按帧读取，单帧载荷有界（演练 ~120 KiB，
   内存基准 ~1.2 MiB），记录逐条 `json.loads` 喂给 `insert_all(batch_size=500)`；
   任何时刻不载入整个 64 MiB 源。

## 2. 一键运行

```sh
# 推荐：仓库 .venv（已可编辑安装 sqlite-utils，无网络依赖）
.venv/bin/python run_recovery_acceptance.py
# 等价入口：
.venv/bin/python -m recovery_lab.run_acceptance
# 或用 pytest（含 8 个不变量单测 + 1 个整套演练测试）：
.venv/bin/python -m pytest tests/test_recovery_lab.py -q
```

退出码 `0` 表示全部判据通过。完整结构化结果写入
`recovery_lab/acceptance_report.json`；每次运行的原始产物
（源文件、DB/WAL、`progress.json`、各进程 stdout 日志、reporter JSONL、
逐项 `reconciliation.json`）在
`.recovery_lab/runs/<UTC时间-pid>/`（已加入 `.gitignore`，不入库）。

最近一次标准入口运行（`run_recovery_acceptance.py`，结果写入
`recovery_lab/acceptance_report.json`，每次运行重新生成）：六个判据全
`true`，耗时 ~8.3 s；64.38 MiB 合法源（57 段 / 228,000 行）导入子进程
峰值 RSS 37.66 MiB、同构基线（同解释器+sqlite-utils+建表）30.98 MiB，
**额外 6.67 MiB ≤ 18 MiB**；加固竞态后连续 7 次全套运行全部通过，
额外内存落在 6.7–10.0 MiB。

## 3. 两个窗口的独立进程演练

编排器 `run_acceptance.py` 用 `subprocess` 启动**真正的独立 OS 进程**
（`sys.executable -m recovery_lab.<role>`，独立 stdout 日志与退出码/信号），
不使用线程模拟崩溃。

### W1 — 截断尾段窗口（`w1-truncated-tail`）

进程：`writer`（连续追加 20 段，120 ms 间隔，支持 pause/ack 屏障）、
`reporter`（25 ms 轮询报表与快照完整性，写 `reporter.log`）、
`importer1`（watch 模式）、`fault truncate-tail`（独立故障进程）、
`fault repair-tail`、`writer2`、`importer2`（恢复进程）。

实测时序（最终一次运行；具体 seq 随调度小幅漂移，编排器按运行时的
`tip1` 与暂停时尾段 `kw` 动态计算并断言 `kw > tip1`）：

1. 三方并发跑到台账 tip=4，置停止标志优雅结束 `importer1`（rc=0）。
   停止后排空逻辑让它把当时已完整的 seq=5 也提交，退出时 `tip1=5`。
2. 等源文件完整帧 ≥ `tip1+4` 后暂停 writer（ack），本次暂停时尾段
   `kw=9` 完整且未被恢复导入（I1 已退出）。
3. 故障进程把 seq=9 截成“完整 36 B 头 + 35% 载荷”的撕裂尾
   （`truncate_result` 记录原帧末偏移与新大小）。
4. 启动全新 `importer2`：从台账偏移续读，提交 6/7/8 后在撕裂的 seq=9 上
   反复 `PartialTail` 等待；等到 tip=`kw-1=8` 后再观察 1.2 s，
   `tip_after_torn_grace=8`、`torn_seq_rows_in_db=0` —— 半段不入库、
   不污染读者（reporter 100 次轮询零违规）。
5. `repair-tail` 把文件截回最后一个 CRC 合法帧（seq=8）末尾（= seq=9
   起点）；终止旧 writer，`writer2` 以相同确定性内容从 seq=9 重写到 20
   （帧长/偏移与原流一致，故对账范围逐字节吻合）。
6. 编排器**先等台账到 20** 再置停止标志（导入器收到停止后先排空当前
   完整帧再退出），`importer2`/`reporter` 均 rc=0。
7. 三方对账：输入 20 帧 / 8400 行 == 台账 20 段（范围+CRC+SHA 全核对）
   == `events` 8400 行且 id 全局唯一；`progress.json` tip=20；
   reporter 全程一致且计数单调增长。

### W2 — 写入后尚未报告窗口（`w2-committed-not-reported`）

进程：`writer`（16 段，80 ms）、`reporter`、`importer1`（带
`--fault after_commit_before_report:4`）、恢复 `importer2`。

实测：`importer1` 在 seq=4 的“行+台账单事务提交 + WAL checkpoint”之后、
写 `progress.json` 之前对自己发 `SIGKILL`（`returncode=-9`）。
崩溃点探针精确观测到：

- `crash_ledger_tip=4`、`crash_seq_rows_in_db=420`（提交确实持久）；
- `crash_progress_tip=3`（报告停在上一段）—— 正是题目窗口；
- 并发 reporter 在崩溃前后的轮询里**已经读到 seq=4** 且完整性检查通过
  （`reporter_saw_crashed_segment=true`，本次 40 次轮询零违规），证明 WAL
  快照下读者看不到半段、且能立刻看到已提交整段。

全新 `importer2` 启动后从台账 seq=4 的 `source_end` 续读，**跳过已提交的
seq=4**，完成 5–16；最终对账 16 帧 / 6720 行 / 台账 16 / DB 6720 唯一 id
全部相等，无重复。

### 负面对照（证明演练有“牙齿”）

`naive.py` 保留同一帧格式与 sqlite-utils，但重复现场的错误顺序，同样用
独立进程 + SIGKILL 演练：

- `control_naive_duplicate`：进度在提交后写、表无主键。seq=4 在提交后
  报告前被杀（rc=-9）；重启按 `next_seq=4` 重读 → seq=4 恰好重复一份
  （`duplicate_seqs=[4]`，`extra_rows=420`，总行数 4620 vs 期望 4200）。
  健壮实现的 W2 不出现此签名。
- `control_naive_missing`：进度在提交前写。seq=4 报告落盘后、插入前被杀；
  重启按 `last_reported_seq=4` 从 5 续读 → `missing_seqs=[4]`
  （3780 vs 4200）。健壮实现的 W1/W2 不出现此签名。
- `control_wal_main_file_copy`：WAL 演示。seg2 提交后留在 WAL 未
  checkpoint，只拷贝主文件得到 1/2 行；连 `-wal` 一起拷得到 2/2；
  `wal_checkpoint(TRUNCATE)` 后只拷主文件得到 2/2；同路径重开由 SQLite
  自动恢复为 2/2。

## 4. 三方对账判据

`recovery_lab/reconcile.py`（也有 CLI：
`.venv/bin/python -m recovery_lab.reconcile --source ... --db ... --progress ... --reporter-log ... --out r.json`）
逐项断言：

- 输入：所有帧完整、CRC 合法、头声明行数与实际 JSON 行数一致、无尾段；
- 台账↔输入：seq 序列一致，每段 `source_start/source_end/payload_len/
  row_count/crc32/payload_sha256` 逐一匹配；
- 数据库↔输入：每段行数与每段 id 集合完全一致，`COUNT(*)=COUNT(DISTINCT id)`；
- 进度↔台账：`committed_seq` 与段清单/范围一致（恢复后报告被重建到台账 tip）；
- 读者日志：所有轮询 `ok`、无违规、最终 `ok`、轮询数 ≥ 阈值、总数单调增长、
  确实观测到数据增长。

## 5. 内存测量方法

`memory_bench.py` 生成 ≥ 64 MiB 的合法源（实测 64.38 MiB，228,000 行），
分别启动两个子进程并读取各自 `resource.getrusage(RUSAGE_SELF).ru_maxrss`
（macOS 单位为字节）：

- baseline 子进程：相同解释器、`import recovery_lab`（含 sqlite-utils）、
  开库 + WAL + 建表后关闭；
- import 子进程：`python -m recovery_lab.importer --mode once` 流式导入，
  结束时写 `peak_rss_bytes`。

`extra_rss_mib = max(0, import_peak - baseline_peak) / 1MiB`，判据
`≤ 18 MiB`，并额外用 SQL 核对 228,000 行 / 57 段 / 台账连续。所有重复运行
均通过，余量约一倍。

## 6. 模块索引

| 文件 | 职责 |
| --- | --- |
| `frame.py` | 段帧编解码、`inspect_source` 尾段探测、确定性记录生成 |
| `store.py` | WAL/`synchronous=FULL` 开库、`segment_ledger` DDL、台账查询、原子进度快照、RSS |
| `importer.py` | 流式导入循环、单段原子提交、watch/once、停止排空、故障钩子、metrics、CLI |
| `writer.py` | 独立只追加写入进程（ pacing / pause 屏障 / 大文件生成）、CLI |
| `reporter.py` | 独立报表读进程：分组报表 + 快照完整性轮询 + JSONL 日志、CLI |
| `fault.py` | `truncate-tail` / `repair-tail` / `state` 故障注入与探测、CLI |
| `naive.py` | 错误顺序对照采集器（dup/missing）与 WAL 主文件拷贝演示、CLI |
| `reconcile.py` | 输入/进度/数据库/读者日志三方对账与 CLI |
| `memory_bench.py` | 64 MiB 内存基准（基线/导入双子进程 + 正确性核对） |
| `run_acceptance.py` | 两窗口演练 + 三对照 + 内存的编排与总报告 |
| `../run_recovery_acceptance.py` | 仓库根目录便捷入口 |
| `../tests/test_recovery_lab.py` | 8 个不变量单测 + 1 个整套演练 pytest |

## 7. 手工复现单个角色

```sh
# 生成一段源
.venv/bin/python -m recovery_lab.writer --source /tmp/demo/source.log \
  --count 12 --rows-per-segment 420 --interval-ms 100

# 一次性可恢复导入
.venv/bin/python -m recovery_lab.importer --source /tmp/demo/source.log \
  --db /tmp/demo/app.db --progress /tmp/demo/progress.json --mode once

# 并发报表读（另开终端）
.venv/bin/python -m recovery_lab.reporter --db /tmp/demo/app.db \
  --log /tmp/demo/reporter.log --duration-s 5

# 制造/修复截断尾段
.venv/bin/python -m recovery_lab.fault truncate-tail --source /tmp/demo/source.log --fraction 0.35
.venv/bin/python -m recovery_lab.fault repair-tail   --source /tmp/demo/source.log

# 对账
.venv/bin/python -m recovery_lab.reconcile --source /tmp/demo/source.log \
  --db /tmp/demo/app.db --progress /tmp/demo/progress.json \
  --reporter-log /tmp/demo/reporter.log
```
