# CPIO 清点服务：归档区间与复核阅读边界

本目录是题目「CPIO 读入保留原归档页的边界」的可运行交付。清点服务实现在
`dissect/util/cpio_inventory.py`（库模块，可被其他 Dissect 代码复用），
本目录的 `run_scenario.py` 是端到端场景入口，`tests/test_cpio_inventory.py`
是逐条对应验收要求的 pytest 断言。

## 物证夹具

`run_scenario.py`（以及测试中的 `inventory.build_fixture()`）确定性生成同一组
newc（`070701`）CPIO 字节的两份保管副本：

- `fixtures/inventory.cpio` —— 未压缩原件，13312 字节；
- `fixtures/inventory.cpio.gz` —— 用 gzip（`mtime=0`, `compresslevel=9`，
  无文件名头）压缩同一组字节，解压后与原件 SHA-256 完全一致。

夹具包含三个规定成员 + 终止 `TRAILER!!!` + 512 字节扇区零填充：

| 成员 | 角色 | 名称长度 | 正文 | 关键边界 |
| --- | --- | --- | --- | --- |
| `empty` | 空成员 | 5（奇数） | 0 B | 正文区间为空，无正文填充 |
| `odd-name-01` | 奇数长度名称 | 11（奇数），`namesize=12` | 21 B | 名后 2 B 填充、正文后 3 B 填充 |
| `case-evidence.txt` | 普通正文（复核选读项） | 17 | 12344 B（4 的倍数） | 正文 `[392, 12736)`，无正文填充 |

精确区间（半开 `[start, end)`，与清单 JSON 一致）：

- `empty`：头 `[0,110)`，名字段（含 NUL）`[110,116)`，其余区间均在 `116`；
- `odd-name-01`：头 `[116,226)`，名字段 `[226,238)`（NUL@237），
  名填充 `[238,240)`，正文 `[240,261)`，正文填充 `[261,264)`；
- `case-evidence.txt`：头 `[264,374)`，名字段 `[374,392)`（NUL@391），
  正文 `[392,12736)`；
- `TRAILER!!!`：头 `[12736,12846)`，名字段 `[12846,12857)`，名填充
  `[12857,12860)`；归档尾部零填充 `[12860,13312)`（452 B）。

## 两个入口列目录

服务沿用仓库既有的两个公开入口，并对四份目录结果（原件/压缩副本 × 两个入口）
做一致性核对：

1. 路径入口：`dissect.util.cpio.open(path)`（`tarfile.open(..., tarinfo=CpioInfo)`，
   格式自动探测；`.cpio.gz` 由 tarfile/gzip 自动解包）；
2. 文件对象入口：`dissect.util.cpio.CpioFile(fileobj=CountingStream(open(...)))`，
   计数流包装实际传给解析器的流；压缩副本在其外再包
   `gzip.GzipFile(fileobj=CountingStream(open(.gz,'rb',buffering=0)))`，
   形成「物理 `.gz` 计数流 + 逻辑解压流计数流」两层 I/O 证据。

两个入口列出的名称、大小、权限位、头偏移、正文偏移完全一致
（清单 `catalog_consistency.all_match=true`）。

## 打开一项与阅读台账

列目录后通过计数流上的同一 `CpioFile` 句柄
`archive.extractfile(member).read(4096)` 打开 `case-evidence.txt`。
清单 `reviewer_selection.deliveries` 逐条记录复核员每次 `read()` 实际收到的
字节数、正文相对区间、归档绝对区间和分块 SHA-256；汇总
`delivered_bytes=12344`、整体 SHA-256 与夹具正文一致。落盘的
`evidence/reviewer-selected-body.bin` 就是复核员实际收到的正文，可直接比对。

## 计数流与重新读到的字节

- `CountingStream` 记录每次 `read`/`seek` 的相位（`layout`/`reread`/
  `catalog`/`review`）、请求长度、实读长度、前后位置和前 16 字节预览；
  清单 `io_ledger` 保存全部事件与分相位汇总。
- `verify_layout_segments()` 用**另一条计数流**按计算出的区间重新读回每个
  段：头字段重解析比对 `namesize/size/magic`、名字段比对
  `名称 + NUL`、两类填充逐字节断言为零、正文与夹具载荷逐字节比对。
  当前 23 项检查全部通过（`verification.checks_failed=0`）。

## 预读碰到正文：有没有交给复核员

关键机制：`tarfile.TarFile.next()` 在进入下一个成员前会执行
`seek(next_header - 1)` 并 `read(1)` 做 EOF 探测。由于选读正文长度是 4 的
倍数，`case-evidence.txt` 的 `next_header` 正好等于正文结束位置 `12736`，
于是列目录阶段计数流在相位 `catalog` 记录到一次
`read(1) @ [12735,12736)`，读到正文最后一个字节 `0x84`（事件预览
`84`）。

清单 `preread.original` 把这类「列目录预读碰到正文」的事件单独列出，并明确：

- `handed_to_reviewer=false`：该字节被 tarfile 探针消费，从未经过
  `extractfile()` 交给复核员；
- `body_bytes_handed_to_reviewer_during_catalog=0`；
- 计数流在 `review` 相位观察到的正文读字节数为 12344，与复核员交付台账
  `reviewer_selection` 的 12344 字节闭合。

即：**计数能证明列目录期间发生过正文 I/O，但交付记录只确认复核员随后主动
打开并读取的成员**。压缩副本的逻辑（解压流）坐标上出现同一条预读事件，
同样标记为未交付。

## 压缩副本的偏移映射纪律

`offset_mapping.compressed` 区分两套坐标：

- **逻辑坐标**（解压后的 CPIO 流偏移，`GzipFile.tell()`）：只有在
  `gzip.decompress()` 与原件逐字节相同（SHA-256 一致，
  `decompression.identity_confirmed=true`）后，才确认逻辑区间等于原件位置，
  状态 `confirmed_equal_after_decompression_identity`；
- **物理坐标**（`.gz` 文件内偏移）：gzip 是无分段索引的顺序 DEFLATE 流，
  物理压缩偏移无法逐段反查原件偏移，所有段的 `compressed_physical_range`
  记为 `null`、`physical_to_original_status=unverifiable_segment_reverse_mapping`，
  并在 `reason` 中说明。

清单还附了一个反证探针：在 `.gz` 的物理偏移 `392`（恰为选读正文的逻辑起点）
读 16 字节，得到 `ffa8ff47...`（压缩载荷），而原件同偏移是正文开头
`030a1118...`，`matches_original_segment=false`，直观证明压缩物理偏移不能
充当原件位置。

## 运行方式

```sh
# 端到端场景：重建夹具并刷新 evidence/
.venv/bin/python cpio-inventory-demo/run_scenario.py

# 验收测试（8 项，含子进程跑场景脚本）
.venv/bin/python -m pytest -q -o addopts= tests/test_cpio_inventory.py

# 原有 CPIO 回归
.venv/bin/python -m pytest -q -o addopts= tests/test_cpio.py
```

生成的证据：

- `evidence/cpio-inventory-manifest.json` —— 完整清单（区间、目录、阅读台账、
  I/O 事件、预读判定、偏移映射、重读核查）；
- `evidence/reviewer-selected-body.bin` —— 复核员实际选读收到的正文；
- `evidence/run-transcript.txt` —— 中文分步运行记录与最终判定。

## 模块 API 速览

- `cpio_inventory.build_fixture(directory, members=None)`：生成夹具对；
- `cpio_inventory.fixture_members()`：规定的三成员夹具定义；
- `cpio_inventory.parse_newc_layout(fh)`：遍历 newc 流并计算全部段区间；
- `cpio_inventory.CountingStream(fh, label=...)`：带相位标记的计数流；
- `cpio_inventory.verify_layout_segments(fh, layouts, payloads)`：按区间重读核查；
- `cpio_inventory.catalog_via_open(path)`：`cpio.open` 入口目录；
- `cpio_inventory.run_investigation(...)`：编排完整场景并返回
  `InvestigationReport(manifest, review_body, failures)`；
- `cpio_inventory.describe_archive(path)`：任意 newc CPIO 的区间清点查询。
