# 7z 归档改写取证演示

材料审查场景：文件名与时间戳可以保持不变，但成员**内容**或归档的**物理保存方式**可能已经变化。
本目录用纯 Python 的 `py7zr`（本仓库自带，无 7z CLI）构建三份很小的本地 7z 归档，并在**关闭后重新打开**、
按成员与流实际读回，产出可比较的证据。

## 目录结构

- `archives/`：保留的三份本地归档（每份 273–290 字节）。
  - `case_add.7z`：演示**新增**。内含 `v1/`、`v2/` 两棵子树，`v2` 比 `v1` 多一个成员 `added.txt`。
  - `case_modify.7z`：演示**改内容**。`v1`、`v2` 成员名与 last-write 时间完全相同，仅 `note.txt` 字节变化。
  - `case_mtime.7z`：演示**只变时间**。`note.txt` 回读字节/哈希在 `v1`、`v2` 完全一致，仅 last-write 时间不同。
- `build/`：可复现脚本与中间源树（`trees/` 为生成内容，可随时重建）。
  - `forensic_lib.py`：建源树、打包、重开归档并采集成员级/流级证据的公共库。
  - `make_archives.py`：生成三份归档。
  - `generate_evidence.py`：重开归档生成报告，并在临时目录做 LZMA2+BCJ vs COPY 的保存方式对照（临时归档用后即删）。
- `report/`
  - `evidence.json`：机器可读的完整证据。
  - `evidence.md`：人工比对报告，含差异归类与“待确认”项。

## 复现

```bash
# 在仓库根目录（含 .venv）
.venv/bin/python forensic7z/build/make_archives.py
.venv/bin/python forensic7z/build/generate_evidence.py
```

构建是字节级确定的：连续两次 `make_archives.py` 产出的归档 SHA256 完全一致
（所有文件与目录时间都用 `os.utime` 固定，不依赖构建时钟）。

## 判读口径

- **内容差异**：以重开后实际解压字节的 SHA256/CRC32 与成员集合判定，不看文件名或时间。
  - 新增 → 成员集合变化；改内容 → 同名成员回读哈希变化。
- **保存方式差异**：成员名与回读哈希一致，但编码器（LZMA2+BCJ vs COPY）、pack 流尺寸/偏移、
  next-header 偏移或整个归档文件的 SHA256 不同。报告中的 COPY 对照专门隔离这一类差异。
- **仅时间差异**：回读哈希一致、仅头部 FilesInfo 中的 last-write 时间变化，归档整体 SHA256 随之改变但内容不变。
- **待确认**：7z 格式只保留 last-write 时间，creation/access 时间不存储；solid 块内非首成员不单独记录
  压缩大小；pack 流未存 CRC 时 `test()` 返回 None。这些字段在报告中统一标注“待确认”，不臆造数值。
- **物理存储位置**：归档内部可证据化的是字节偏移（pack 数据起始、next-header 偏移）；文件系统
  inode/device 随本机与复制而变，仅作参考，不作为归档内部同一性判据。
