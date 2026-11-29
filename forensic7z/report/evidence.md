# 7z 归档改写证据报告

所有证据均在归档**关闭后重新打开**、按成员与流实际读回生成；不采用写入时的内存状态。

- 工具：`py7zr 0.1.dev2135`（纯 Python），Python 3.12.11；环境无 7z CLI。
- 字段在 7z 格式中不存在或未存储时，统一标注 `待确认`。

## case_add.7z — 新增：v2 比 v1 多一个成员

**容器/保存方式（重开后）**

- 文件大小 273 B；原始归档 SHA256 `4a0b2f5a5e6f83af0d0bc10a1bf1492be4c2feef441c99eff9442677136643e2`
- 文件系统 inode `617515804` / device `16777230`（本机当前值，仅作物理位置参考）
- 格式版本 0.4；头部压缩存储 `True`；solid `True`；folder 数 1；pack 流数 1
- pack 流大小 [65] B；packpos 0；数据起始文件偏移 32 B
- next-header 偏移 219 B / 大小 22 B / CRC 0xfdc69607
  - folder 0: 编码器 LZMA2(21), BCJ(03030103)；子流数 3；unpack 尺寸 [72, 72]；folder CRC 未定义
- pack 流 CRC：无（待确认，故 test()=None）
- 完整性：`test()=None`，`testzip()=None`（None 表示全部成员 CRC 通过）

**成员（重开后）**

| 成员 | 类型 | 大小(B) | 存储CRC32 | 回读CRC32 | 回读SHA256(前16) | last-write(UTC) | 成员压缩大小(B) |
|---|---|---|---|---|---|---|---|
| `case_add` | directory | 0 | — | — | — | 2001-09-09 01:46:40+00:00 | 0 |
| `case_add/v1` | directory | 0 | — | — | — | 2001-09-09 01:46:40+00:00 | 0 |
| `case_add/v1/keep.txt` | file | 21 | 0x2f33b156 | 0x2f33b156 | bcef876c90608ced | 2001-09-09 01:46:40+00:00 | 65 |
| `case_add/v2` | directory | 0 | — | — | — | 2001-09-09 01:46:40+00:00 | 0 |
| `case_add/v2/added.txt` | file | 30 | 0x9ae9e3f6 | 0x9ae9e3f6 | ec1fdfb36bf2ed23 | 2001-09-09 01:46:40+00:00 | 待确认 |
| `case_add/v2/keep.txt` | file | 21 | 0x2f33b156 | 0x2f33b156 | bcef876c90608ced | 2001-09-09 01:46:40+00:00 | 待确认 |

## case_modify.7z — 改内容：同名同时间，成员字节变化

**容器/保存方式（重开后）**

- 文件大小 290 B；原始归档 SHA256 `b5e7cb19daa621b377a076d5269956ce32837d449481f2d250741d653146105c`
- 文件系统 inode `617515812` / device `16777230`（本机当前值，仅作物理位置参考）
- 格式版本 0.4；头部压缩存储 `True`；solid `True`；folder 数 1；pack 流数 1
- pack 流大小 [72] B；packpos 0；数据起始文件偏移 32 B
- next-header 偏移 236 B / 大小 22 B / CRC 0x798f64a9
  - folder 0: 编码器 LZMA2(21), BCJ(03030103)；子流数 4；unpack 尺寸 [89, 89]；folder CRC 未定义
- pack 流 CRC：无（待确认，故 test()=None）
- 完整性：`test()=None`，`testzip()=None`（None 表示全部成员 CRC 通过）

**成员（重开后）**

| 成员 | 类型 | 大小(B) | 存储CRC32 | 回读CRC32 | 回读SHA256(前16) | last-write(UTC) | 成员压缩大小(B) |
|---|---|---|---|---|---|---|---|
| `case_modify` | directory | 0 | — | — | — | 2001-09-09 01:46:40+00:00 | 0 |
| `case_modify/v1` | directory | 0 | — | — | — | 2001-09-09 01:46:40+00:00 | 0 |
| `case_modify/v1/keep.txt` | file | 21 | 0x2f33b156 | 0x2f33b156 | bcef876c90608ced | 2001-09-09 01:46:40+00:00 | 72 |
| `case_modify/v1/note.txt` | file | 22 | 0x1393c064 | 0x1393c064 | ac824438f683f20c | 2001-09-09 01:46:40+00:00 | 待确认 |
| `case_modify/v2` | directory | 0 | — | — | — | 2001-09-09 01:46:40+00:00 | 0 |
| `case_modify/v2/keep.txt` | file | 21 | 0x2f33b156 | 0x2f33b156 | bcef876c90608ced | 2001-09-09 01:46:40+00:00 | 待确认 |
| `case_modify/v2/note.txt` | file | 25 | 0x9b9b33ba | 0x9b9b33ba | dfb26c9d918bfc4e | 2001-09-09 01:46:40+00:00 | 待确认 |

## case_mtime.7z — 只变时间：字节与哈希不变，仅 last-write 时间变化

**容器/保存方式（重开后）**

- 文件大小 275 B；原始归档 SHA256 `31ac6065ee6ce7eb5f65d5c5992e3ee587d45a519b76b4e4779fc3c8aadbfb00`
- 文件系统 inode `617515820` / device `16777230`（本机当前值，仅作物理位置参考）
- 格式版本 0.4；头部压缩存储 `True`；solid `True`；folder 数 1；pack 流数 1
- pack 流大小 [55] B；packpos 0；数据起始文件偏移 32 B
- next-header 偏移 221 B / 大小 22 B / CRC 0x55d9b511
  - folder 0: 编码器 LZMA2(21), BCJ(03030103)；子流数 4；unpack 尺寸 [82, 82]；folder CRC 未定义
- pack 流 CRC：无（待确认，故 test()=None）
- 完整性：`test()=None`，`testzip()=None`（None 表示全部成员 CRC 通过）

**成员（重开后）**

| 成员 | 类型 | 大小(B) | 存储CRC32 | 回读CRC32 | 回读SHA256(前16) | last-write(UTC) | 成员压缩大小(B) |
|---|---|---|---|---|---|---|---|
| `case_mtime` | directory | 0 | — | — | — | 2001-09-09 01:46:40+00:00 | 0 |
| `case_mtime/v1` | directory | 0 | — | — | — | 2001-09-09 01:46:40+00:00 | 0 |
| `case_mtime/v1/keep.txt` | file | 21 | 0x2f33b156 | 0x2f33b156 | bcef876c90608ced | 2001-09-09 01:46:40+00:00 | 55 |
| `case_mtime/v1/note.txt` | file | 20 | 0x1c9b1d26 | 0x1c9b1d26 | 48b213be80137b73 | 2001-09-09 01:46:40+00:00 | 待确认 |
| `case_mtime/v2` | directory | 0 | — | — | — | 2001-09-09 01:46:40+00:00 | 0 |
| `case_mtime/v2/keep.txt` | file | 21 | 0x2f33b156 | 0x2f33b156 | bcef876c90608ced | 2001-09-09 01:46:40+00:00 | 待确认 |
| `case_mtime/v2/note.txt` | file | 20 | 0x1c9b1d26 | 0x1c9b1d26 | 48b213be80137b73 | 2004-11-09 11:33:20+00:00 | 待确认 |

## 保存方式对照（内容不变，仅物理存储改变）

同一源树、同样成员与内容；仅压缩/保存方式不同（LZMA2+BCJ vs COPY）。COPY 临时归档生成后即删除，不计入保留的三份归档。

| 维度 | LZMA2+BCJ 归档 | COPY 归档 |
|---|---|---|
| 原始归档 SHA256 | `31ac6065ee6ce7eb5f65d5c5992e3ee587d45a519b76b4e4779fc3c8aadbfb00` | `7a7e9f391cf90e87a23a6530b73e5bf6292374d07e8dd95af14120595723f6b6` |
| 文件大小(B) | 275 | 298 |
| 编码器 | LZMA2(21) | COPY(00) |
| pack 流大小(B) | [55] | [82] |
| 数据起始偏移(B) | 32 | 32 |
| next-header 偏移(B) | 221 | 244 |

成员回读指纹（两份完全一致，证明差异仅在保存方式而非内容）：

| 成员 | LZMA 回读 SHA256 | COPY 回读 SHA256 | 一致 |
|---|---|---|---|
| `case_mtime/v1/keep.txt` | `bcef876c90608cedc8c23795` | `bcef876c90608cedc8c23795` | 是 |
| `case_mtime/v1/note.txt` | `48b213be80137b73a90542ae` | `48b213be80137b73a90542ae` | 是 |
| `case_mtime/v2/keep.txt` | `bcef876c90608cedc8c23795` | `bcef876c90608cedc8c23795` | 是 |
| `case_mtime/v2/note.txt` | `48b213be80137b73a90542ae` | `48b213be80137b73a90542ae` | 是 |

## 差异归类结论

- **内容差异（content）**：由回读字节的 SHA256/CRC32 与成员集合判定。
  - `case_add.7z`：v2 新增成员 `v2/added.txt`，v1 不存在 → 成员集合差异（新增内容）。
  - `case_modify.7z`：`note.txt` 在 v1/v2 同名同时间，但回读 CRC32/SHA256 不同 → 纯内容差异。
- **保存方式差异（storage）**：成员名、回读哈希一致，但编码器、pack 流尺寸/偏移、next-header 偏移或原始归档 SHA256 不同。
  - 见上节 LZMA2+BCJ vs COPY 对照；文件名/时间可完全相同而物理存储不同。
- **仅时间差异（metadata）**：`case_mtime.7z` 中 `note.txt` 回读 CRC32/SHA256 完全一致，仅 last-write 时间变化；
  时间存储在头部 FilesInfo，故原始归档 SHA256 改变，但成员内容未变。
- **字段不足 / 待确认**：7z 仅保留 last-write 时间，creation/access 时间为 `待确认`；solid 块内非首成员不单独记录压缩尺寸，对应成员压缩大小为 `待确认`；pack 流未存 CRC 时 `test()` 为 None。
- **物理存储位置**：归档内可证据化的是字节偏移（pack 数据起始、next-header 偏移）；文件系统 inode/device 随本机与复制而变，仅作参考，不作为归档内部同一性判据。
