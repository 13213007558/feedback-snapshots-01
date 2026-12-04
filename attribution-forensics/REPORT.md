# 文件归属调查报告：Python 环境里的文件凭什么归到已安装的包

## 问题

环境目录 `env/` 里有一批 `.py` 文件。调查要回答：其中每一份文件凭什么
（依据什么证据）归属于某个已安装的发行包，哪些归属只能说"据称如此"。

## 两个打包年代，两种记录

本调查在 `env/` 下准备了两份本地发行目录，分别代表两个打包年代：

| 发行目录 | 年代 | 文件清单 | 能做什么核对 |
|---|---|---|---|
| `wheelpkg-1.2.0.dist-info/` | wheel 时代 | `RECORD`：安装清单，逐文件带 `sha256=` 哈希和字节数 | 元数据声明 **可以** 对照真实文件逐字节核对 |
| `legacypkg-2.0.egg-info/` | setuptools 时代 | `SOURCES.txt`：来源清单，只有相对路径，无哈希无尺寸 | 只有元数据声明，**没有**可核对的依据 |

同名材料被安排分属不同记录：`core.py`、`shared.py` 同时出现在
`wheelpkg/`（RECORD 带哈希）和 `legacypkg/`（SOURCES.txt 仅声明）两个包里。
另外，`env/mystery.py` 存在磁盘上但任何记录都未提及。

采集前的人为变化：`make_fixture.py` 先写定 `RECORD`（含当时
`wheelpkg/core.py` 的哈希），**之后**再向 `wheelpkg/core.py` 追加一行
`# post-install local patch`，模拟安装后的正常本地改动。因此采集时该文件
的真实字节与记录声明不一致——这正是检验诊断能否把"记录声明"和
"真实文件"分开的关键。

## 定位链（可复跑）

诊断脚本 `diagnose.py` 对每份文件走同一条链：

1. **发现发行包**：用本仓库的 `importlib_metadata`
   （`distributions(path=[env])`）在 `env/` 下发现两个发行包。
2. **读记录**：dist-info 读 `RECORD`（CSV，含哈希），egg-info 读
   `SOURCES.txt`（纯路径列表）。
3. **定位真实路径**：`dist.locate_file(记录中的相对路径)` → 磁盘绝对路径。
4. **核对真实文件**（仅 dist-info 可做）：对定位到的文件重算 sha256，
   与 RECORD 声明比对；同时给出十六进制形式，方便用系统工具独立核对。
5. **反向扫描**：遍历 `env/` 全部文件，任何记录都未声明的标为
   `unattributed`，归属留空，不猜测。

复跑（结果确定，逐字节一致）：

```sh
../.venv/bin/python make_fixture.py   # 重建 env/，含采集前的那处改动
../.venv/bin/python diagnose.py       # 输出结论表 + report.json
```

## 结论按证据强度分级

- `hash-verified`：元数据声明 **且** 真实文件哈希一致（查了真实文件）
- `hash-mismatch`：元数据声明被真实文件**推翻**（查了真实文件）
- `declared-only`：仅有元数据声明，记录本身不提供核对依据
- `unattributed`：磁盘上存在但无记录声明，**归属留空**

## 实际定位路径与核对结果

### A. 哈希核对通过（声明 + 真实文件一致）

| 定位到的实际路径 | RECORD 声明 sha256（hex） | 实算 sha256（hex） |
|---|---|---|
| `env/wheelpkg/__init__.py` | `35738fa68c566b30ed84abc3bfa5967779af4a6d65160ecc8cf23f79f2c505c2` | 同左 ✅ |
| `env/wheelpkg/shared.py` | `4869b69b6ba6fbf94bcd1ebc5cd2101556e4ae6931fc543ddf028b80a0331419` | 同左 ✅ |
| `env/wheelpkg-1.2.0.dist-info/METADATA` | `3754ad69a7f8d5ed618b7743be5ae90a720d0e5c8de5c72f057112eaa658bc19` | 同左 ✅ |

这三份文件归 `wheelpkg 1.2.0` 的结论**查了真实文件**，且哈希可用
系统工具独立核对：

```sh
shasum -a 256 env/wheelpkg/__init__.py env/wheelpkg/shared.py \
  env/wheelpkg-1.2.0.dist-info/METADATA
```

（已实测：`shasum -a 256` 输出与上表逐位一致。RECORD 中另存
urlsafe-base64 形式，如 `sha256=NXOPpoxWazDthKvDv6WWd3mvSm1lFg7MjPI_efLFBcI`，
与 hex 形式等价。）

### B. 哈希不符——归属不足以确认，明确留下

| 定位到的实际路径 | RECORD 声明 sha256（hex） | 实算 sha256（hex） |
|---|---|---|
| `env/wheelpkg/core.py` | `a6e8e781249a27a6331ce7697fc69575b84aa38fa56a0d565378678fc80a4bf5` | `ce358fd12be298fb13435dbc5dc643d66471c9f496bf21b47e0e397ee890ed33` ❌ |

`RECORD` 声明该文件属 `wheelpkg 1.2.0`，但真实文件已被安装后的改动
推翻（声明尺寸 61 字节，实际 88 字节）。**结论：该文件当前内容不能
确认来自 `wheelpkg 1.2.0` 的安装，归属明确留下，不作断定。**

### C. 仅有声明的结果（egg-info 时代，无核对依据）

`legacypkg 2.0` 的 `SOURCES.txt` 声明了以下路径，诊断据此定位到真实
路径，但记录不含哈希，**结论仅依据元数据声明**：

- `env/legacypkg/__init__.py`
- `env/legacypkg/core.py`
- `env/legacypkg/shared.py`
- `env/legacypkg-2.0.egg-info/PKG-INFO`
- `env/legacypkg-2.0.egg-info/SOURCES.txt`

注意 `env/legacypkg/core.py`、`env/legacypkg/shared.py` 与 A/B 中的
wheelpkg 文件同名：同名不等于同归属，两边各自由各自的记录声明，
而 egg-info 一侧没有任何手段确认磁盘上的字节就是当年安装的字节。

另：`wheelpkg-1.2.0.dist-info/RECORD` 自身在 RECORD 里的条目不带哈希
（PEP 376 惯例），因此它的归属同样只是声明级。

### D. 无记录声明——归属留空

- `env/mystery.py`：磁盘上存在，两份记录均未声明。**归属留空。**

## 调查结论

1. "文件属于某个包"在 wheel 时代是可证伪的命题：RECORD 的哈希允许
   任何人用 `shasum -a 256` 独立复核；本环境中 3 份文件通过核对，
   1 份（`wheelpkg/core.py`）被真实文件推翻。
2. 在 egg-info 时代它只是元数据声明：SOURCES.txt 说什么就是什么，
   没有哈希可核对，5 份 legacypkg 文件的归属只能标注"据称如此"。
3. 不足以确认的归属（哈希不符的 `wheelpkg/core.py`、无记录的
   `mystery.py`）在 `report.json` 中分别以 `hash-mismatch` 和
   `unattributed` 明确留下，未被静默归入任何包。
