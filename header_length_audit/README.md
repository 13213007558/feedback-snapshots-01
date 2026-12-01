# pcapng 按记录头部长度解释（header_length_audit）

面向事件分析后端“用 dpkt 比较两段流量中相同连接的头部长度”的离线前置判定工具。
它对 pcapng 中**每一条记录**输出长度解释，把三类事实严格分开：

- **能从现有字节证明的头部边界**：逐层做带越界检查的边界走查，只有完整落在
  `captured_len` 字节内、且长度字段自洽的头部才标记 `complete`；
- **截取位置**：字节在哪个层、哪个可变长选项区内结束，距离声明边界还差多少；
- **无法可靠判断的内容**：被截掉的选项/上层头部/载荷，以及 `packet_len`
  仅声明而块内不存在的尾部字节。

并据此给出 `eligibility.include_in_header_expansion_stats`，供分析端决定
哪些记录可以进入“头部展开统计”。

## 为什么需要这一层

dpkt 的 `dpkt.pcapng.Reader` 只保留第一个 IDB、迭代时丢弃 EPB 的
`interface_id`；而 `dpkt` 的协议解码对短缓冲是宽容切片（例如 IPv4 的
IHL 声明 28 字节但只剩 6 个选项字节时，`IP` 对象仍能构造成功，选项被
静默截短，TCP 甚至被错位解析）。pcapng 的三个长度证据必须同时核对：

| 证据 | 来源 | 含义 |
| --- | --- | --- |
| 接口采集上限 `snaplen` | IDB | 该接口最多采集多少字节（不同接口可不同） |
| 实捕长度 `captured_len` | EPB 字段 + 块内字节 | 这条记录块里实际有多少字节 |
| 线上声明长度 `packet_len` | EPB 字段 | 记录声称报文在链路上原本多长 |

本工具用独立的标准库块遍历保留全部 IDB 与每条记录的接口/时间/长度，
协议边界用显式边界检查重算；`dpkt` 用于构造夹具和对完整记录做解码对照
（报告中的 `dpkt_crosscheck`）。

## 快速复现

在仓库根目录（本仓库即 dpkt 1.9.8 工作区，`.venv` 已可编辑安装 dpkt）：

```sh
bash header_length_audit/run_demo.sh
```

或分步执行：

```sh
.venv/bin/python -m header_length_audit.cli make-fixtures
.venv/bin/python -m header_length_audit.cli audit fixtures/ethernet_headlen.pcapng \
  -o reports/ethernet_headlen.report.json --markdown reports/ethernet_headlen.md
.venv/bin/python -m header_length_audit.cli audit fixtures/linux_sll_headlen.pcapng \
  -o reports/linux_sll_headlen.report.json --markdown reports/linux_sll_headlen.md
.venv/bin/python -m header_length_audit.cli compare \
  reports/ethernet_headlen.report.json reports/linux_sll_headlen.report.json \
  -o reports/connection_compare.json
.venv/bin/python -m header_length_audit.cli verify \
  fixtures/ethernet_headlen.pcapng reports/ethernet_headlen.report.json \
  -o reports/verify_ethernet.json
.venv/bin/python -m unittest header_length_audit.tests.test_header_audit -v
```

只审计任意 pcapng：

```sh
.venv/bin/python -m header_length_audit.cli audit <capture.pcapng> -o report.json --markdown report.md
.venv/bin/python -m header_length_audit.cli verify <capture.pcapng> report.json
```

## 本地对照样本

夹具由 `header_length_audit/make_fixtures.py` 用 dpkt 构造**同一条正常报文**
（TCP/IPv4，含 8 字节 IPv4 选项（Record Route+NOP，IHL=7→28）与
12 字节 TCP 选项（MSS/NOP/WSCALE/NOP/SACK-Permitted/NOP，data offset=8→32），
五元组固定 `tcp:192.0.2.10:49152-198.51.100.20:80`，载荷 20 字节），
分别封装为两种支持的链路捕获：

| 文件 | linktype | 链路头 | 完整帧长 |
| --- | --- | --- | --- |
| `fixtures/ethernet_headlen.pcapng` | 1 `DLT_EN10MB` | 14 | 94 |
| `fixtures/linux_sll_headlen.pcapng` | 113 `DLT_LINUX_SLL` | 16 | 96 |

每个文件含 3 个接口（各自 snaplen/名称）与 3 条记录，时间戳在两文件间
完全相同（`2026-12-01T10:00:00.000Z/001Z/002Z`，微秒分辨率）：

| 记录 | 场景（EPB 注释 `case=`） | 接口 snaplen | caplen / pkt_len | 预期分类 | 最终可读边界 | 纳入头部统计 |
| --- | --- | --- | --- | --- | --- | --- |
| #0 | `full` 完整样本 | 65535 | 94/94（SLL 96/96） | `complete` | Eth 74 / SLL 76（TCP 头结束） | 是 `all_headers_proven` |
| #1 | `trunc_ip_options` 截在可变长头部 | 40（SLL 42） | 40/94（SLL 42/96） | `truncated_header` | Eth 34 / SLL 36（IPv4 固定头结束） | **否** `excluded` |
| #2 | `length_declaration_only` 仅长度口径不同 | 65535 | 94/118（SLL 96/120） | `declared_wire_longer` | Eth 74 / SLL 76 | 是 `headers_proven_declared_tail_unverified` |

第三类样本的块内是**完整帧字节**，所有头部边界都可证明，只是 EPB
`packet_len` 额外声明 24 个线上字节（对应题述“仅声明传输时更长”）：
头部长度统计可采用字节证明值，但总帧长/载荷长度不得使用 `packet_len`。

补充文件 `fixtures/edge_truncations.pcapng` 含两条压测记录：
`trunc_tcp_options`（68 字节，TCP 12 选项仅存 6，最终边界 62）与
`trunc_tcp_fixed`（54 字节，TCP 固定头仅存 12，且 caplen==pkt_len 的
朴素截断，最终边界 42）。

## 报告结构（`reports/*.report.json`）

- `capture`：路径、SHA-256、大小、字节序、解析告警；
- `interfaces[]`：每个 IDB 的 `interface_id / linktype / snaplen /
  timestamp_resolution_seconds / name`；
- `records[]` 每条记录：
  - `timestamp`：`ticks` 原始滴答、分辨率、`epoch_seconds`、UTC；
  - `interface`：记录所属接口及 linktype/snaplen；
  - `lengths`：`captured_len`、`bytes_present_in_block`、
    `declared_wire_len`、`interface_snaplen` 及三者关系判定；
  - `boundaries[]`：逐层 `start / fixed_header_len /
    declared_header_len / declared_header_end / proven_header_end /
    status / fields`，可变选项截断时附 `option_region`（含中断选项定位）；
  - `final_readable_boundary.offset`：现有字节可完整证明的最深边界；
  - `cut`：截取偏移、截断层、缺失字节数、中断选项；
  - `provable[]` / `undeterminable[]`：中文结论；
  - `header_lengths_proven`：仅在该层完整证明时给出的
    `l2_header_bytes / ipv4_header_bytes / ipv4_ihl /
    tcp_header_bytes / tcp_data_offset_words`；
  - `eligibility`：`include_in_header_expansion_stats`、`tier`、`reasons`；
  - `dpkt_crosscheck`：dpkt 普通解码所见（含其宽容切片的提示）；
- `summary`：分类计数、可纳入/排除记录序号。

`reports/connection_compare.json` 把两份链路报告按五元组聚合：同一连接
在 Ethernet 与 SLL 对照中，已证明的 L3=28、L4=32 一致，L2 分别为
14 与 16——头部展开比较必须按链路类型区分 L2，并只使用 `eligible=true`
的观测。

## 独立重算验证

`verify` 子命令（`header_length_audit/verify.py`）**不导入**审计的块索引
与边界走查代码，而是用自带的紧凑解析器从原始 pcapng 重算：

1. 文件 SHA-256 与报告一致；
2. 每条记录的时间滴答 + IDB 时间分辨率重算 UTC，与报告一致，并用
   `dpkt.pcapng.Reader` 重读字节/时间做旁证；
3. 记录的 `interface_id`、linktype、snaplen、caplen、pkt_len 一致；
4. 独立边界重算的 `final_offset`、各完整层结束偏移、截取层/位置、
   五元组与报告逐项一致；
5. 用独立规则（协议链是否完整）重算纳入判定并与 `eligibility` 比对；
6. 全部通过写出 `reports/verify_*.json`（`ok=true`），否则退出码 1。

`reports/verification_summary.json` 汇总三份捕获的验证结果；
`tests/test_header_audit.py` 还包含“篡改报告边界后验证器必须报错”的
反例测试，证明核对不是空转。

## 模块与扩展

- `header_length_audit/pcapng_index.py`：标准库 pcapng 块索引（SHB/IDB/EPB/PB/SPB）；
- `header_length_audit/boundaries.py`：严格边界走查（Ethernet/802.1Q、SLL、
  loopback/RAW、IPv4 选项、TCP/UDP）；新增链路或协议时在此扩展；
- `header_length_audit/explain.py`：解释模型、纳入判定、连接对照、Markdown；
- `header_length_audit/make_fixtures.py`：dpkt 报文构造 + 受控 pcapng 编码；
- `header_length_audit/verify.py`：独立重算验证器；
- `header_length_audit/cli.py`：`make-fixtures / audit / verify / compare / md`。

作为库使用：

```python
from header_length_audit import audit_file, verify_report, build_connection_compare
report = audit_file("fixtures/ethernet_headlen.pcapng")
usable = [r for r in report["records"]
          if r["eligibility"]["include_in_header_expansion_stats"]]
```

## 口径边界

- 工具只对本地合成样本与离线文件工作，不发起任何网络请求；
- 校验和正确性、载荷语义、IP 分片重组、TCP 重组不在本次边界判定范围内
  （样本为单包完整连接头部）；
- 判定基于字节证据：长度字段声明但字节未覆盖的头部一律不计入
  “已证明头部长度”，对应记录默认排除出头部展开统计，但其已完整证明的
  外层长度（如截断于 IPv4 选项时的 L2=14）仍在 `header_lengths_proven`
  与 `boundaries` 中显式给出，由分析端按需使用。
