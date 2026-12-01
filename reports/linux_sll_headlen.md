# 头部长度按记录解释 — `linux_sll_headlen.pcapng`

- 工具：`header_length_audit`（dpkt 1.9.8）
- 文件 SHA-256：`b22554de1bb69b8b68911f8311003a317c0364ce79ec567cf0814ab9fd754328`
- 大小：1012 字节；字节序：little；节数：1

## 接口

| 节 | 接口# | linktype | 名称 | snaplen | 时间分辨率 |
| --- | --- | --- | --- | --- | --- |
| 0 | 0 | 113 Linux cooked capture v1 (DLT_LINUX_SLL) | linux_sll-full | 65535 | 1e-06 s/tick |
| 0 | 1 | 113 Linux cooked capture v1 (DLT_LINUX_SLL) | linux_sll-ipopt-trunc | 42 | 1e-06 s/tick |
| 0 | 2 | 113 Linux cooked capture v1 (DLT_LINUX_SLL) | linux_sll-decl-longer | 65535 | 1e-06 s/tick |

## 记录结论

| # | UTC 时间 | 接口 | caplen | pkt_len | 分类 | 最终可读边界 | 纳入统计 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 2026-12-01T10:00:00.000000Z | #0 (113) | 96 | 96 | 完整且长度一致 | 76 | 是 |
| 1 | 2026-12-01T10:00:00.001000Z | #1 (113) | 42 | 96 | 捕获字节在头部内截断 | 36 | 否 |
| 2 | 2026-12-01T10:00:00.002000Z | #2 (113) | 96 | 120 | 字节覆盖全部头部，仅线上声明长度更大 | 76 | 是 |

## 记录 #0 — 完整且长度一致

- 受控样本标签：`full`（完整样本（长度三证一致））
- 连接：`tcp:192.0.2.10:49152-198.51.100.20:80`
- 时间：2026-12-01T10:00:00.000000Z（ticks=1796119200000000）
- 接口：#0 Linux cooked capture v1 (DLT_LINUX_SLL)，snaplen=65535
- 长度三证：captured_len=96，块内实存=96，declared_wire_len=96，snaplen=65535；caplen↔pkt_len=equal，caplen↔snaplen=within_interface_snaplen
- 最终可读出边界：偏移 76 （最深处完整证明的头部边界为 tcp 结束于偏移 76（其后为同层载荷或记录结束））

**现有字节可证明的边界**
- 接口证据：记录属于接口 #0（section 0），链路类型 113=Linux cooked capture v1 (DLT_LINUX_SLL)，IDB 采集上限 snaplen=65535 字节，接口名 'linux_sll-full'
- 长度三证：EPB captured_len=96，块内实存字节=96，EPB packet_len（线上声明）=96
- 时间证据：时间戳滴答=1796119200000000，分辨率=1e-06 秒/滴答，UTC=2026-12-01T10:00:00.000000Z
- 已证明边界：linux_sll 头部覆盖记录偏移 [0, 16)，共 16 字节，长度字段自洽（packet_type=0, arp_hardware_type=1, address_length=6, address=02:00:00:00:00:02, ethertype=0x0800）
- 已证明边界：ipv4 头部覆盖记录偏移 [16, 44)，共 28 字节，长度字段自洽（version=4, ihl_nibble=7, ihl_bytes=28, total_length=80）
- 已证明边界：tcp 头部覆盖记录偏移 [44, 76)，共 32 字节，长度字段自洽（sport=49152, dport=80, seq=287454020, ack=1432778632, data_offset_nibble=8, tcp_header_bytes=32, flags=0x018）

**无法可靠判断的内容**
- （无）

**统计纳入判定**：`all_headers_proven` → 可纳入头部展开统计
- 链路/网络/传输层头部（含可变长选项）的完整声明范围均在捕获字节内，边界与长度字段互相印证
- 已证明头部长度：`{"l2_header_bytes": 16, "ipv4_header_bytes": 28, "ipv4_ihl": 7, "tcp_header_bytes": 32, "tcp_data_offset_words": 8}`

## 记录 #1 — 捕获字节在头部内截断

- 受控样本标签：`trunc_ip_options`（截在可变长头部中（IPv4 选项区内））
- 时间：2026-12-01T10:00:00.001000Z（ticks=1796119200001000）
- 接口：#1 Linux cooked capture v1 (DLT_LINUX_SLL)，snaplen=42
- 长度三证：captured_len=42，块内实存=42，declared_wire_len=96，snaplen=42；caplen↔pkt_len=captured_shorter_than_declared_wire，caplen↔snaplen=equals_interface_snaplen
- 最终可读出边界：偏移 36 （最深可可靠读出的边界是 ipv4 固定头结束于偏移 36；可变长选项及更上层不可证明）
- **截取位置**：偏移 42，层=ipv4_options

**现有字节可证明的边界**
- 接口证据：记录属于接口 #1（section 0），链路类型 113=Linux cooked capture v1 (DLT_LINUX_SLL)，IDB 采集上限 snaplen=42 字节，接口名 'linux_sll-ipopt-trunc'
- 长度三证：EPB captured_len=42，块内实存字节=42，EPB packet_len（线上声明）=96
- 时间证据：时间戳滴答=1796119200001000，分辨率=1e-06 秒/滴答，UTC=2026-12-01T10:00:00.001000Z
- 已证明边界：linux_sll 头部覆盖记录偏移 [0, 16)，共 16 字节，长度字段自洽（packet_type=0, arp_hardware_type=1, address_length=6, address=02:00:00:00:00:02, ethertype=0x0800）
- 已证明边界：ipv4 固定头 20 字节完整，即偏移 [16, 36) 可可靠读出；其可变长选项区从偏移 36 开始
- 截取点定位：选项流在 RecordRoute 选项内中断（该选项声明长度 7，仅见到 6 字节）
- 截取位置：记录字节在偏移 42 处结束（cut_layer=ipv4_options）；相对截断层起点偏移 26 字节

**无法可靠判断的内容**
- IPv4 可变长头部按 IHL 声明应结束于记录偏移 44，捕获在偏移 42 结束，尚缺 2 字节；缺失的 IPv4 选项字节（含被截断选项的尾部）无法从现有字节确认
- 上层头部（TCP/UDP）声明起点为记录偏移 44，已超出捕获长度 42：传输层端口、数据偏移/选项长度及载荷均无法可靠读出
- 记录 packet_len 声明线上 96 字节而 captured_len=42，截点之后另有 54 个声明字节不在块内，其内容（含被截头部/载荷）不能用协议猜测补全

**统计纳入判定**：`excluded` → 不纳入
- 存在头部截断：可变长头部的声明结束位置超出实际捕获字节，或上层固定头未读完，头部长度无法从现有字节可靠证明
- 仅以下已完整证明的长度可单独使用：l2_header_bytes=16
- 已证明头部长度：`{"l2_header_bytes": 16}`

## 记录 #2 — 字节覆盖全部头部，仅线上声明长度更大

- 受控样本标签：`length_declaration_only`（仅采集/声明长度口径不同（字节完整，线上声明更长））
- 连接：`tcp:192.0.2.10:49152-198.51.100.20:80`
- 时间：2026-12-01T10:00:00.002000Z（ticks=1796119200002000）
- 接口：#2 Linux cooked capture v1 (DLT_LINUX_SLL)，snaplen=65535
- 长度三证：captured_len=96，块内实存=96，declared_wire_len=120，snaplen=65535；caplen↔pkt_len=captured_shorter_than_declared_wire，caplen↔snaplen=within_interface_snaplen
- 最终可读出边界：偏移 76 （最深处完整证明的头部边界为 tcp 结束于偏移 76（其后为同层载荷或记录结束））

**现有字节可证明的边界**
- 接口证据：记录属于接口 #2（section 0），链路类型 113=Linux cooked capture v1 (DLT_LINUX_SLL)，IDB 采集上限 snaplen=65535 字节，接口名 'linux_sll-decl-longer'
- 长度三证：EPB captured_len=96，块内实存字节=96，EPB packet_len（线上声明）=120
- 时间证据：时间戳滴答=1796119200002000，分辨率=1e-06 秒/滴答，UTC=2026-12-01T10:00:00.002000Z
- 已证明边界：linux_sll 头部覆盖记录偏移 [0, 16)，共 16 字节，长度字段自洽（packet_type=0, arp_hardware_type=1, address_length=6, address=02:00:00:00:00:02, ethertype=0x0800）
- 已证明边界：ipv4 头部覆盖记录偏移 [16, 44)，共 28 字节，长度字段自洽（version=4, ihl_nibble=7, ihl_bytes=28, total_length=80）
- 已证明边界：tcp 头部覆盖记录偏移 [44, 76)，共 32 字节，长度字段自洽（sport=49152, dport=80, seq=287454020, ack=1432778632, data_offset_nibble=8, tcp_header_bytes=32, flags=0x018）

**无法可靠判断的内容**
- packet_len 比 captured_len 多声明 24 个线上字节；这些尾部字节不在捕获块中，其内容（填充/FCS/额外载荷或长度元数据误差）无法判断；但全部已支持的头部边界均由现有字节完整证明

**统计纳入判定**：`headers_proven_declared_tail_unverified` → 可纳入头部展开统计
- 全部头部边界由现有字节完整证明，头部长度可纳入展开统计；但 packet_len 多出的 24 个声明尾部字节不可验证，总帧长/载荷长度类统计不得使用 packet_len
- 已证明头部长度：`{"l2_header_bytes": 16, "ipv4_header_bytes": 28, "ipv4_ihl": 7, "tcp_header_bytes": 32, "tcp_data_offset_words": 8}`

## 汇总

- 记录总数：3
- 可纳入头部展开统计：2
- 排除记录序号：[1]
- 分类计数：`{"complete": 1, "truncated_header": 1, "declared_wire_longer": 1}`
