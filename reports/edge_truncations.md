# 头部长度按记录解释 — `edge_truncations.pcapng`

- 工具：`header_length_audit`（dpkt 1.9.8）
- 文件 SHA-256：`e552b5996ccfa9f5ba085f15c66892bbca15e72eec53aa4fc35485b49e57586e`
- 大小：672 字节；字节序：little；节数：1

## 接口

| 节 | 接口# | linktype | 名称 | snaplen | 时间分辨率 |
| --- | --- | --- | --- | --- | --- |
| 0 | 0 | 1 Ethernet II (DLT_EN10MB) | eth-tcpopt-trunc | 68 | 1e-06 s/tick |
| 0 | 1 | 1 Ethernet II (DLT_EN10MB) | eth-tcpfixed-trunc | 54 | 1e-06 s/tick |

## 记录结论

| # | UTC 时间 | 接口 | caplen | pkt_len | 分类 | 最终可读边界 | 纳入统计 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 2026-12-01T10:00:00.000000Z | #0 (1) | 68 | 94 | 捕获字节在头部内截断 | 62 | 否 |
| 1 | 2026-12-01T10:00:00.001000Z | #1 (1) | 54 | 54 | 捕获字节在头部内截断 | 42 | 否 |

## 记录 #0 — 捕获字节在头部内截断

- 受控样本标签：`trunc_tcp_options`（截在可变长头部中（TCP 选项区内））
- 连接：`tcp:192.0.2.10:49152-198.51.100.20:80`
- 时间：2026-12-01T10:00:00.000000Z（ticks=1796119200000000）
- 接口：#0 Ethernet II (DLT_EN10MB)，snaplen=68
- 长度三证：captured_len=68，块内实存=68，declared_wire_len=94，snaplen=68；caplen↔pkt_len=captured_shorter_than_declared_wire，caplen↔snaplen=equals_interface_snaplen
- 最终可读出边界：偏移 62 （最深可可靠读出的边界是 tcp 固定头结束于偏移 62；可变长选项及更上层不可证明）
- **截取位置**：偏移 68，层=tcp_options

**现有字节可证明的边界**
- 接口证据：记录属于接口 #0（section 0），链路类型 1=Ethernet II (DLT_EN10MB)，IDB 采集上限 snaplen=68 字节，接口名 'eth-tcpopt-trunc'
- 长度三证：EPB captured_len=68，块内实存字节=68，EPB packet_len（线上声明）=94
- 时间证据：时间戳滴答=1796119200000000，分辨率=1e-06 秒/滴答，UTC=2026-12-01T10:00:00.000000Z
- 已证明边界：ethernet 头部覆盖记录偏移 [0, 14)，共 14 字节，长度字段自洽（dst_mac=02:00:00:00:00:01, src_mac=02:00:00:00:00:02, ethertype=0x0800）
- 已证明边界：ipv4 头部覆盖记录偏移 [14, 42)，共 28 字节，长度字段自洽（version=4, ihl_nibble=7, ihl_bytes=28, total_length=80）
- 已证明边界：tcp 固定头 20 字节完整，即偏移 [42, 62) 可可靠读出；其可变长选项区从偏移 62 开始
- 截取点定位：选项流在 WSCALE 选项内中断（该选项声明长度 None，仅见到 1 字节）
- 截取位置：记录字节在偏移 68 处结束（cut_layer=tcp_options）；相对截断层起点偏移 26 字节

**无法可靠判断的内容**
- TCP 可变长头部按 data offset 声明应结束于记录偏移 74，捕获在偏移 68 结束，尚缺 6 字节；缺失的 TCP 选项字节无法从现有字节确认
- 记录 packet_len 声明线上 94 字节而 captured_len=68，截点之后另有 26 个声明字节不在块内，其内容（含被截头部/载荷）不能用协议猜测补全

**统计纳入判定**：`excluded` → 不纳入
- 存在头部截断：可变长头部的声明结束位置超出实际捕获字节，或上层固定头未读完，头部长度无法从现有字节可靠证明
- 仅以下已完整证明的长度可单独使用：l2_header_bytes=14, ipv4_header_bytes=28, ipv4_ihl=7
- 已证明头部长度：`{"l2_header_bytes": 14, "ipv4_header_bytes": 28, "ipv4_ihl": 7}`

## 记录 #1 — 捕获字节在头部内截断

- 受控样本标签：`trunc_tcp_fixed`（截在传输层固定头部中）
- 时间：2026-12-01T10:00:00.001000Z（ticks=1796119200001000）
- 接口：#1 Ethernet II (DLT_EN10MB)，snaplen=54
- 长度三证：captured_len=54，块内实存=54，declared_wire_len=54，snaplen=54；caplen↔pkt_len=equal，caplen↔snaplen=equals_interface_snaplen
- 最终可读出边界：偏移 42 （记录在 tcp 固定头部内截断，最后可读偏移为 42）
- **截取位置**：偏移 54，层=tcp_fixed

**现有字节可证明的边界**
- 接口证据：记录属于接口 #1（section 0），链路类型 1=Ethernet II (DLT_EN10MB)，IDB 采集上限 snaplen=54 字节，接口名 'eth-tcpfixed-trunc'
- 长度三证：EPB captured_len=54，块内实存字节=54，EPB packet_len（线上声明）=54
- 时间证据：时间戳滴答=1796119200001000，分辨率=1e-06 秒/滴答，UTC=2026-12-01T10:00:00.001000Z
- 已证明边界：ethernet 头部覆盖记录偏移 [0, 14)，共 14 字节，长度字段自洽（dst_mac=02:00:00:00:00:01, src_mac=02:00:00:00:00:02, ethertype=0x0800）
- 已证明边界：ipv4 头部覆盖记录偏移 [14, 42)，共 28 字节，长度字段自洽（version=4, ihl_nibble=7, ihl_bytes=28, total_length=80）
- 已证明边界：tcp 仅能读到偏移 42 起的 12 字节，固定头本身未读完
- 截取位置：记录字节在偏移 54 处结束（cut_layer=tcp_fixed）；相对截断层起点偏移 54 字节

**无法可靠判断的内容**
- 该记录的 captured_len 与 packet_len 相同（像直接按截断缓冲写出），文件本身未保留原始线上长度，截断前应有多少字节只能依据协议长度字段推断

**统计纳入判定**：`excluded` → 不纳入
- 存在头部截断：可变长头部的声明结束位置超出实际捕获字节，或上层固定头未读完，头部长度无法从现有字节可靠证明
- 仅以下已完整证明的长度可单独使用：l2_header_bytes=14, ipv4_header_bytes=28, ipv4_ihl=7
- 已证明头部长度：`{"l2_header_bytes": 14, "ipv4_header_bytes": 28, "ipv4_ihl": 7}`

## 汇总

- 记录总数：2
- 可纳入头部展开统计：0
- 排除记录序号：[0, 1]
- 分类计数：`{"truncated_header": 2}`
