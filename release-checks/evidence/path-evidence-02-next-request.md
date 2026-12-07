# 路径证据二：下一次新请求的地址选择

- 证据编号：`PATH-EVIDENCE-02-NEXT-REQUEST`
- 运行 ID：`20261207T173922-65b5eb9e`
- 生成时间（UTC）：2026-12-07T17:39:30.378Z
- 验收闸门：**PASS**
- 采集方式：`in-process-seams`

## 结论

- 最终获准配置：`tcp:127.0.0.1:29200 udp:127.0.0.1:29201`
- 下一次新请求的**采样请求**选择：`http://127.0.0.1:29200/GetSamplingRules`
- 下一次新请求的**追踪片段**选择：`127.0.0.1:29201 (UDP)`

## 地址与角色核对表

| 角色 | 环境配置令牌 | SDK 解析结果 | 传输/协议 | 终态实测事件数 | 判定 |
| --- | --- | --- | --- | --- | --- |
| sampling-control | `tcp:127.0.0.1:29200` | `http://127.0.0.1:29200` | HTTP POST rest-json -> daemon TCP role | 1 | **PASS** |
| segment-emission | `udp:127.0.0.1:29201` | `127.0.0.1:29201` | UDP datagram (X-Ray JSON envelope) -> daemon UDP role | 1 | **PASS** |

## 下一次请求的采样决策预览

```json
{
  "request": {
    "service": "release-next-request",
    "host": "release.example.internal",
    "method": "GET",
    "path": "/healthz"
  },
  "decision": "release-acceptance-in-memory-v1",
  "sampled": true,
  "matched_rule": "release-acceptance-in-memory-v1"
}
```

## 依次只改一端的不变量证据

### 第一步：只改采样端（02-change-sampling-only）

| 核对项 | 实测计数 |
| --- | --- |
| 采样请求到达新 TCP 端 `sampling-tcp-new:29200` | 1 |
| 采样请求泄漏到旧 TCP 端 `sampling-tcp-old:29100` | 0 |
| 片段仍到达获准 UDP 端 `segment-udp-approved:29101` | 1 |
| 片段误发到新 UDP 端 `segment-udp-new:29201` | 0 |
| 片段端沿用获准设置 | **PASS** |

### 第二步：只改片段端（03-change-segment-only）

| 核对项 | 实测计数 |
| --- | --- |
| 采样请求保持在新 TCP 端 `sampling-tcp-new:29200` | 1 |
| 采样请求回退到旧 TCP 端 `sampling-tcp-old:29100` | 0 |
| 片段到达新 UDP 端 `segment-udp-new:29201` | 1 |
| 片段仍发到旧获准 UDP 端 `segment-udp-approved:29101` | 0 |
| 采样端保持新设置 | **PASS** |

## 全阶段 × 接收端事件矩阵

| 阶段 | sampling-tcp-old:29100 | segment-udp-approved:29101 | sampling-tcp-new:29200 | segment-udp-new:29201 |
| --- | --- | --- | --- | --- |
| 01-old-sampler-baseline | 1 | 1 | 0 | 0 |
| 02-change-sampling-only | 0 | 1 | 1 | 0 |
| 03-change-segment-only | 0 | 0 | 1 | 1 |

## 发布交接清单

- 在发布机以真实 AWS_XRAY_DAEMON_ADDRESS（tcp: 与 udp: 两角色）运行 ./release-checks/run.sh，确认 GATE: PASS。
- 先只切换 tcp 采样接收端并复跑，确认 UDP 片段仍落在获准的 udp 地址（本证据 guard 已演示该不变量）。
- 再只切换 udp 片段接收端并复跑，确认采样请求仍落在已切换的 tcp 地址。
- 真实环境中采样请求由 X-Ray daemon 的 TCP 代理签名转发；片段发往 daemon UDP 端口；地址与角色以本套件的 route_table 为准。
- 任何凭证/端点敏感配置只通过运行进程环境或密钥管理注入，不写入本目录证据。

> 采集说明：当前执行沙箱禁止本地 TCP/UDP 端口绑定（bind/connect/sendto 返回 EPERM），因此自动降级为进程内传输缝记录：仍由真实 SDK 完成地址解析、botocore 请求序列化、采样规则加载与片段序列化，仅在 socket 边界记录实际目的地并用内存采样规则应答。在普通发布 shell 中运行 ./release-checks/run.sh（或开启 sandbox.network.allowLocalBinding）即得到真实 TCP+UDP 替身采集的证据。

## 代码路径依据

- `aws_xray_sdk/core/daemon_config.py:20-31` — AWS_XRAY_DAEMON_ADDRESS is read from the process environment; tcp:/udp: two-role form parsed into tcp_ip/tcp_port and udp_ip/udp_port.
- `aws_xray_sdk/core/emitters/udp_emitter.py:45-63` — UDPEmitter resolves the UDP address and sends the X-Ray protocol header + serialized segment via socket.sendto to (udp_ip, udp_port).
- `aws_xray_sdk/core/sampling/connector.py:101-156` — ServiceConnector builds the botocore X-Ray client with endpoint_url=http://<tcp_ip>:<tcp_port> (unsigned; the daemon TCP role signs/proxies GetSamplingRules/GetSamplingTargets).
- `aws_xray_sdk/core/sampling/sampler.py:83-96` — DefaultSampler.load_settings wires the connector client to DaemonConfig.tcp_ip/tcp_port; pollers issue sampling requests through it.
- `aws_xray_sdk/core/recorder.py:153-184` — configure() pushes the daemon address to both the UDP emitter and the DefaultSampler connector; the environment variable wins over arguments.

原始阶段记录：`evidence/raw/03-change-segment-only.json`；完整报告：`evidence/run-report.json`。
