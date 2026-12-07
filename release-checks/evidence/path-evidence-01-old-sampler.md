# 路径证据一：旧采样器已经使用过的地址

- 证据编号：`PATH-EVIDENCE-01-OLD-SAMPLER`
- 运行 ID：`20261207T173922-65b5eb9e`
- 生成时间（UTC）：2026-12-07T17:39:30.378Z
- 验收闸门：**PASS**
- 采集方式：`in-process-seams`

## 结论

- 旧采样器（变更前获准配置）的**采样请求**实际发往：`http://127.0.0.1:29100/GetSamplingRules`
  - 角色：sampling-control / TCP HTTP (DaemonConfig.tcp_*) -- GetSamplingRules、GetSamplingTargets 经 daemon TCP 代理签名转发
- 同一轮的**追踪片段**实际发往：`127.0.0.1:29101 (UDP)`
  - 角色：segment-emission / UDP datagram (DaemonConfig.udp_*) -- 片段与子片段文档
- 当时进程环境配置：`tcp:127.0.0.1:29100 udp:127.0.0.1:29101`（仅存在于探针进程环境，未写入任何文件）

## 替身记录到的实际请求

| 时间 UTC | API | 方法 | 实际 URL（SDK 选择） | HTTP | 内存规则 | 采集 |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-07T17:39:24.551Z | GetSamplingRules | POST | `http://127.0.0.1:29100/GetSamplingRules` | 200 | release-acceptance-in-memory-v1 | in-process-http-seam |

## 替身记录到的片段数据报

| 时间 UTC | 实际 UDP 目的地址 | 片段名 | Trace ID | sampled | 字节 | 采集 |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-07T17:39:24.552Z | `udp://127.0.0.1:29101` | release-old-sampler | 1-6b16ef4c-9e30ac5ba9764d96881e39eb | True | 417 | in-process-udp-seam |

## SDK 进程内自报的地址解析

```json
{
  "env_daemon_address": "tcp:127.0.0.1:29100 udp:127.0.0.1:29101",
  "daemon_config": {
    "udp_ip": "127.0.0.1",
    "udp_port": 29101,
    "tcp_ip": "127.0.0.1",
    "tcp_port": 29100
  },
  "emitter": {
    "ip": "127.0.0.1",
    "port": 29101
  },
  "sampling_client": {
    "endpoint_url": "http://127.0.0.1:29100",
    "region_name": "us-west-2",
    "signature_version": "unsigned"
  }
}
```

采样规则加载：`{"loaded": true, "rule_names": ["release-acceptance-in-memory-v1"], "last_updated": 1796665164, "wait_seconds": 0.0}`

## 复现方式

```sh
./release-checks/run.sh
```

> 采集说明：当前执行沙箱禁止本地 TCP/UDP 端口绑定（bind/connect/sendto 返回 EPERM），因此自动降级为进程内传输缝记录：仍由真实 SDK 完成地址解析、botocore 请求序列化、采样规则加载与片段序列化，仅在 socket 边界记录实际目的地并用内存采样规则应答。在普通发布 shell 中运行 ./release-checks/run.sh（或开启 sandbox.network.allowLocalBinding）即得到真实 TCP+UDP 替身采集的证据。

## 代码路径依据

- `aws_xray_sdk/core/daemon_config.py:20-31` — AWS_XRAY_DAEMON_ADDRESS is read from the process environment; tcp:/udp: two-role form parsed into tcp_ip/tcp_port and udp_ip/udp_port.
- `aws_xray_sdk/core/emitters/udp_emitter.py:45-63` — UDPEmitter resolves the UDP address and sends the X-Ray protocol header + serialized segment via socket.sendto to (udp_ip, udp_port).
- `aws_xray_sdk/core/sampling/connector.py:101-156` — ServiceConnector builds the botocore X-Ray client with endpoint_url=http://<tcp_ip>:<tcp_port> (unsigned; the daemon TCP role signs/proxies GetSamplingRules/GetSamplingTargets).
- `aws_xray_sdk/core/sampling/sampler.py:83-96` — DefaultSampler.load_settings wires the connector client to DaemonConfig.tcp_ip/tcp_port; pollers issue sampling requests through it.
- `aws_xray_sdk/core/recorder.py:153-184` — configure() pushes the daemon address to both the UDP emitter and the DefaultSampler connector; the environment variable wins over arguments.

原始阶段记录：`evidence/raw/01-old-sampler-baseline.json`；完整报告：`evidence/run-report.json`。
