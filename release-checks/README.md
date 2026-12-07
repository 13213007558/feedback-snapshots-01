# X-Ray 两条接收通路的发布验收套件

上线前用可重复的地址与角色检查，确认 `aws-xray-sdk-python` 真正把两类数据交给正确的接收端：

| 通路 | SDK 代码路径 | 地址角色 | 协议 | 配置令牌（`AWS_XRAY_DAEMON_ADDRESS`） |
| --- | --- | --- | --- | --- |
| 采样请求（`GetSamplingRules` / `GetSamplingTargets`） | `DefaultSampler` → `ServiceConnector` → botocore X-Ray 客户端 | daemon **TCP** 角色（daemon 签名并代理到 X-Ray 控制面） | HTTP POST rest-json | `tcp:<host>:<port>` |
| 追踪片段（segment / subsegment 文档） | `xray_recorder` → `UDPEmitter.send_entity` | daemon **UDP** 角色 | UDP，`{"format":"json","version":1}\n<segment>` | `udp:<host>:<port>` |

`AWS_XRAY_DAEMON_ADDRESS` 的双角色写法 `tcp:host:port udp:host:port` 让两个接收地址可以分别调整；环境变量在进程启动时由 `DaemonConfig` 读取，同时驱动 UDP emitter 与采样 connector。

## 一键运行

在仓库根目录执行：

```sh
./release-checks/run.sh                  # auto：允许绑定时用真实 TCP+UDP 替身，否则自动降级缝记录
./release-checks/run.sh --mode socket     # 强制真实 TCP 采样替身 + UDP 片段替身
./release-checks/run.sh --mode seam       # 强制进程内传输缝记录（无需绑定端口）
```

也可以直接用 venv 的 Python（注意工作目录必须是 `release-checks/`）：

```sh
cd release-checks && ../.venv/bin/python -m xray_path_check.orchestrator --mode auto
```

退出码 `0` 表示发布闸门 **PASS**（当前计划共 27 项断言）；`1` 表示有路径/角色不符；`2` 表示套件本身无法运行（例如 `--mode socket` 时端口绑定被拒）。

默认 `--mode auto`：先尝试启动真实的 TCP 采样替身（HTTP）与 UDP 片段替身；若宿主/沙箱禁止本地端口绑定（`bind/connect/sendto` 返回 `EPERM`），自动降级为 `seam` 传输缝记录模式——仍然驱动真实 SDK 的地址解析、botocore 序列化、规则加载与片段序列化，只在 socket 边界记录目的地并以内存采样规则应答。在普通发布机或允许 `sandbox.network.allowLocalBinding: true` 的环境中会使用真实替身，产出 `capture_mode: socket-doubles` 的证据。

## 固定地址计划（可重复）

| 接收端 ID | 角色 | 代次 | 默认地址 |
| --- | --- | --- | --- |
| `sampling-tcp-old` | sampling-control / TCP | 旧（变更前获准） | `127.0.0.1:29100` |
| `segment-udp-approved` | segment-emission / UDP | 获准保留 | `127.0.0.1:29101` |
| `sampling-tcp-new` | sampling-control / TCP | 新 | `127.0.0.1:29200` |
| `segment-udp-new` | segment-emission / UDP | 新 | `127.0.0.1:29201` |

端口可用环境变量覆盖：`XRAY_CHECK_OLD_TCP_PORT`、`XRAY_CHECK_APPROVED_UDP_PORT`、`XRAY_CHECK_NEW_TCP_PORT`、`XRAY_CHECK_NEW_UDP_PORT`、`XRAY_CHECK_BIND_HOST`。

## 三个阶段（依次只改一端）

1. `01-old-sampler-baseline`：`tcp:127.0.0.1:29100 udp:127.0.0.1:29101`——全新 SDK 进程按变更前获准配置启动，记录**旧采样器已经用过的地址**。
2. `02-change-sampling-only`：`tcp:127.0.0.1:29200 udp:127.0.0.1:29101`——只改采样端；断言采样请求到达 `29200`，片段仍到达获准的 `29101`，且旧 TCP 端零流量。
3. `03-change-segment-only`：`tcp:127.0.0.1:29200 udp:127.0.0.1:29201`——只改片段端；断言采样仍在 `29200`，片段改到 `29201`。本阶段发出的 `release-next-request` 即最终配置下的**下一次新请求**。

每个阶段都在独立子进程中运行（敏感/环境配置只存在于该运行进程环境），探针回读 SDK 自身解析出的 `DaemonConfig`、`UDPEmitter.ip/port` 与 botocore `endpoint_url`，并与替身实际收到的事件交叉核对；编排器输出「阶段 × 接收端」事件矩阵和逐断言结果。

## 交接证据

运行后生成在 `release-checks/evidence/`：

- `path-evidence-01-old-sampler.json` / `.md` —— 证据一：旧采样器实际使用的采样地址与片段地址（含实际请求行、目的地址、载荷摘要、SDK 自报解析）。
- `path-evidence-02-next-request.json` / `.md` —— 证据二：最终配置下一次新请求的两条路径选择、角色核对表、单端变更不变量与全矩阵、发布交接清单。
- `run-report.json` —— 完整机器可读报告（计划、阶段、矩阵、断言、采集模式、版本）。
- `raw/<stage>.json` 与 `raw/<stage>.probe.json` —— 每阶段合并记录与探针原始记录。

## 进程与密钥边界

- 地址/角色配置通过子进程环境变量 `AWS_XRAY_DAEMON_ADDRESS` 注入，不写入任何代码或证据之外的配置文件；证据对 `Authorization`、`X-Amz-Security-Token`、`Cookie` 等头做脱敏。
- 本 SDK 采样客户端按 daemon 代理模型使用 UNSIGNED 空凭证（`aws_xray_sdk/core/sampling/connector.py`）；真实部署中的 AWS 凭证、daemon 地址等敏感配置继续由运行进程环境/密钥管理提供，本套件不落盘。
- 验收对象是仓库内真实 SDK（`.venv` 以 editable 方式安装本仓库），不修改 SDK 源码。

## 真实发布环境怎么用

在发布验收机上把四个替身端口换成（或直接复用）实际/旁路 daemon 地址后运行；若要验收生产配置本身，可把计划端口指向受控的本地替身，或在探针环境中直接设置真实 `AWS_XRAY_DAEMON_ADDRESS` 并配合网络侧抓包/daemon 日志核对。标准发布动作：先只切 `tcp` 采样地址复跑一次，再只切 `udp` 片段地址复跑一次，两次都应得到 `GATE: PASS`。
