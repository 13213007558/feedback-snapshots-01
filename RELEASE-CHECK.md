# 发布验收：X-Ray 采样请求与追踪片段的实际去向

本次发布前验收使用可重复的地址/角色检查套件，验证 `aws-xray-sdk-python` 的两条独立通路：

- 采样请求（`GetSamplingRules` / `GetSamplingTargets`）走 `AWS_XRAY_DAEMON_ADDRESS` 的 `tcp:` 角色（daemon TCP/HTTP 代理）。
- 追踪片段走 `udp:` 角色（UDP JSON 数据报）。
- 三个阶段依次只改一端：旧配置基线 → 只改采样端（片段端保留获准地址）→ 只改片段端（采样端保留新地址）。

## 运行

在仓库根目录执行（`run.sh` 自动选用 `.venv/bin/python` 并自行定位套件目录）：

```sh
./release-checks/run.sh                  # auto：允许绑定时用真实 TCP+UDP 替身，否则自动降级缝记录
./release-checks/run.sh --mode socket   # 强制真实 TCP/UDP 替身（发布机推荐）
./release-checks/run.sh --mode seam     # 强制传输缝记录（沙箱/无绑定权限时）
```

退出码 `0` 即 `GATE: PASS`（27 项断言）。套件说明、地址计划与角色表见 `release-checks/README.md`。

## 两份交接路径证据

- `release-checks/evidence/path-evidence-01-old-sampler.md`（同目录 `.json`）—— 旧采样器已经实际使用的地址：采样 `http://127.0.0.1:29100/GetSamplingRules`、片段 `udp://127.0.0.1:29101`，附替身记录、SDK 自报解析与代码依据。
- `release-checks/evidence/path-evidence-02-next-request.md`（同目录 `.json`）—— 最终配置下一次新请求的选择：采样 `http://127.0.0.1:29200/GetSamplingRules`、片段 `udp://127.0.0.1:29201`，附角色核对表、单端变更不变量与全矩阵。
- `release-checks/evidence/run-report.json` 与 `release-checks/evidence/raw/` —— 完整报告和每阶段原始记录。

## 本次运行的采集方式说明

本任务会话的 Seatbelt 沙箱禁止本地 socket 绑定/连接/发送（EPERM），因此随附证据由 `seam` 传输缝模式产生：真实 SDK 代码、真实 botocore 序列化与真实片段序列化全部执行，仅在 socket 边界记录目的地并以内存采样规则应答；证据中已逐文件标注 `capture_mode: in-process-seams`。在普通发布 shell（或开启 `sandbox.network.allowLocalBinding`）运行同一命令即生成 `socket-doubles` 模式的真实替身证据，断言与证据结构完全一致。

敏感配置（地址之外的凭证/密钥等）只通过运行进程环境注入，不写入本仓库或证据文件；证据对头信息做脱敏。
