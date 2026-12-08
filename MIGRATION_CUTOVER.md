# T01 跨域 JetStream 在线迁移 / 退回对账 — 交付说明

完整设计、判据映射与证据见 [`cutover/README.md`](cutover/README.md)。
实现位于 `cutover/`（纯增量包，使用本仓库 `nats/src` 的 legacy JetStream 客户端，
不改动库源码）。

## 一键验收（宿主机仓库根目录，经 `.feedback/lab.py` 进入同款 Linux 双 broker 夹具）

```sh
# 题面形态：3 个独立写入容器（peer 0..2），peer0 内嵌切换控制器
python3 .feedback/lab.py --peers 3 --seconds 220 -- python -m cutover.lab_entry

# 或：3 写入容器 + 1 个独立控制器容器（--peers 4）
python3 .feedback/lab.py --peers 4 --seconds 220 -- python -m cutover.lab_entry

# 或：单容器全流程（3 个独立 writer 协程 + 控制器）
python3 .feedback/lab.py --seconds 220 -- python -m cutover.cli scenario
```

每次调用创建全新的 `old`/`new` 两个真实 JetStream 域（new 经 leafnode 镜像 old），
必须在同一次调用内完成。成功标志：控制台出现
`T01 CUTOVER VERDICT ... ok=True` 与 7 行 `[PASS]`，`lab.py` 退出码 0；
机器裁决在 `.cutover-run/<LAB_EXPERIMENT>/controller/verdict.json`。

## 已验证判据（2026-12-08 真实夹具，四次运行均 ok=True）

- 三个持续写入方全程零失败：如 4416 个已回执业务事件，`planned=acked`、`failed=0`。
- 切换点注入“回执丢失后重送”：单次运行观测到 6 个事件的重试跨越 old/new 两侧，
  全部按业务事件号 `X-Event-Id` 幂等收敛。
- 镜像落后时间恢复到 ≤300ms（实测 0.0ms，连续两次采样）后才放行迁移完成。
- 切换到 new 与退回 old 后，均以业务事件号核对两个真实 broker 并修复缺失：
  所有已回执事件最终都能在当前权威流找到，权威流内无重复业务号。
- 镜像旧序号与新域权威流重新分配的相同序号各保留各的事件：单次运行识别出
  1603~2671 个“同序号、不同业务事件号”碰撞且双方消息均真实存在。

证据归档：`cutover/evidence/`（各次运行的 `verdict.json`、对账/碰撞/滞后报告与控制台日志）。

## 离线检查

```sh
.venv/bin/python -m pytest cutover/tests -q   # 9 passed
ruff check cutover && ruff format --check cutover
```
