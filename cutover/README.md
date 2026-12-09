# T07 — 双 RabbitMQ 同名拓扑的稳健恢复切流

本题（`SS-261208-T07`）的可复现实验基于工作树内的 `aio_pika`，以及批处理实验室
提供的两套真实 RabbitMQ 4（`LAB_OLD_HOST:5672` / `LAB_NEW_HOST:5672`，管理 API
`:15672`，`lab/lab`）。两个 peer 容器分别承担切流服务（`LAB_PEER=0`）与独立发布器
（`LAB_PEER=1`）。

## 根因

`RobustQueue.restore()` / `RobustExchange.restore()` 会在重连后无条件重新声明
`_bindings` 中保存的所有绑定。一次切流把绑定迁到新 broker 并对旧对象调用
`unbind()` 后，旧连接若在几秒后自动恢复，仍会把已退役的绑定重新声明出来，导致
同一批任务被两个 broker 同时进件。

修复：解绑时先把该绑定记入退役集合（`_retired_bindings`），并在通道级按实体名
共享（`_retired_queue_bindings` / `_retired_exchange_bindings`），使同名对象也不会
恢复它；`restore()` 与消费者探测 `_probe()` 都跳过退役绑定。显式 `bind()` 重新
声明时清除退役标记，保证回切可用。退役记录在 broker RPC 之前写入，因此旧端在
解绑瞬间掉线、调用失败时，迟到的自动恢复同样不会复活绑定。

## 运行

```sh
# 库级回归（单 broker，验证退役绑定不被 restore 复活）
python3 .feedback/lab.py -- python -m cutover.verify_library

# 双 broker 切流 + 回切（60s：12s 稳态、8s 新端权威、随后回切）
python3 .feedback/lab.py --peers 2 --seconds 220 -- python -m cutover.experiment
# 或 ./cutover/run_lab.sh
```

离线逻辑自检（无需 broker）：

```sh
.venv/bin/python -m cutover.selftest
```

## 判据（`cutover/service.py:build_verdict`）

- 两端 broker 实际列出同名队列 `files.import` 与同名交换机 `files.tasks`；
- 回切后旧端只保留当前权威路由 `files.new`，无退役路由残留；
- 新端只保留当前权威路由；
- 发布器发出的每个 `message_id` 在两端消费记录中恰好出现一次终态；
- 两端 `messages_unacknowledged` 收尾归零；
- 业务提交零失败（`sent_confirmed == sent`）；
- 切流额外积压（两端 `messages_ready`）在 2 秒内归零；
- 收尾后两端无残留消费者。

产物写入 `cutover-out/<LAB_EXPERIMENT>/`：`cutover/verdict.json`、`events.jsonl`、
`topology.json`、`broker-metrics.jsonl`，以及 `pressure/send-log.jsonl`、
`pressure/summary.json`。
