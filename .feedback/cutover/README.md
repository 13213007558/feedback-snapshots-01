# T21 换手消费者：会话级投递归属与批量拒绝边界

对应题面 `FB-20261209-SS-T21`：两套 RabbitMQ 消费者连接切换时存在重叠，旧连接迟来的批量失败拒绝若按业务序号或“当前通道”路由，会因为 `delivery_tag` 仅在 channel 内有效、`basic.nack(multiple=True)` 覆盖同一通道的标签区间，而伤到新连接上同序号的健康消息。

本目录是题目要求的可运行交付物：一个与传输无关的会话作用域结算内核、一条完整的双 broker 换手时间线演练，以及不依赖 broker 的探针测试。`pika/` 库本身不需要修改：缺陷在应用层把“业务批次序号”和“通道局部投递序号/会话归属”混为一谈。

## 核心不变量

- 每条 `DeliveryRecord` 在投递时绑定其所属 `ConsumerSession`（即那条 pika channel）；`ack`/`nack` 只通过 `record.channel` 发送，`ConsumerSession._check_owner` 拒绝跨会话结算。
- 业务号 `(batch_no, seq)` 只存在于消息体和 header，绝不作为 `delivery_tag`，也不用于选择通道。
- 一段失败批量用一次 `basic.nack(boundary, multiple=True)` 时，先计算该通道上所有 `tag <= boundary` 的未决集合；只有它恰好等于该段记录时才发 multiple 帧，否则退化为逐标签 `basic.nack(tag, multiple=False)`，保证拒绝范围精确。
- 旧段被 `requeue=True` 拒绝后由旧 broker 重投（带 `redelivered`、新的 channel 局部 tag），第二次处理成功并 ack；新侧同序号健康消息全程只 ack 一次。
- 换手完成后关闭旧消费者连接，引擎用时间线采样测量从发起关闭到旧会话关闭、新会话空闲通道回到健康区间的耗时，门槛 1 秒。

## 文件

- `model.py`：`BatchRef`、`DeliveryRecord`、`JobSpec` 与跨会话结算异常。
- `settlement.py`：`ConsumerSession`，注册投递、归属校验、单条 ack/nack、`reject_segment` 批量边界决策。
- `ledger.py`：SQLite 证据账，记录每次投递/结算/业务完成与事件；完成表以侧限定业务号为主键，重复效果只计一次。
- `workload.py`：确定性负载计划，两侧相同批次/序号，仅旧侧 `fail_batch` 首次尝试失败且为长任务。
- `topology.py`：实验前缀拓扑命名、`LAB_OLD/LAB_NEW` 连接参数、RabbitMQ 管理 API 通道空闲普查。
- `sim.py`：忠实的进程内 broker 模拟器（每通道独立 tag、multiple 区间、requeue 重投与新 tag、关闭归还未 ack），与真实传输共用同一引擎。
- `live.py`：基于 `pika.adapters.asyncio_connection.AsyncioConnection` 的真实传输，每个消费者代次一条独立连接/通道。
- `engine.py`：基线测量 + 重叠换手时间线、失败段聚合、晚到拒绝时序、排空、旧连接回收、采样与报告事实。
- `verify.py`：八条核心验收门，输出 `verification.passed` 与逐条证据。
- `cli.py` / `run_cutover.py`：命令行入口与 JSON 报告。
- `test_session_scoping.py`：7 个离线探针（边界决策、跨会话防护、朴素错误实现的回归对照、真实 `pika.channel.Channel` 帧、完整 sim 时间线、CLI）。
- `run_probes.py`：在最小 venv 下用 `-o addopts=` 运行探针（仓库 pyproject 的 `timeout=300` 需要 pytest-timeout，而 `.feedback/requirements.txt` 不含它，`--strict-config` 会使默认 pytest 退出码 4）。
- `run/`：已保存的自测报告与探针输出。

## 运行

离线探针（主机 `.venv` 已安装 pika 与 pytest）：

```sh
.venv/bin/python .feedback/cutover/run_probes.py
```

离线完整时间线（sim，快速档）：

```sh
.venv/bin/python .feedback/cutover/run_cutover.py --transport sim --fast \
  --experiment t21-selftest --workdir .feedback/cutover/run/selftest \
  --report .feedback/cutover/run/sim-fast-report.json
```

真实双 RabbitMQ（经题目实验室桥接，worker 为 76377 配置了 `rabbitmq` profile、`copies=2`，注入 `LAB_OLD_HOST/PORT` 与 `LAB_NEW_HOST/PORT`）。必须用实验室镜像内的 `python`（Linux 容器，不能用 macOS 的 `.venv`），并使用独立 workdir 避免与历史账本混用：

```sh
python3 .feedback/lab.py --seconds 240 -- \
  python .feedback/cutover/run_cutover.py --transport live \
  --workdir .feedback/cutover/run/live --report .feedback/cutover/run/live-report.json
```

成功时控制台打印八条 `[PASS]` 与 `DRILL RESULT: PASS`，报告写入 `run/live-report.json`，账本与事件在 `run/live/ledger.db`、`run/live/events.jsonl`。报告关键字段：`facts.old_retry_keys` 恰好等于注入失败段、`facts.new_nacked_keys/new_retry_keys` 为空、两侧完成数各等于任务总数、`timeline.old_segment_nack_at > timeline.new_fail_batch_last_ack_at`（旧拒绝确实晚于新侧同序号健康完成）、`idle.recovery_seconds <= 1.0`。

## 已记录的自测结果

- `run/pytest-probes.txt`：7 passed。
- `run/sim-fast-report.json`：fast 档 4×6，旧侧失败批 tags 13-18 由旧通道一次 multiple nack（boundary 18）精确拒绝并重试成功；新通道 nack=0。
- `run/sim-full-report.json`：完整档 6×8，旧侧失败批为 batch 4（keys 4-1..4-8），旧段 nack 时刻 0.951s 晚于新侧同批最后 ack 0.710s；两侧各 48 个唯一完成；空闲恢复 0.006s。
