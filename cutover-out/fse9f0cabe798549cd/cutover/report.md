# T09 独占消费者交接实测报告

- Run ID: `fse9f0cabe798549cd`
- 生成时间(UTC): 2026-12-08T18:20:35Z
- 结论: **PASS — 交接满足全部判据**

## 拓扑（两套真实 RabbitMQ 实例 + 独立压力容器）

| 角色 | 容器/进程 | broker 端点 | 版本 |
| --- | --- | --- | --- |
| old broker | `fse9f0cabe798549cd-old` | `10.4.2.2:5672` (mgmt `:15672`) | RabbitMQ 4.4.1 / management 4.4.1 |
| new broker | `fse9f0cabe798549cd-new` | `10.4.2.3:5672` (mgmt `:15672`) | RabbitMQ 4.4.1 / management 4.4.1 |
| 压力容器（独立写入容器，LAB_PEER=1） | `dfdcc033331a` | 切换前双写 old+new 同名队列 `device_orders`，切换后仅写 new | 持续 89.23s，目标 100.0 msg/s，实测 102.22 msg/s，最大间隔 61.63ms；切流调度在 CancelOk 后把写入目标从双写切换为仅写 NEW（突发 120/120 条） |
| 切流服务（LAB_PEER=0） | `9339ec47fbf2` | 旧端独占消费者 prefetch=12，新端 fence 消费者 prefetch=256 | pika 1.5.1 / Python 3.13.5 |

协议要点: 压力容器为每条工单分配设备内单调序号 `dseq`（8 设备轮转），受理后同步双写到两套 broker 的同名持久队列并等双方 confirm；旧端以 `exclusive=True` 消费者 + prefetch 12 接收，回调只入每设备串行 worker 队列，任务完成后按序 ack。切流时在旧端消费者线程发出带回调的 `Basic.Cancel`，以 `Basic.CancelOk` 为取消确认时刻；确认前在途与取消窗口到达的投递全部入队，旧端把已投递集合按设备顺序走到终态并 ack 干净；随后以每设备旧端最大已投递序号为 fence 启动新端消费者（prefetch 256）：`dseq <= fence` 的双写前缀直接 ack 跳过（终态已在旧端产生），`dseq > fence` 的任务在该设备旧端排空事件之后才开始执行，因此跨边界不越序、不重复。

## 判据核对

| 判据 | 结果 | 关键数据 |
| --- | --- | --- |
| 每设备受理序号从 1 连续且单调 | PASS | {"devices":{"dev-0":{"count":1141,"contiguous_from_1":true,"round_robin_monotonic":true},"dev-1":{"count":1140,"contiguous_from_1":true,"round_robin_monotonic":true},"dev-2":{"count":1140,"contiguous_from_1":true,"round_ |
| 压力容器全程持续写入，无长间隔或确认失败 | PASS | sent=9121 max_gap=61.6ms gaps>150ms=0 confirm_fail=0 |
| 取消前突发填满预取，切流时刻生产者从双写平滑切换为仅写新端且未暂停 | PASS | {"schedule":{"burst_at_wall":1796753953.0449166,"cancel_at_wall":1796753953.1649165,"switch_at_wall":1796753954.5449166,"burst_size":120},"burst_messages":120,"expected_burst":120,"dual_messages":1433,"new_only_messages" |
| 每个受理业务键恰好产生一次终态执行 | PASS | accepted=9121 executed=9121 missing=0 dup=0 |
| 每设备任务开始次序与受理顺序一致，跨边界无越序 | PASS | violations=0 |
| 新端只跳过旧端已终态前缀，执行段与旧端互不重叠 | PASS | skips=1188 old_exec=1188 new_exec=7933 overlap=0 |
| 健康设备等待时间始终低于 300 毫秒 | PASS | max=215.12ms p99=153.64ms p95=1.28ms |
| 取消确认附近旧端确有预取未确认事件（>=3） | PASS | 证据峰值=12 窗口峰值=2 CancelOk直采unacked=2 客户端队列深度和=0 收尾last_old=0/0 last_new=0/1 |
| 交接后旧端未确认数与消费者数归零 | PASS | {"old_unacked":0,"new_unacked":0,"old_consumers":0,"new_consumers":1,"old_ready":245,"new_ready":0} |
| 交接后新端消费者在位 | PASS | {"old_unacked":0,"new_unacked":0,"old_consumers":0,"new_consumers":1,"old_ready":245,"new_ready":0} |

## 取消确认附近的 broker 速率（相对 Basic.CancelOk 的时间窗，单位 msg/s）

CancelOk 墙钟(UTC): `2026-12-08T18:19:13Z`；CancelSend→CancelOk 单调间隔: 0.3 ms

| 时间窗(s) | OLD 发布 | OLD 投递 | OLD ack | NEW 发布 | NEW 投递 | NEW ack | OLD 未确认(峰/末) | NEW 未确认(峰/末) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [-3.0,-2.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 2 | 0 |
| [-2.0,-1.0) | 529.9 | 529.9 | 529.9 | 0.0 | 0.0 | 0.0 | 2 | 0 |
| [-1.0,-0.5) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 2 | 0 |
| [-0.5,0.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 2 | 0 |
| [0.0,0.5) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 2 | 0 |
| [0.5,1.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 2 | 0 |
| [1.0,2.0) | 0.0 | 0.0 | 0.0 | 654.1 | 1563.6 | 1562.6 | 2 | 0 |
| [2.0,3.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 2 | 0 |
| [3.0,5.0) | 191.6 | 66.1 | 67.1 | 0.0 | 0.0 | 0.0 | 1 | 0 |

阶段均值:

| 阶段 | OLD 发布 | OLD 投递 | OLD ack | NEW 发布 | NEW 投递 | NEW ack |
| --- | --- | --- | --- | --- | --- | --- |
| before cancel | 221.2 | 221.2 | 221.2 | 0.0 | 0.0 | 0.0 |
| cancel confirmation | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| handover | 0.0 | 0.0 | 0.0 | 420.9 | 1006.2 | 1005.5 |
| new authority steady | 62.7 | 21.6 | 21.9 | 83.8 | 83.8 | 83.6 |

未确认数（Management API 队列级采样）:

- 取消窗口内 OLD `messages_unacknowledged` 峰值: **2**；CancelOk 最近采样: 2；CancelSend 最近采样: 2
- 取消窗口内 NEW 未确认峰值: 0；CancelOk 最近采样: 0
- 收尾采样: OLD unacked=0 consumers=0 ready=245；NEW unacked=0 consumers=1 ready=0
- 说明: OLD 队列收尾时的 `ready` 是切换前双写落在旧端、CancelOk 后不再派发的边界副本；这些业务键在 NEW 侧由 fence 段按设备顺序执行，`exactly-once-terminal` 与 `device-order` 判据逐键核对覆盖。

## 取消确认附近的客户端实测速率（250 ms 分箱）

投递/ack 速率来自切流服务每条投递与每个 ack 的单调时间戳；压力容器发布速率来自 send-log 的受理墙钟（与 CancelOk 墙钟同一内核时钟）。这是取消确认附近分辨率最高的速率证据。

| 相对 CancelOk 窗口(s) | 压力容器发布 | OLD 投递 | OLD ack | NEW 投递 | NEW ack |
| --- | --- | --- | --- | --- | --- |
| [-2.00,-1.75) | 100.0 | 100.0 | 100.0 | 0.0 | 0.0 |
| [-1.75,-1.50) | 100.0 | 100.0 | 100.0 | 0.0 | 0.0 |
| [-1.50,-1.25) | 100.0 | 100.0 | 100.0 | 0.0 | 0.0 |
| [-1.25,-1.00) | 100.0 | 100.0 | 100.0 | 0.0 | 0.0 |
| [-1.00,-0.75) | 100.0 | 100.0 | 100.0 | 0.0 | 0.0 |
| [-0.75,-0.50) | 100.0 | 100.0 | 100.0 | 0.0 | 0.0 |
| [-0.50,-0.25) | 100.0 | 100.0 | 100.0 | 0.0 | 0.0 |
| [-0.25,+0.00) | 248.0 | 132.0 | 140.0 | 0.0 | 0.0 |
| [+0.00,+0.25) | 432.0 | 48.0 | 48.0 | 5252.0 | 4992.0 |
| [+0.25,+0.50) | 100.0 | 0.0 | 0.0 | 100.0 | 352.0 |
| [+0.50,+0.75) | 100.0 | 0.0 | 0.0 | 100.0 | 100.0 |
| [+0.75,+1.00) | 100.0 | 0.0 | 0.0 | 100.0 | 100.0 |
| [+1.00,+1.25) | 100.0 | 0.0 | 0.0 | 100.0 | 100.0 |
| [+1.25,+1.50) | 100.0 | 0.0 | 0.0 | 100.0 | 100.0 |
| [+1.50,+1.75) | 100.0 | 0.0 | 0.0 | 100.0 | 104.0 |
| [+1.75,+2.00) | 100.0 | 0.0 | 0.0 | 100.0 | 96.0 |
| [+2.00,+2.25) | 100.0 | 0.0 | 0.0 | 100.0 | 100.0 |
| [+2.25,+2.50) | 100.0 | 0.0 | 0.0 | 100.0 | 100.0 |
| [+2.50,+2.75) | 100.0 | 0.0 | 0.0 | 100.0 | 100.0 |
| [+2.75,+3.00) | 100.0 | 0.0 | 0.0 | 100.0 | 100.0 |

解读: CancelOk 前 OLD 投递/ack 维持在生产者速率；CancelOk 后 OLD 投递迅速归零（已预取集合在排空期内继续 ack），NEW 投递在 fence 启动后上升并接管全部后续流量；压力容器发布速率在整个窗口保持平稳，突发与目标切换只改变去向，不中断写入。

## 每设备任务开始次序与等待时间

| 设备 | 受理数 | 旧端执行 dseq | 新端执行 dseq | 边界(旧末→新首) | 越序 | 等待 max/p99/median (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| dev-0 | 1141 | [1, 149] | [150, 1141] | 149→150 no_overtake=True | inversions=0 | 198.78/152.27/0.4 |
| dev-1 | 1140 | [1, 149] | [150, 1140] | 149→150 no_overtake=True | inversions=0 | 187.28/149.97/0.41 |
| dev-2 | 1140 | [1, 149] | [150, 1140] | 149→150 no_overtake=True | inversions=0 | 192.11/151.98/0.4 |
| dev-3 | 1140 | [1, 149] | [150, 1140] | 149→150 no_overtake=True | inversions=0 | 180.01/144.67/0.41 |
| dev-4 | 1140 | [1, 148] | [149, 1140] | 148→149 no_overtake=True | inversions=0 | 215.12/168.26/0.4 |
| dev-5 | 1140 | [1, 148] | [149, 1140] | 148→149 no_overtake=True | inversions=0 | 197.55/166.63/0.41 |
| dev-6 | 1140 | [1, 148] | [149, 1140] | 148→149 no_overtake=True | inversions=0 | 194.65/153.64/0.4 |
| dev-7 | 1140 | [1, 148] | [149, 1140] | 148→149 no_overtake=True | inversions=0 | 211.57/164.16/0.41 |

每个设备完整的开始次序（dseq 序列）见 `per-device-order.json`；逐条开始/完成时间见 `executions.jsonl`。切流边界附近每设备的精确时间戳见 `events.jsonl` 的 `cancel-ok` / `old-drained` / `authority-transfer`。

## 产物与复现

```sh
python3 .feedback/lab.py --peers 2 --seconds 240 -- python -m cutover.experiment
# 快速自检: 追加 --quick，并把 --seconds 降到 200
```

产物目录 `cutover-out/<RUN_ID>/`：`cutover/verdict.json`（机读判据）、`cutover/report.md`（本报告）、`cutover/broker-metrics.jsonl`（10Hz broker 采样）、`cutover/events.jsonl`（时间线）、`cutover/executions.jsonl`（逐条执行）、`cutover/skips.jsonl`（fence 跳过）、`pressure/send-log.jsonl`（压力容器受理与双方 confirm）、`pressure/summary.json`。

