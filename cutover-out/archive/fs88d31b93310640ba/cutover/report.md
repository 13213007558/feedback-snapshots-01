# T09 独占消费者交接实测报告

- Run ID: `fs88d31b93310640ba`
- 生成时间(UTC): 2026-12-08T16:58:38Z
- 结论: **FAIL — 存在未通过判据**

## 拓扑（两套真实 RabbitMQ 实例 + 独立压力容器）

| 角色 | 容器/进程 | broker 端点 | 版本 |
| --- | --- | --- | --- |
| old broker | `fs88d31b93310640ba-old` | `10.4.1.2:5672` (mgmt `:15672`) | RabbitMQ 4.4.1 / management 4.4.1 |
| new broker | `fs88d31b93310640ba-new` | `10.4.1.3:5672` (mgmt `:15672`) | RabbitMQ 4.4.1 / management 4.4.1 |
| 压力容器（独立写入容器，LAB_PEER=1） | `038720e81be3` | 双写 old+new 同名队列 `device_orders` | 持续 46.34s @ 目标 120.0 msg/s |
| 切流服务（LAB_PEER=0） | `264728cf61d8` | 旧端独占消费者 prefetch=6，新端 fence 消费者 prefetch=128 | pika 1.5.1 / Python 3.13.5 |

协议要点: 压力容器为每条工单分配设备内单调序号 `dseq`（8 设备轮转），受理后同步双写到两套 broker 的同名持久队列并等双方 confirm；旧端以 `exclusive=True` 消费者 + prefetch 8 接收，回调只入每设备串行 worker 队列，任务完成后按序 ack。切流时在旧端消费者线程发出带回调的 `Basic.Cancel`，以 `Basic.CancelOk` 为取消确认时刻；确认前在途与取消窗口到达的投递全部入队，旧端把已投递集合按设备顺序走到终态并 ack 干净；随后以每设备旧端最大已投递序号为 fence 启动新端消费者：`dseq <= fence` 的双写前缀直接 ack 跳过（终态已在旧端产生），`dseq > fence` 的任务在该设备旧端排空事件之后才开始执行，因此跨边界不越序、不重复。

## 判据核对

| 判据 | 结果 | 关键数据 |
| --- | --- | --- |
| 每设备受理序号从 1 连续且单调 | PASS | {"devices":{"dev-0":{"count":5,"contiguous_from_1":true,"round_robin_monotonic":true},"dev-1":{"count":5,"contiguous_from_1":true,"round_robin_monotonic":true},"dev-2":{"count":5,"contiguous_from_1":true,"round_robin_mon |
| 压力容器全程持续写入，无长间隔或确认失败 | FAIL | sent=37 max_gap=1247.9ms gaps>150ms=36 confirm_fail=37 |
| 每个受理业务键恰好产生一次终态执行 | FAIL | accepted=37 executed=0 missing=37 dup=0 |
| 每设备任务开始次序与受理顺序一致，跨边界无越序 | PASS | violations=0 |
| 新端只跳过旧端已终态前缀，执行段与旧端互不重叠 | FAIL | skips=6 old_exec=0 new_exec=0 overlap=0 |
| 健康设备等待时间始终低于 300 毫秒 | FAIL | max=Nonems p99=Nonems p95=Nonems |
| 取消确认附近旧端确有预取未确认事件（>=3） | PASS | {"window_s":[-0.501,1.0],"old_unacked_peak_window":6,"new_unacked_peak_window":0,"old_unacked_at_cancel_ok":6,"new_unacked_at_cancel_ok":0,"old_unacked_at_cancel_send":6,"old_ready_at_cancel_ok":5,"new_ready_at_cancel_ok":0,"old_consumer_count_at_cancel_ok":0,"new_consumer_count_at_cancel_ok":0,"last_sample":{"old_unacked":6,"new_unacked":94,"old_consumers":0,"new_consumers":0,"old_ready":96,"new_ready":0}} |
| 交接后旧端未确认数与消费者数归零 | FAIL | {"old_unacked":6,"new_unacked":94,"old_consumers":0,"new_consumers":0,"old_ready":96,"new_ready":0} |
| 交接后新端消费者在位 | FAIL | {"old_unacked":6,"new_unacked":94,"old_consumers":0,"new_consumers":0,"old_ready":96,"new_ready":0} |
| 切流服务运行无异常 | FAIL | "see events.jsonl cutover-fatal" |

## 取消确认附近的 broker 速率（相对 Basic.CancelOk 的时间窗，单位 msg/s）

CancelOk 墙钟(UTC): `2026-12-08T16:57:58Z`；CancelSend→CancelOk 单调间隔: 0.5 ms

| 时间窗(s) | OLD 发布 | OLD 投递 | OLD ack | NEW 发布 | NEW 投递 | NEW ack | OLD 未确认(峰/末) | NEW 未确认(峰/末) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [-3.0,-2.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - | - |
| [-2.0,-1.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - | - |
| [-1.0,-0.5) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - | - |
| [-0.5,0.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - | - |
| [0.0,0.5) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - | - |
| [0.5,1.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - | - |
| [1.0,2.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - | - |
| [2.0,3.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - | - |
| [3.0,5.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | - | - |

阶段均值:

| 阶段 | OLD 发布 | OLD 投递 | OLD ack | NEW 发布 | NEW 投递 | NEW ack |
| --- | --- | --- | --- | --- | --- | --- |
| before cancel | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| cancel confirmation | 16.6 | 4.1 | 0.0 | 0.0 | 0.0 | 0.0 |
| handover | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| new authority steady | 2.0 | 0.0 | 0.0 | 4.0 | 5.3 | 1.0 |

未确认数（Management API 队列级采样）:

- 取消窗口内 OLD `messages_unacknowledged` 峰值: **6**；CancelOk 最近采样: 6；CancelSend 最近采样: 6
- 取消窗口内 NEW 未确认峰值: 0；CancelOk 最近采样: 0
- 收尾采样: OLD unacked=6 consumers=0 ready=96；NEW unacked=94 consumers=0 ready=0

## 每设备任务开始次序与等待时间

| 设备 | 受理数 | 旧端执行 dseq | 新端执行 dseq | 边界(旧末→新首) | 越序 | 等待 max/p99/median (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| dev-0 | 0 | None | None | 全部旧端 | inversions=0 | None/None/None |
| dev-1 | 0 | None | None | 全部旧端 | inversions=0 | None/None/None |
| dev-2 | 0 | None | None | 全部旧端 | inversions=0 | None/None/None |
| dev-3 | 0 | None | None | 全部旧端 | inversions=0 | None/None/None |
| dev-4 | 0 | None | None | 全部旧端 | inversions=0 | None/None/None |
| dev-5 | 0 | None | None | 全部旧端 | inversions=0 | None/None/None |
| dev-6 | 0 | None | None | 全部旧端 | inversions=0 | None/None/None |
| dev-7 | 0 | None | None | 全部旧端 | inversions=0 | None/None/None |

每个设备完整的开始次序（dseq 序列）见 `per-device-order.json`；逐条开始/完成时间见 `executions.jsonl`。切流边界附近每设备的精确时间戳见 `events.jsonl` 的 `cancel-ok` / `old-drained` / `authority-transfer`。

## 产物与复现

```sh
python3 .feedback/lab.py --peers 2 --seconds 240 -- python cutover/experiment.py
```

产物目录 `cutover-out/<RUN_ID>/`：`cutover/verdict.json`（机读判据）、`cutover/report.md`（本报告）、`cutover/broker-metrics.jsonl`（10Hz broker 采样）、`cutover/events.jsonl`（时间线）、`cutover/executions.jsonl`（逐条执行）、`cutover/skips.jsonl`（fence 跳过）、`pressure/send-log.jsonl`（压力容器受理与双方 confirm）、`pressure/summary.json`。

