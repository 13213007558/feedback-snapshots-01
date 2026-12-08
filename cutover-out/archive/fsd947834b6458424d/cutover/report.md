# T09 独占消费者交接实测报告

- Run ID: `fsd947834b6458424d`
- 生成时间(UTC): 2026-12-08T17:09:10Z
- 结论: **FAIL — 存在未通过判据**

## 拓扑（两套真实 RabbitMQ 实例 + 独立压力容器）

| 角色 | 容器/进程 | broker 端点 | 版本 |
| --- | --- | --- | --- |
| old broker | `fsd947834b6458424d-old` | `10.4.1.2:5672` (mgmt `:15672`) | RabbitMQ 4.4.1 / management 4.4.1 |
| new broker | `fsd947834b6458424d-new` | `10.4.1.3:5672` (mgmt `:15672`) | RabbitMQ 4.4.1 / management 4.4.1 |
| 压力容器（独立写入容器，LAB_PEER=1） | `e32fd922b104` | 双写 old+new 同名队列 `device_orders` | 持续 45.01s @ 目标 120.0 msg/s |
| 切流服务（LAB_PEER=0） | `4dff4ddc2917` | 旧端独占消费者 prefetch=6，新端 fence 消费者 prefetch=128 | pika 1.5.1 / Python 3.13.5 |

协议要点: 压力容器为每条工单分配设备内单调序号 `dseq`（8 设备轮转），受理后同步双写到两套 broker 的同名持久队列并等双方 confirm；旧端以 `exclusive=True` 消费者 + prefetch 6 接收，回调只入每设备串行 worker 队列，任务完成后按序 ack。切流时在旧端消费者线程发出带回调的 `Basic.Cancel`，以 `Basic.CancelOk` 为取消确认时刻；确认前在途与取消窗口到达的投递全部入队，旧端把已投递集合按设备顺序走到终态并 ack 干净；随后以每设备旧端最大已投递序号为 fence 启动新端消费者（prefetch 128）：`dseq <= fence` 的双写前缀直接 ack 跳过（终态已在旧端产生），`dseq > fence` 的任务在该设备旧端排空事件之后才开始执行，因此跨边界不越序、不重复。

## 判据核对

| 判据 | 结果 | 关键数据 |
| --- | --- | --- |
| 每设备受理序号从 1 连续且单调 | PASS | {"devices":{"dev-0":{"count":676,"contiguous_from_1":true,"round_robin_monotonic":true},"dev-1":{"count":675,"contiguous_from_1":true,"round_robin_monotonic":true},"dev-2":{"count":675,"contiguous_from_1":true,"round_rob |
| 压力容器全程持续写入，无长间隔或确认失败 | PASS | sent=5401 max_gap=11.9ms gaps>150ms=0 confirm_fail=0 |
| 每个受理业务键恰好产生一次终态执行 | PASS | accepted=5401 executed=5401 missing=0 dup=0 |
| 每设备任务开始次序与受理顺序一致，跨边界无越序 | PASS | violations=0 |
| 新端只跳过旧端已终态前缀，执行段与旧端互不重叠 | PASS | skips=811 old_exec=811 new_exec=4590 overlap=0 |
| 健康设备等待时间始终低于 300 毫秒 | PASS | max=44.22ms p99=3.45ms p95=1.71ms |
| 取消确认附近旧端确有预取未确认事件（>=3） | FAIL | old_peak=1 old_at_ok=0 last_old(unacked/cons/ready)=0/0/3992 last_new(unacked/cons/ready)=2/0/0 |
| 交接后旧端未确认数与消费者数归零 | PASS | {"old_unacked":0,"new_unacked":2,"old_consumers":0,"new_consumers":0,"old_ready":3992,"new_ready":0} |
| 交接后新端消费者在位 | FAIL | {"old_unacked":0,"new_unacked":2,"old_consumers":0,"new_consumers":0,"old_ready":3992,"new_ready":0} |

## 取消确认附近的 broker 速率（相对 Basic.CancelOk 的时间窗，单位 msg/s）

CancelOk 墙钟(UTC): `2026-12-08T17:08:30Z`；CancelSend→CancelOk 单调间隔: 0.4 ms

| 时间窗(s) | OLD 发布 | OLD 投递 | OLD ack | NEW 发布 | NEW 投递 | NEW ack | OLD 未确认(峰/末) | NEW 未确认(峰/末) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [-3.0,-2.0) | 0.0 | 0.0 | 0.0 | 573.6 | 0.0 | 0.0 | 0 | 0 |
| [-2.0,-1.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0 | 0 |
| [-1.0,-0.5) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0 | 0 |
| [-0.5,0.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0 | 0 |
| [0.0,0.5) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0 | 0 |
| [0.5,1.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1 | 0 |
| [1.0,2.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1 | 0 |
| [2.0,3.0) | 0.0 | 0.0 | 0.0 | 647.5 | 1227.1 | 1224.9 | 1 | 0 |
| [3.0,5.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 1 | 0 |

阶段均值:

| 阶段 | OLD 发布 | OLD 投递 | OLD ack | NEW 发布 | NEW 投递 | NEW ack |
| --- | --- | --- | --- | --- | --- | --- |
| before cancel | 0.0 | 0.0 | 0.0 | 246.1 | 0.0 | 0.0 |
| cancel confirmation | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| handover | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| new authority steady | 101.7 | 0.0 | 0.0 | 203.3 | 294.4 | 294.0 |

未确认数（Management API 队列级采样）:

- 取消窗口内 OLD `messages_unacknowledged` 峰值: **1**；CancelOk 最近采样: 0；CancelSend 最近采样: 0
- 取消窗口内 NEW 未确认峰值: 0；CancelOk 最近采样: 0
- 收尾采样: OLD unacked=0 consumers=0 ready=3992；NEW unacked=2 consumers=0 ready=0

## 每设备任务开始次序与等待时间

| 设备 | 受理数 | 旧端执行 dseq | 新端执行 dseq | 边界(旧末→新首) | 越序 | 等待 max/p99/median (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| dev-0 | 676 | [1, 102] | [103, 676] | 102→103 no_overtake=True | inversions=0 | 4.01/3.23/0.9 |
| dev-1 | 675 | [1, 102] | [103, 675] | 102→103 no_overtake=True | inversions=0 | 5.04/3.61/0.91 |
| dev-2 | 675 | [1, 102] | [103, 675] | 102→103 no_overtake=True | inversions=0 | 5.72/3.16/0.9 |
| dev-3 | 675 | [1, 101] | [102, 675] | 101→102 no_overtake=True | inversions=0 | 44.22/2.88/0.91 |
| dev-4 | 675 | [1, 101] | [102, 675] | 101→102 no_overtake=True | inversions=0 | 35.95/3.57/0.91 |
| dev-5 | 675 | [1, 101] | [102, 675] | 101→102 no_overtake=True | inversions=0 | 27.7/2.95/0.9 |
| dev-6 | 675 | [1, 101] | [102, 675] | 101→102 no_overtake=True | inversions=0 | 19.23/3.19/0.91 |
| dev-7 | 675 | [1, 101] | [102, 675] | 101→102 no_overtake=True | inversions=0 | 10.99/3.59/0.91 |

每个设备完整的开始次序（dseq 序列）见 `per-device-order.json`；逐条开始/完成时间见 `executions.jsonl`。切流边界附近每设备的精确时间戳见 `events.jsonl` 的 `cancel-ok` / `old-drained` / `authority-transfer`。

## 产物与复现

```sh
python3 .feedback/lab.py --peers 2 --seconds 240 -- python -m cutover.experiment
# 快速自检: 追加 --quick，并把 --seconds 降到 200
```

产物目录 `cutover-out/<RUN_ID>/`：`cutover/verdict.json`（机读判据）、`cutover/report.md`（本报告）、`cutover/broker-metrics.jsonl`（10Hz broker 采样）、`cutover/events.jsonl`（时间线）、`cutover/executions.jsonl`（逐条执行）、`cutover/skips.jsonl`（fence 跳过）、`pressure/send-log.jsonl`（压力容器受理与双方 confirm）、`pressure/summary.json`。

