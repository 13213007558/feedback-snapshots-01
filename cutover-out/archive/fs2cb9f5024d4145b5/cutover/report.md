# T09 独占消费者交接实测报告

- Run ID: `fs2cb9f5024d4145b5`
- 生成时间(UTC): 2026-12-08T17:45:24Z
- 结论: **FAIL — 存在未通过判据**

## 拓扑（两套真实 RabbitMQ 实例 + 独立压力容器）

| 角色 | 容器/进程 | broker 端点 | 版本 |
| --- | --- | --- | --- |
| old broker | `fs2cb9f5024d4145b5-old` | `10.4.1.2:5672` (mgmt `:15672`) | RabbitMQ 4.4.1 / management 4.4.1 |
| new broker | `fs2cb9f5024d4145b5-new` | `10.4.1.3:5672` (mgmt `:15672`) | RabbitMQ 4.4.1 / management 4.4.1 |
| 压力容器（独立写入容器，LAB_PEER=1） | `ab39c03b6918` | 切换前双写 old+new 同名队列 `device_orders`，切换后仅写 new | 持续 45.0s，目标 120.0 msg/s，实测 121.26 msg/s，最大间隔 11.88ms；切流调度在 CancelOk 后把写入目标从双写切换为仅写 NEW（突发 56/56 条） |
| 切流服务（LAB_PEER=0） | `907d8a80da45` | 旧端独占消费者 prefetch=6，新端 fence 消费者 prefetch=128 | pika 1.5.1 / Python 3.13.5 |

协议要点: 压力容器为每条工单分配设备内单调序号 `dseq`（8 设备轮转），受理后同步双写到两套 broker 的同名持久队列并等双方 confirm；旧端以 `exclusive=True` 消费者 + prefetch 6 接收，回调只入每设备串行 worker 队列，任务完成后按序 ack。切流时在旧端消费者线程发出带回调的 `Basic.Cancel`，以 `Basic.CancelOk` 为取消确认时刻；确认前在途与取消窗口到达的投递全部入队，旧端把已投递集合按设备顺序走到终态并 ack 干净；随后以每设备旧端最大已投递序号为 fence 启动新端消费者（prefetch 128）：`dseq <= fence` 的双写前缀直接 ack 跳过（终态已在旧端产生），`dseq > fence` 的任务在该设备旧端排空事件之后才开始执行，因此跨边界不越序、不重复。

## 判据核对

| 判据 | 结果 | 关键数据 |
| --- | --- | --- |
| 每设备受理序号从 1 连续且单调 | PASS | {"devices":{"dev-0":{"count":683,"contiguous_from_1":true,"round_robin_monotonic":true},"dev-1":{"count":682,"contiguous_from_1":true,"round_robin_monotonic":true},"dev-2":{"count":682,"contiguous_from_1":true,"round_rob |
| 压力容器全程持续写入，无长间隔或确认失败 | PASS | sent=5457 max_gap=11.9ms gaps>150ms=0 confirm_fail=0 |
| 取消前突发填满预取，切流时刻生产者从双写平滑切换为仅写新端且未暂停 | PASS | {"schedule":{"burst_at_wall":1796751881.9618678,"cancel_at_wall":1796751882.0818677,"switch_at_wall":1796751882.7618678,"burst_size":56},"burst_messages":56,"expected_burst":56,"dual_messages":935,"new_only_messages":452 |
| 每个受理业务键恰好产生一次终态执行 | PASS | accepted=5457 executed=5457 missing=0 dup=0 |
| 每设备任务开始次序与受理顺序一致，跨边界无越序 | PASS | violations=0 |
| 新端只跳过旧端已终态前缀，执行段与旧端互不重叠 | PASS | skips=808 old_exec=808 new_exec=4649 overlap=0 |
| 健康设备等待时间始终低于 300 毫秒 | FAIL | max=353.69ms p99=210.11ms p95=0.64ms |
| 取消确认附近旧端确有预取未确认事件（>=3） | PASS | old_peak=3 old_at_ok=3 last_old(unacked/cons/ready)=0/0/127 last_new(unacked/cons/ready)=0/1/0 |
| 交接后旧端未确认数与消费者数归零 | PASS | {"old_unacked":0,"new_unacked":0,"old_consumers":0,"new_consumers":1,"old_ready":127,"new_ready":0} |
| 交接后新端消费者在位 | PASS | {"old_unacked":0,"new_unacked":0,"old_consumers":0,"new_consumers":1,"old_ready":127,"new_ready":0} |

## 取消确认附近的 broker 速率（相对 Basic.CancelOk 的时间窗，单位 msg/s）

CancelOk 墙钟(UTC): `2026-12-08T17:44:42Z`；CancelSend→CancelOk 单调间隔: 0.5 ms

| 时间窗(s) | OLD 发布 | OLD 投递 | OLD ack | NEW 发布 | NEW 投递 | NEW ack | OLD 未确认(峰/末) | NEW 未确认(峰/末) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [-3.0,-2.0) | 0.0 | 0.0 | 0.0 | 509.5 | 0.0 | 0.0 | 0 | 0 |
| [-2.0,-1.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0 | 0 |
| [-1.0,-0.5) | 1426.4 | 1426.4 | 1428.8 | 0.0 | 0.0 | 0.0 | 3 | 0 |
| [-0.5,0.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 3 | 0 |
| [0.0,0.5) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 3 | 0 |
| [0.5,1.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 3 | 0 |
| [1.0,2.0) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 3 | 0 |
| [2.0,3.0) | 0.0 | 0.0 | 0.0 | 696.5 | 1204.3 | 1202.2 | 3 | 0 |
| [3.0,5.0) | 130.5 | 65.0 | 65.5 | 0.0 | 0.0 | 0.0 | 2 | 0 |

阶段均值:

| 阶段 | OLD 发布 | OLD 投递 | OLD ack | NEW 发布 | NEW 投递 | NEW ack |
| --- | --- | --- | --- | --- | --- | --- |
| before cancel | 265.9 | 265.9 | 266.3 | 0.0 | 0.0 | 0.0 |
| cancel confirmation | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| handover | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| new authority steady | 42.7 | 21.3 | 21.4 | 212.0 | 292.8 | 292.5 |

未确认数（Management API 队列级采样）:

- 取消窗口内 OLD `messages_unacknowledged` 峰值: **3**；CancelOk 最近采样: 3；CancelSend 最近采样: 3
- 取消窗口内 NEW 未确认峰值: 0；CancelOk 最近采样: 0
- 收尾采样: OLD unacked=0 consumers=0 ready=127；NEW unacked=0 consumers=1 ready=0
- 说明: OLD 队列收尾时的 `ready` 是切换前双写落在旧端、CancelOk 后不再派发的边界副本；这些业务键在 NEW 侧由 fence 段按设备顺序执行，`exactly-once-terminal` 与 `device-order` 判据逐键核对覆盖。

## 每设备任务开始次序与等待时间

| 设备 | 受理数 | 旧端执行 dseq | 新端执行 dseq | 边界(旧末→新首) | 越序 | 等待 max/p99/median (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| dev-0 | 683 | [1, 101] | [102, 683] | 101→102 no_overtake=True | inversions=0 | 343.75/207.43/0.31 |
| dev-1 | 682 | [1, 101] | [102, 682] | 101→102 no_overtake=True | inversions=0 | 349.42/208.57/0.32 |
| dev-2 | 682 | [1, 101] | [102, 682] | 101→102 no_overtake=True | inversions=0 | 353.69/195.65/0.31 |
| dev-3 | 682 | [1, 101] | [102, 682] | 101→102 no_overtake=True | inversions=0 | 344.02/184.69/0.32 |
| dev-4 | 682 | [1, 101] | [102, 682] | 101→102 no_overtake=True | inversions=0 | 340.94/171.55/0.32 |
| dev-5 | 682 | [1, 101] | [102, 682] | 101→102 no_overtake=True | inversions=0 | 339.89/167.08/0.32 |
| dev-6 | 682 | [1, 101] | [102, 682] | 101→102 no_overtake=True | inversions=0 | 331.86/154.99/0.32 |
| dev-7 | 682 | [1, 101] | [102, 682] | 101→102 no_overtake=True | inversions=0 | 342.05/155.02/0.32 |

每个设备完整的开始次序（dseq 序列）见 `per-device-order.json`；逐条开始/完成时间见 `executions.jsonl`。切流边界附近每设备的精确时间戳见 `events.jsonl` 的 `cancel-ok` / `old-drained` / `authority-transfer`。

## 产物与复现

```sh
python3 .feedback/lab.py --peers 2 --seconds 240 -- python -m cutover.experiment
# 快速自检: 追加 --quick，并把 --seconds 降到 200
```

产物目录 `cutover-out/<RUN_ID>/`：`cutover/verdict.json`（机读判据）、`cutover/report.md`（本报告）、`cutover/broker-metrics.jsonl`（10Hz broker 采样）、`cutover/events.jsonl`（时间线）、`cutover/executions.jsonl`（逐条执行）、`cutover/skips.jsonl`（fence 跳过）、`pressure/send-log.jsonl`（压力容器受理与双方 confirm）、`pressure/summary.json`。

