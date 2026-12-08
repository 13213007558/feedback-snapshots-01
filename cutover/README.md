# T09 — 独占消费者交接时的在途任务与设备内顺序

本题 `SS-261208-T09` 的可复现实验 harness，基于仓库内的 pika 1.5.1（工作树即被测
客户端）与批处理实验室提供的**两套真实 RabbitMQ 4 实例**（`LAB_OLD_HOST:5672` /
`LAB_NEW_HOST:5672`，管理 API 15672，凭据 `lab/lab`），以及一个**独立压力容器
容器**（`lab.py --peers 2` 的 peer 1）。

## 运行

在仓库根目录（macOS 宿主）执行：

```sh
# 快速端到端自检（45s 负载 + 压缩调度）
python3 .feedback/lab.py --peers 2 --seconds 200 -- python -m cutover.experiment --quick

# 正式测量（90s 持续写入，100 msg/s，8 设备，32 条切流突发）
python3 .feedback/lab.py --peers 2 --seconds 240 -- python -m cutover.experiment
# 或：MODE_ARGS='' ./cutover/run_lab.sh
```

`lab.py` 把请求投入 `.lab/` 邮箱，由 Lima Linux 夹具的 worker 执行：每次调用新建
私有网络 `fs<hex>`，启动两个 `rabbitmq:4-management-alpine` 容器（`old`/`new`，
同名持久队列 `device_orders`），再启动两个共享 `/work` 工作树的客户端容器：

- `LAB_PEER=0` → `cutover.service.run_cutover`：旧端独占消费者 + 新端 fence 消费者
  + 10 Hz 双 broker Management API 采样 + 判据核对与报告生成。
- `LAB_PEER=1` → `cutover.pressure.run_pressure`：独立压力容器，按 8 设备轮转分配
  设备内单调序号 `dseq`，稳态按目标速率发布并等待 publisher confirm。

离线逻辑自检（无需 broker）：

```sh
.venv/bin/python -m cutover.selftest
```

## 交接协议

1. 压力容器从实验开始即双写同一有序流到两套 broker 的同名队列；新端队列因此在切流
   前就有持续追赶流量。旧端是唯一处理权威：`exclusive=True` 消费者，
   `basic_qos(prefetch_count=8)`（quick 为 6），手动 ack；投递回调只把消息放入
   **每设备串行 worker** 队列，设备间真正并行。运行控制里的墙钟调度（实验室容器
   共享同一内核时钟）在 Cancel 前 0.12s 安排一次 32 条（quick 24 条）突发，使旧端
   prefetch 窗口在 Cancel 瞬间确实持有若干已预取未开始事件。
2. 切流时刻服务端按调度墙钟在旧端消费者线程发出带回调的等待式 `Basic.Cancel`，
   以 `Basic.CancelOk` 到达时刻为“取消确认”原点。本 pika 版本在 CancelOk 之前
   消费者仍保留在 `_consumers`，取消窗口内到达的投递照常进入回调；这些消息全部
   入队，不丢弃、不 nack。实测 CancelSend→CancelOk 约 0.5 ms。
3. 旧端把**所有已投递**消息（进行中 + 预取未开始 + 取消窗口）按设备顺序执行到
   终态并 ack 干净（客户端计数 `delivered==processed==ack_sent`），然后才置位每设备
   排空闸门。
4. 新端消费者以 `fence[device] = 旧端该设备最大已投递 dseq` 启动（连接与通道在
   切流前已预热）：
   - `dseq <= fence`：双写前缀，其终态已由旧端产生，新端在投递回调里直接 ack，
     记为 `fence-prefix-dual-write` 跳过，不重复执行业务；
   - `dseq > fence`：进入新端每设备 worker，但必须等该设备旧端排空闸门置位后才
     开始，保证新端第一条任务晚于旧端最后一条任务完成，跨边界不越序。
5. CancelOk 后约 0.2s，压力容器把写入目标从双写切换为仅写 NEW；发布循环全程不暂停。
   服务端等压力容器收尾后排空新端尾部，轮询 Management API 直到两端 unacked 与
   消费者数稳定，取最终采样和 `/api/queues`、`/api/consumers` 快照，再用持久化证据
   对账并写出 `verdict.json` 与 `report.md`。旧端队列收尾时可能残留切换前双写、
   CancelOk 后不再派发的边界 ready 副本，其业务键全部由 NEW 的 fence 段执行，
   `exactly-once-terminal` 与 `device-order` 逐键核对覆盖。

## 判据（`cutover/model.py:analyze_run`）

- 每设备受理 `dseq` 从 1 连续单调，按实际目标（双写/切换后仅 NEW）confirm 全成功；
- 突发条数与调度一致，且出现双写段与切换后的仅 NEW 段（切流不暂停生产者的形态证据）；
- 每个受理业务键恰好一次终态执行（old 或 new），无缺失、无重复；
- 每设备按开始时间排序的 `dseq` 序列与受理顺序完全一致，边界
  `last_old_dseq → first_new_dseq` 连续且 `new_first_start >= old_last_finish`；
- 全部任务 `start - accept` 等待时间最大值 < 300 ms；
- 压力容器无 >150 ms 写入间隔；
- 取消窗口旧端 unacked 峰值 ≥ 3（预取条件真实存在），稳定终态旧端
  unacked/consumers 归零、新端消费者在位且 unacked 归零；
- 取消确认前后 ±5 s 的双 broker publish/deliver/ack 速率分箱与 unacked 序列。

## 产物

运行产物在 `cutover-out/<LAB_EXPERIMENT>/`（`LAB_EXPERIMENT` 即本次实验网络标签，
所有 peer 共享）：

- `cutover/verdict.json`：机读判据、全部检查项与统计；
- `cutover/report.md`：带实测速率表、每设备次序与等待时间的报告；
- `cutover/per-device-order.json`：每设备完整开始次序与边界时间戳；
- `cutover/rate-curve.csv`：10 Hz 计数器差分的原始速率曲线；
- `cutover/broker-metrics.jsonl`、`cutover/events.jsonl`、
  `cutover/executions.jsonl`、`cutover/skips.jsonl`；
- `pressure/send-log.jsonl`、`pressure/summary.json`、`pressure/ready.json`。

仓库内 `cutover/REPORT.md` 是最近一次正式运行的实测摘要副本。
