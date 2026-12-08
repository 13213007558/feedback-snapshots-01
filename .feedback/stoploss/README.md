# aiosqlite 报表查询止损（定向取消）

## 背景与根因

`aiosqlite` 把对一个连接的所有操作放进单条后台线程（`_connection_worker_thread`）
串行执行，事件循环线程只通过 `SimpleQueue` 投递 `(future, fn)`。客户端
`asyncio.Task.cancel()` 只取消等待结果的协程，**已经在线程里执行的函数不会被打断**：
一条慢报表会一直占住该连接线程，后续读写全部排在它后面。

`Connection.interrupt()` 调用底层 `sqlite3_interrupt`，但它是连接级、无目标的，
中断会落在“当前正在跑的语句”上——若报表恰好结束，被打断的反而是排到前面的正常写入，
这正是复盘中“刚取消它就结束、正常写入已排到前面”的竞态。

## 方案：`aiosqlite/cancel.py`

`CancellableConnection` 给每个经过 `_execute` 的操作分配 `op_id` 并登记阶段
（`queued → running → complete`），`cancel(op_id)` 只作用于命中的那一个：

- **排队中**：worker 取出该操作时预检，直接抛 `OperationCancelledError`，
  完全不触碰 SQLite，后面的操作照常推进。
- **执行中**：通过 `sqlite3` 的进度处理器（`set_progress_handler`，每
  `progress_steps` 个 VDBE 指令回调一次）在回调里判断“当前操作是否被点名”，
  是则返回 1，让 SQLite 仅中断当前语句（语句级回滚），连接与外层事务保持完好。
- **刚返回**：worker 已置 `complete`、future 尚未 resolve 的瞬间取消，返回
  `ALREADY_COMPLETE`，结果原样交付，取消是无害 no-op。

`commit()` / `rollback()` 以 `cancellable=False` 投递并受保护，任何止损动作都不会
打断事务边界，因此不存在“半提交”。

线程安全的同步入口 `cancel()` 可由 asyncio 超时、管理端或其他线程直接调用；
`snapshot()` 提供 worker 当前操作与各操作阶段，用于归属判断。

## 目录

- `aiosqlite/cancel.py`：止损原语（核心实现）。
- `service.py`：单进程、单一稳定连接入口的报表服务，含 `submit_report` /
  `write` / `read_count` / `stop_loss`。
- `external.py`：外部独立连接读数（独立线程的 `sqlite3` 连接 + 独立进程的
  `sqlite3` CLI），用于确认提交对外部可见、无半提交。
- `sampling.py`：线程栈采样。`faulthandler` 跨平台抓取所有线程；macOS 用原生
  `sample`，Linux 有 `perf` 时走 `perf`。
- `test_windows.py`：三窗口、200ms SLA、同 PID/同连接入口、采样归属。
- `test_atomicity.py`：语句级回滚、显式事务全有或全无、提交边界受保护。
- `demo.py`：端到端演示，实测三窗口延迟与归属证据。

## 运行

```sh
.venv/bin/python -m pytest .feedback/stoploss/ -v
.venv/bin/python -c "import sys; sys.path.insert(0,'.feedback'); \
  import asyncio, stoploss.demo as d; asyncio.run(d.main())"
```

## 关键验收点

- 只中止命中的报表；已完成语句保留结果；排队读写各自完成。
- 触发止损后，被堵普通写入在 200ms 内恢复（实测约 1–3ms）。
- 同一服务 PID、同一 worker 线程、同一连接入口，全程不重启、不重连。
- 外部独立连接与 `sqlite3` CLI 读到一致的已提交数据，无部分行。
