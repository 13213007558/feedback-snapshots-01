# R001 线程收缩后的排队饥饿 — 现场复现、定位与原地热修

对应题面 `feedback-20261210-system-storage-400-R001`，锚点
`src/waitress/task.py::ThreadedTaskDispatcher` 与
`src/waitress/channel.py::HTTPChannel`（种子提交 `2b43237`，Waitress 4.0.0-dev）。

## 现象与机制

夜间把运行中 Waitress 的任务线程数从 `T0=8` 临时调到 `1`：8 条慢上传
（请求体已收齐、WSGI 处理函数仍占着 worker）恰好钉住全部 8 个线程。
随后 8 张带受理号的短请求进入 `ThreadedTaskDispatcher.queue`。

原实现的缩容协议用**全局 `stop_count` 令牌**表达“有多少线程即将退出”，
且只在缩容时 `notify_all()`：

1. `set_thread_count(1)` 计算 `running = len(threads) - stop_count = 8`，
   令 `stop_count += 7` 并唤醒等待者；此时 8 个老 worker 都在上传处理中，
   没有队列条件变量等待者，令牌无人消费。
2. 短批次入队，`add_task()` 的单次 `notify()` 没有可唤醒的空闲线程。
3. 值班把线程数调回 `8`（第二次扩容，且与收缩交界重叠）：
   `running = 8 - 7 = 1`，于是新启动 7 个线程；但 `stop_count` 仍为 7。
   新线程进入 `handler_thread` 后，在取出任何任务之前先命中
   `if self.stop_count > 0:` 分支——**扩容线程把缩容令牌逐个消费并退出**
   （`stop_count` 与线程集合就此错位）。
4. 结果：队列里的受理短件无人领取；原 8 个 worker 仍被慢上传占满。
   进程、监听 socket、事件循环与管理探针都正常（所以健康探针先变绿），
   但数据面那几条客户端始终等不到响应。

这正是复核意见指出的“调线程池和请求进入 channel 的时间独立；收缩时若已排
任务错过唤醒，只看活跃线程会误判；收缩、慢任务退出、第二次扩容的交界必须
重采队列和响应”。

## 修复（`src/waitress/task.py`）

- 新增 `target_threads`：每次 `set_thread_count(n)` 原子记录目标池大小。
- worker 在**任务边界**（两轮任务之间、持同一把队列锁）按
  `len(threads) > target_threads` 自行退役；若目标在其等待期间又被调高，
  比较不再成立，worker 继续服务——缩/扩交叠不再依赖可被任意线程消费的
  全局令牌。
- 等待谓词同时要求 `queue` 为空、无显式 `stop_count`、且池大小不超过目标，
  杜绝“队列有任务却去睡”的窗口。
- `set_thread_count()` 在缩容与扩容后都 `queue_cv.notify_all()`，
  不再依赖新线程恰好轮询到队列。
- 保留 `stop_count` 的历史契约与 `shutdown()` 的立即停止/取消语义
  （`shutdown` 直接为全部存活线程登记显式停止令牌）。

回归测试见 `tests/test_task.py`：更新 `test_set_thread_count_decrease`
到目标计数契约，新增目标恢复、三轮缩扩交叠不丢任务、缩容唤醒停放线程等用例。

## 原地热修（不换 PID）

`hotfix_dispatcher.py` 是与源码修复等价的热补丁载荷：把运行中
dispatcher 实例的 `__class__` 热替换为 `FixedThreadedTaskDispatcher`，
再 `reconcile(target)` 补线程并 `notify_all()`。演练在**同一个服务 PID**
上完成：先在 pristine 代码上复现孤儿队列，再经独立控制面
`POST /ctl/hotfix?target=16` 热替换并为积压批次补排空线程；8 张受理短件
各完成一次（服务端 `service_count == 1`），随后释放慢上传闸门，
8 条上传按 SHA-256 逐字校验完整；最后把目标调回 8，多余排空线程在安全点
自行退役，池回到稳定 8 线程。

定位证据：`results/strace-buggy-futex.log`（`strace -f -e trace=futex -p <pid>`）
与 `results/frames-buggy.json`（卡住时刻全部 `waitress-*` 线程栈）。

## 如何运行

在仓库根目录（宿主机通过 `.lab/lab.py` 进入隔离 Linux 容器，容器内
`/work` 即本工作区，Python 3.13、`strace` 可用、loopback 可用）：

```bash
python3 .lab/lab.py --seconds 240 -- \
  python3 runtime_lab/drill.py run-all --out runtime_lab/results
```

只跑调度器级对抗 hunt（无需端口，宿主机 `.venv` 也可）：

```bash
.venv/bin/python runtime_lab/dispatch_hunt.py --impl pristine --profile tight
.venv/bin/python runtime_lab/dispatch_hunt.py --impl fixed    --profile tight
```

容器内跑官方基线测试：

```bash
python3 .lab/lab.py --seconds 240 -- \
  .venv/bin/python -m pytest -o addopts= -p no:cacheprovider -q \
  tests/test_task.py tests/test_server.py
```

> 注：宿主机 macOS 沙箱禁止 `bind/listen`，涉及真实 socket 的
> `test_server.py` 与端到端演练都在 Linux lab 容器内执行；
> 纯调度器测试 `tests/test_task.py` 可在宿主机 `.venv` 运行（77 passed）。

## 产物（`runtime_lab/results/`）

- `report.json`：两阶段全部指标与 `checks` 验收布尔。
- `summary.txt`：PASS/FAIL 清单与 P99 比值。
- `correlation.csv`：受理号 ↔ 客户端状态/时延 ↔ 服务端完成计数的对应表。
- `pristine-events.jsonl` / `fixed-events.jsonl`：服务端逐事件时间线
  （受理开始/结束、上传阶段、resize、live_hotfix）。
- `pristine-baseline-p99.json` / `pristine-posthotfix-p99.json` /
  `fixed-baseline-p99.json` / `fixed-post-p99.json`。
- `state-buggy-stalled.json`、`frames-buggy.json`、`strace-buggy-futex.log`。
- `pristine-server.stdout.log`、`fixed-server.stdout.log`、
  `drill-transcript.log`。
- `R001-dispatcher-fix.patch`（仓库根 `runtime_lab/` 下）：
  `src/waitress/task.py` 与 `tests/test_task.py` 的完整补丁。
