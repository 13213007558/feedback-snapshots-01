# R001 验收记录：线程收缩后的排队饥饿（Waitress `ThreadedTaskDispatcher`）

- 题面：`feedback-20261210-system-storage-400-R001`
- 种子：`2b43237e9caa66f906d0f652f2519cc79ef969a5`（Waitress 4.0.0-dev）
- 执行环境：隔离 Linux lab 容器（aarch64 Debian 6.12，Python 3.13.5，5 CPU，
  `strace` 可用，`ptrace_scope=0`，loopback），`/work` 挂载本工作区；
  演练命令 `python3 runtime_lab/drill.py run-all` 退出码 **0**，
  `results/report.json` 中 10 项 `checks` 全部 `true`。
- 复现/热修对象是容器内同一个服务 PID（本轮为 PID 7）；热修前后
  `hotfix.pid == proc.pid == ready.pid`，**未重启、未杀进程**。

## 1. 根因（与题面机制一致）

原 `ThreadedTaskDispatcher` 用全局 `stop_count` 令牌表达“将退出的线程数”，
缩容时 `stop_count += running-count` 并 `notify_all()`，扩容路径不广播。
在“8 条慢上传钉住全部 8 个 worker → 缩到 1（7 个令牌悬置）→ 短批次入队 →
调回 8（交界重叠）”的序列下，扩容新线程在取任务之前先命中
`if self.stop_count > 0` 分支，把缩容令牌逐个消费后自行退出；线程集合与
令牌计数错位，已入队的受理短件无人领取。进程/监听/事件循环与管理探针仍正常，
于是“健康探针先变绿，那几条客户端还是等不到响应”。

本轮 `results/report.json -> phases.pristine.buggy_timeline` 逐采样记录了该窗口：

```
q=6..8  n=8  active=8  stop=7   # 缩容后令牌悬置，8 个上传 worker 被闸门占住
q=8     n=8  active=8  stop=7 ×7 # 调回 8 的交界，队列 A-00..A-07 不被领取
q=8     n=8  active=8  stop=0 ×8 # 扩容线程消费令牌退出后计数复位，队列仍为 8
```

`results/state-buggy-stalled.json`：`queue=8`，`queue_ids=[A-00..A-07]`，
`cls=ThreadedTaskDispatcher`；`a_pending_before_hotfix` 为全部 8 张受理号。
`results/frames-buggy.json` 给出卡住时刻 12 个线程栈：7 个 `waitress-*`
worker 阻塞在 `incident_server.py:168` 的上传闸门 `Event.wait`，另有 worker
停在 `task.py` 的 `queue_cv.wait`；`results/strace-buggy-futex.log`
捕获到 worker 线程 `futex(FUTEX_WAIT_BITSET_PRIVATE ...)` 等待。

## 2. 修复

永久修复在 `src/waitress/task.py:42`（补丁见
`runtime_lab/R001-dispatcher-fix.patch`）：

- 新增 `target_threads`，`set_thread_count(n)` 在锁内原子记录目标池大小；
- worker 在任务边界按 `len(threads) > target_threads` 自行退役，
  目标若在等待期间被重新调高，比较不成立即继续服务——缩/扩交叠不再依赖可被
  任意线程（含扩容新线程）消费的全局令牌；
- 停放谓词加入 `len(threads) <= target_threads` 且保留 `stop_count==0`，
  队列非空时绝不进入等待；
- 缩容与扩容后都 `queue_cv.notify_all()`；
- `shutdown()` 保留显式 `stop_count` 立即停止/取消语义。

测试：`tests/test_task.py` 更新 `test_set_thread_count_decrease` 到目标计数
契约，新增目标恢复、三轮缩扩交叠不孤儿、缩容唤醒停放线程三个回归用例。
Linux 容器内官方基线命令：

```
python3 .lab/lab.py --seconds 240 -- env PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
  python -m pytest -o addopts= -p no:cacheprovider -q \
  tests/test_task.py tests/test_server.py
# => 108 passed in 0.58s（种子基线 105 + 新增 3）
```

同一容器内跑全量 `tests/`：**824 passed, 8 skipped, 45 subtests passed in 8.86s**，
无回归。宿主机沙箱禁止 bind，纯调度器测试在 macOS `.venv` 下
`tests/test_task.py` => **77 passed**。

## 3. 同 PID 原地热修与验收对应

热修载荷 `runtime_lab/hotfix_dispatcher.py` 与源码修复等价：
`POST /ctl/hotfix?target=16` 在 PID 7 上把 dispatcher 实例
`__class__` 热替换为 `FixedThreadedTaskDispatcher` 并 `reconcile`
（补 8 个排空线程 + `notify_all`）。结果（`correlation.csv`，16 行全部
`result_correlated=True`）：

| 验收要求 | 实测证据 | 结果 |
| --- | --- | --- |
| 原 PID 继续 | 热修响应 `pid=7`，与服务进程/ready 文件一致，无重启 | PASS |
| 已受理短件各一次真实完成 | A-00..A-07 客户端均 HTTP 200；服务端 `ticket_service_start/end` 每号各 1 次，响应 `service_count=1` | PASS |
| 慢上传仍完整 | up-00..up-07 均 200，`bytes=262144`，`sha256` 与发送载荷逐字一致（8/8） | PASS |
| 等待量/受理号/结果可对应 | `correlation.csv` 合并客户端时延、受理号、服务端完成计数；`pristine-events.jsonl` 含 resize/start/end/hotfix 时间线 | PASS |
| 热修后数据面探针变绿 | `data_health_after_hotfix`：`/health` 200，0.4 ms，`queue=0`（故障期管理面 `/ctl/ready` 始终 200，数据面 `/health` 在塌陷窗口 2s 超时，如实记录） | PASS |
| 稳定后短请求 P99 < 故障前 1.2 倍 | 同一 PID：故障前基线 P99=8.977 ms，热修回稳后 P99=5.911 ms，比值 **0.659** | PASS |
| 修复树两轮缩扩交叠 | 全新 patched `/work/src` 服务：FA-00..05、FB-00..05 共 12 件全 200，服务端每号恰好 1 次；4 条上传 SHA 全对 | PASS |
| 修复树 P99 比值 | 同轮基线 P99=4.981 ms，故障后稳定 P99=5.052 ms，比值 **1.014 < 1.2**，零失败 | PASS |

说明：孤儿批次客户端在故障分段中的等待约 9.6 s（`correlation.csv` 的
`client_ms`），对应演练刻意安排的“收缩→短件入队→交界扩容→取证采样→
strace/栈采集→热修”窗口，正是题述“客户端等不到响应”的量化重现；该值不是
稳定态 P99。稳定态 P99 取自热修回稳后与故障前同口径的 200 请求
（并发 8、应用工作 2 ms、含 16 次预热）。本轮共享 VM 上其他租户负载使
pristine 阶段基线偏高（8.977 ms），故同 PID 比值偏保守地小于 1；
修复树阶段同机紧邻测量的比值 1.014 是更干净的回归指标。

## 4. 复现命令与产物

```bash
# 端到端演练（含 pristine 对照、strace/帧取证、同 PID 热修、P99、报告）
python3 .lab/lab.py --seconds 240 -- \
  python3 runtime_lab/drill.py run-all --out runtime_lab/results

# 调度器级对抗 hunt（宿主机亦可）
.venv/bin/python runtime_lab/dispatch_hunt.py --impl pristine --profile tight
.venv/bin/python runtime_lab/dispatch_hunt.py --impl fixed    --profile tight

# 容器内测试
python3 .lab/lab.py --seconds 240 -- env PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
  python -m pytest -o addopts= -p no:cacheprovider -q tests/test_task.py tests/test_server.py
```

关键产物：`results/report.json`（全量指标与 checks）、`results/summary.txt`、
`results/correlation.csv`、`results/drill-transcript.log`、
`results/{pristine,fixed}-events.jsonl`、四个 `*-p99.json`、
`state-buggy-stalled.json`、`frames-buggy.json`、`strace-buggy-futex.log`、
两台服务的 `*-server.stdout.log` 与 pristine 原始包覆盖层
`r001-pristine-*/waitress/task.py`（由 `runtime_lab/pristine_task.py` 覆盖，
保证对照跑的是未修复种子代码）。`results/attempt1-partial/` 保留了脚手架
首迭代（WSGI 查询串取值位置错误 + 压测线程扇出触发 pids 上限）的半成品，
最终结论以顶层第三轮干净运行为准。
