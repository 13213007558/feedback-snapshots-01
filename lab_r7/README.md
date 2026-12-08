# SS-261208-R07 — DNS 执行代际交接与在途查询有界退场

面向 `gevent` 同步转发场景的运行态 cutover 测试服务与取证脚本。所有内容只使用
Python 标准库 + 工作区中的 gevent（lab 容器通过 `/opt/feedback/linux_entry.py`
把 `/work/src/gevent` 的纯 Python 源码叠加基线编译扩展到 `/tmp/lab-import`，
因此本目录脚本运行的就是当前工作区的 gevent 代码，关键路径为
`src/gevent/resolver/thread.py` 的 `Resolver` 与 `src/gevent/threadpool.py`
的 `ThreadPool`（Hub 共享线程池，默认 `maxsize=10`）。

## 复现（在宿主机仓库根目录）

```sh
# 一键：Linux lab 容器内跑完整演练，默认经 strace -f 记录线程/I-O，随后解析证据
python3 .feedback/lab.py --seconds 240 -- bash lab_r7/run_all.sh

# 只跑演练、不包 strace（快速逻辑验证）
python3 .feedback/lab.py --seconds 180 -- python3 lab_r7/scenario.py --no-strace

# 容器内直接运行（已在 Linux 环境时）
bash lab_r7/run_all.sh
```

每次 `lab.py` 调用都是全新 Linux 容器；需要共享进程与活状态的服务都在
**同一次**调用内由 `scenario.py` 启动。产物通过 `/work`（virtiofs）写回宿主机
`artifacts-r7/r7/`。

## 场景拓扑（单进程内）

- `lab_r7/dns_fixture.py`：两个可编程权威 DNS 服务器（原生线程 + UDP/53）。
  - `OLD`：`127.0.0.1:53`，故障代际。`drop*.old.r7lab` 只收不回（原生解析器
    按 `options timeout:8 attempts:1` 有界等待）；`cut.r7lab` 延迟 6 秒返回
    旧地址 `10.66.0.1`；`stream.r7lab` 即时返回 `127.0.0.1`。
  - `NEW`：`127.0.0.2:53`，健康代际，所有名字毫秒级应答，`cut.r7lab` 返回
    `10.66.0.2`。
- `lab_r7/stream_service.py`：
  - `StreamBackend`（gevent `StreamServer`，`127.0.0.1:19010`）：每条连接每
    20ms 推送一帧带序号的记录，并统计客户端心跳。
  - `Forwarder`（gevent `StreamServer`，`127.0.0.1:19011`）：同步转发；
    每条上游连接先用 `gevent.resolver.thread.Resolver.getaddrinfo`（经 Hub
    线程池）解析 `stream.r7lab`，再建 TCP 连接并双向泵字节。
  - 4 个 `StreamClient`：贯穿全程的 4 条持续传输连接，统计帧数/字节/序号缺口/
    进度新鲜度与断开事件。
- `lab_r7/generation.py`：
  - `ResolvConfigManager`：运行中原地重写 `/etc/resolv.conf`（bind mount 下
    不用 rename），原子推进进程内代际号，结束时恢复原文件。
  - `LookupRecord`：每个已发出的查找快照其代际、应用截止时间、应用结果
    （ok/timeout/error 与所处阶段）和原生线程最终返回。
  - `ResultLedger`：代际 CAS 台账。旧代际慢答案在完成时被判定为
    `stale_discarded`，不能覆盖新代际已发布的成功结果。
  - `LookupManager`：在 Hub `ThreadPool` 上以 `_socket.getaddrinfo`
    （与 `resolver/thread.py` 同一可调用对象）发起带截止时间的查找；应用层
    超时后工作线程仍会跑到有界的原生结算，结果回流台账做代际守卫。

## 时间线与负载

1. 启动 OLD/NEW DNS、后端、转发器；写入 OLD 解析配置。
2. 建立 4 条持续传输连接并积累流量；采集线程基线
   （`/proc/self/task` 数、`pool.size`、`pool.unfinished`）。
3. **16 路旧代查询波**：先发出 4 个 `cut.r7lab`（旧服务器挂起 6s 慢答，
   应用截止 2s 先记超时），再发出 12 个 `drop*.old.r7lab`（截止 1.2s；
   池满时部分在 `pool_slot_wait` 阶段超时——复现“排在后面的短查询还在超时”）。
4. 旧查询仍在途时**运行时切换**到 NEW 配置（重写 resolv.conf + 代际 bump）。
5. 发出 16 路 NEW 波（`new*.new.r7lab`）加 1 个 `cut.r7lab` 见证查询；
   NEW 的 `cut.r7lab=10.66.0.2` 先发布。
6. OLD 的 4 个慢答案随后返回，全部被代际 CAS 丢弃；台账中 `cut.r7lab`
   保持 NEW 地址。另有一组确定性 CAS 自测（先新后旧）。
7. 等待 16 个旧查找全部有界退场；利用
   `GEVENT_THREADPOOL_IDLE_TASK_TIMEOUT=1.5` 让峰值 10 个池工作线程空闲
   过期，线程数回到基线 +3 以内。
8. 排空后在 NEW 配置下做 1 轮预热 + 3 轮×16 普通查找（共 48 个计时样本），
   计算 P50/P95/P99。
9. 再等空闲过期后采集终态线程数；断言 4 条连接全程 alive、无断开、序号无
   缺口、帧数超过阈值且进度新鲜。

## 验收判据（`artifacts-r7/r7/report.json` 的 `checks`）

- `four_connections_established`：4/4 客户端建连并收到帧。
- `old_lookups_all_terminal`：16 个旧代查找全部达到终态（各自保留结果/超时）。
- `stale_old_answer_guard`：≥4 个旧慢答案被丢弃，`cut.r7lab` 仍为
  `10.66.0.2`。
- `generation_cas_selftest`：CAS 顺序自测通过。
- `worker_threads_recovered` / `worker_threads_recovered_final`：
  排空并空闲过期后 `pool_size<=2`、`/proc/self/task` 回到基线 +3。
- `new_config_p99_under_150ms`：48 个 NEW 查找 P99 < 150 ms。
- `four_connections_never_disconnected`：4 连接全程不断、帧量充足、序号连续。
- strace 证据由 `lab_r7/analyze_strace.py` 校验：`clone(CLONE_THREAD)`
  线程记录、`epoll_wait/poll/recvfrom/sendto` I/O 等候记录（带 `-T` 时长）、
  端口 53 的 DNS 收发记录，结果写 `strace_summary.json`。

## 产物

- `artifacts-r7/r7/strace.log`：完整 strace（`-f -tt -T`，线程与 I/O 类
  系统调用过滤）原始记录。
- `artifacts-r7/r7/strace_summary.json`：线程/I-O 记录统计与证据判定。
- `artifacts-r7/r7/report.json`：全部判据、每条查找记录、台账、线程采样、
  连接采样、P99 统计。
- `artifacts-r7/r7/verdict.txt`：终端可读结论。
- `artifacts-r7/r7/events.jsonl`：带单调时间戳的事件流。
- `artifacts-r7/r7/dns-old.jsonl` / `dns-new.jsonl`：两台 DNS 的逐条查询
   ground truth（含收到时刻、动作、答案）。

## 辅助脚本

- `lab_r7/spike_dns.py`：早期机制探针（resolv.conf 切换跟随、在途钉住、
  strace 可见性）。
- `lab_r7/probe_dns_unit.py`：DNS 夹具最小单元探针。

## 实测结果（2026-12-08，Linux lab：Debian 13 / arm64 / Python 3.13.5 / gevent 26.9.1.dev0）

三次同场景运行，全部 8 项判据 PASS、进程退出码 0：

| 运行 | 命令形态 | P99（NEW，48 次） | 四连接 | strace | 产物目录 |
| --- | --- | --- | --- | --- | --- |
| 最终取证 run | `bash lab_r7/run_all.sh`（精简 trace + 33fps 流） | **50.23 ms**（p50 32.6 / max 50.3） | 各 494 帧，0 缺口，未断开 | 20,254 行；31 条 `CLONE_THREAD`；14,524 条 I/O 等候记录；276 条端口 53 记录 | `artifacts-r7/r7/` |
| 首次全量 strace run | 同上（完整 trace 集 + 50fps 流） | 111.44 ms | 各 755 帧 | 32,336 行；31 线程克隆 | `artifacts-r7/r7-pass1/` |
| 无 strace 对照 | `R7_ART_DIR=artifacts-r7/r7-nostrace python3 lab_r7/scenario.py --no-strace` | **1.31 ms**（p50 0.88 / max 1.33） | 各 518 帧 | 无 | `artifacts-r7/r7-nostrace/` |

关键观察（均在 `report.json` / `verdict.txt` 中可复核）：

- 16 路旧代查询的应用层结果全部为超时（各自保留截止时间与阶段）：4 个 `cut.r7lab`
  在 2s 截止后于 ~6s 收到 OLD 慢答案 `10.66.0.1`；6 个立即执行的 `drop*` 等满
  `timeout:8` 原生失败；1 个排队任务在切换后才拿到线程、物理命中 NEW 通配答案；
  5 个在池信号量处等待超过 1.2s 截止、从未入队——完整复现“池被在途查询占满、
  后排短查询超时”的机制（Hub 线程池 `maxsize=10`，峰值 10 个工作线程，进程
  线程数峰值 17 = 主线程 + 2 DNS 夹具线程 + 10 池线程 + 4 个延迟应答线程）。
- 代际守卫丢弃 6 个旧代返回：4 个 OLD `cut.r7lab` 慢答案、1 个跨代排队查询的
  旧标签结果、1 个 CAS 自测旧写；`cut.r7lab` 的当前台账始终为 NEW
  `10.66.0.2`（见证查询 `cut_witness-033` 发布于 t≈8.84s，早于旧慢答案回流）。
- 排空并经 `GEVENT_THREADPOOL_IDLE_TASK_TIMEOUT=1.5` 让空闲池线程过期后，
  `pool_size` 回到 0、`/proc/self/task` 从峰值 17 回到基线 3；P99 轮后再次
  采样仍为 3。
- 4 条连接在 ~18s 演练中始终 alive，序号无缺口，后端/转发器各恰好 4 个会话
  （无重连）；DNS 仅在建连时解析 `stream.r7lab`，切换配置不影响已建立的 TCP。
- 无 strace 时普通查找 P99≈1.3ms，说明 150ms 阈值对真实服务路径有百倍余量；
  strace 下的 P99 升高来自单追踪器 ptrace 序列化与共享 arm64 VM 的调度税
  （DNS 线路往返本身亚毫秒，见 `strace.log` 中 `recvfrom` 时长），最终精简
  trace + 适度流速率后 P99=50ms，仍有 3 倍余量，且线程/I-O 取证记录完整。

复跑推荐命令（宿主机仓库根目录）：

```sh
python3 .feedback/lab.py --seconds 240 -- bash lab_r7/run_all.sh
```

跑完查看 `artifacts-r7/r7/verdict.txt` 与 `artifacts-r7/r7/strace_summary.json`；
脚本以场景退出码作为命令退出码，判据不全绿时返回非 0。
