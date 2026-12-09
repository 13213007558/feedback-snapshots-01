# 设备组临时审计分流（Loguru 原地热修式实现）

对应题目 `FB-20261209-SS-R01`：给单个设备组加临时审计时，只能改变这一组的副本分流，
不能把另一个组写进临时输出；临时审计必须在**服务原 PID** 内可生效、可撤回；
常设审计与公共输出始终齐全；请求按**受理时刻生效的设备组规则快照**分流，
切换时有积压也不能串组、漏号或多出副本；任一路输出变慢时查询 100% 成功，P99 增量 ≤ 15 ms。

## 事故根因（与 Loguru 机制对应）

Loguru 的一次 `logger.info()` 会构建**同一个 record**，然后同步遍历各 handler：
每个 `Handler.emit()` 先用**该 handler 自己的 `filter`** 判定（`loguru/_handler.py`），
再格式化；`enqueue=True` 时把格式化后的消息放进该 handler 独有的队列，由
`loguru-writer-<id>` 后台线程调用 `sink.write()`。`logger.add()`/`logger.remove()`
（`loguru/_logger.py`）通过原子替换 `core.handlers` 字典增删目的地，
`Handler.stop()` 会放入哨兵并 `join` 写线程，排空该 handler 已入队的记录。

题面里的三类典型错误用法都会造成所述现象：

1. **用可变全局规则做过滤**：临时 sink 的 filter 闭包读取一个会被整体替换/扩宽的
   全局组集合，值班“改这一组”时把另一组也放行了 → 临时输出串组。
2. **用 `logger.configure(handlers=...)` 或 `logger.remove()`（全部）替换全局配置**：
   会同时拆掉公共/常设出口；在并发日志进行中 `remove` 单个 handler 时，
   已完成格式化但尚未进入队列的记录可能在 `stop()` 置位 `_stopped` 后被丢弃
   （“已经受理的编号少了几个”）。
3. **在写入线程里按当前规则重新路由**：队列快照、每 sink 过滤、实际写入三者不同步，
   切换瞬间积压记录被按新规则重分 → 串组/漏号/重复副本；只比总条数无法发现。

本包的做法是把路由决策**冻结在受理时刻**并随 record 传递，撤回走“先发布撤销快照 →
等待在途受理派发静止 → 再 remove 并由 Loguru 排空”的协议；对账只认每目的地真实编号。

## 三个目的地

| 目的地 | 常量 | 范围（受理快照决定） | 形态 |
| --- | --- | --- | --- |
| 公共输出 | `public` | 全部设备组、每条请求恰好一份 | JSONL 文件 + 内存账本 |
| 常设审计 | `standing` | 构造时固定的历史组范围（本例两组，测试另有仅 `beta` 的窄范围） | JSONL 文件 + 内存账本 |
| 临时审计 | `temp` | 仅 `enable_temporary_audit(group)` 指定的那一个组、仅生效窗口内受理的请求 | 运行时 `logger.add`，撤回时 `logger.remove` |

每个目的地一个独立 `OutputSink`（Loguru `StreamSink` 包装，`enqueue=True`），
各自拥有队列与 `loguru-writer` 线程；慢输出/阻塞只卡住它自己的写线程。

## 正确性机制

- **受理快照**：`RuleTable.snapshot()` 返回不可变 `RuleSnapshot`（带单调递增
  `version`、`temp_group`、`standing_groups`）。`accept()` 在分配全局/组内连续编号后，
  立即用 `snapshot.plan_for(group)` 算出本请求在该版本下的副本计划，
  并把 `audit_route_public/standing/temp` 布尔标志与编号、组、规则版本
  通过 `logger.bind(...)` 写入 `record["extra"]`。
- **每 sink 过滤器只读冻结标志**：临时 handler 的 filter 是
  `record["extra"]["audit_route_temp"]`，不读取任何可变全局状态；
  规则切换后，已入队/在途记录仍按受理时的决定投递。
- **启用顺序**：先 `logger.add(temp handler)`，再发布 `enable_temp` 快照，
  不存在“路由到尚不存在的目的地”的窗口。
- **撤回协议（零丢失、可线性化）**：`revoke_temporary_audit()` 先发布 `temp_group=None`
  的新版本（新受理不再规划 temp），然后通过 `_AcceptBarrier` 的排他侧：把屏障置为
  writing（新受理的读租约等待）并等待所有持有旧快照读租约的受理完成
  “快照→编号→Loguru 派发”全过程（含 `queue.put`），随后在排他区内 `logger.remove(id)`；
  `Handler.stop()` 的 FIFO 哨兵 + 线程 join 保证队列里每条 temp 记录都已
  `sink.write` 并写入交付账本后才返回。这样消除了“已捕获旧规则、尚未派发”的受理
  与 handler 移除之间的竞态；`close()` 对常设出口走同一屏障。
- **编号与对账**：`AcceptanceLedger` 分配全局连续号 `REQ-000001…` 与每组连续
  `group_seq`；`DeliveryLedger` 在每个 sink 真实写入后记录
  `(destination, request_id)`。`reconcile()` 逐键核对期望副本：缺失、多出、
  重复、跨组、规则版本不一致、组内断号全部列出。
- **查询不碰慢输出**：`query()`/`numbers()`/`reconcile()` 只读带短锁的内存账本，
  不调用任何 sink/队列；`OutputSink` 支持 `set_delay()`、`block()/release()`
  注入慢路径与完全阻塞。

## 运行验证

在仓库根目录（已安装 `.feedback/requirements.txt` 与可编辑 loguru 的 `.venv`）：

```sh
# 1) 与验收条款逐条对应的 pytest 套件（不依赖 tests/conftest.py 的 freezegun）
.venv/bin/python -m pytest device_audit/tests -v

# 2) 端到端事故重演 + 严格对账 + P99 实测，全部通过时退出码 0
.venv/bin/python -m device_audit.drill

# 3) 可选：HTTP 服务形态（黑盒驱动同一 PID）
.venv/bin/python -m device_audit.server --host 127.0.0.1 --port 8765 \
    --state-dir /tmp/device-audit-state
curl -s -X POST localhost:8765/accept -d '{"group":"device-group-alpha"}'
curl -s -X POST localhost:8765/audit/enable -d '{"group":"device-group-alpha"}'
curl -s -X POST localhost:8765/accept -d '{"group":"device-group-alpha","request_id":"A-1"}'
curl -s -X POST localhost:8765/audit/revoke
curl -s localhost:8765/reconcile | python -m json.tool
```

Linux 实验容器内（工作区挂载为 `/work`，`PYTHONPATH=/work`）同样可运行：

```sh
python -m pytest device_audit/tests -v
python -m device_audit.drill
```

## 验收条款 → 证据映射

| 题面/验收原句 | 自动化证据 |
| --- | --- |
| 临时审计只作用于一个设备组，不写另一个组 | `test_temp_audit_scoped_exactly_to_target_group`、`test_switch_under_backlog...`、drill 的 `temp never contains the other group` |
| 审计范围在服务原 PID 可生效和撤回、可往返 | `test_enable_revoke_round_trips_in_original_pid_with_thread_cleanup`、drill 的 PID 检查与两轮 enable/revoke |
| 常设审计按过去范围工作、公共输出继续齐全 | `test_standing_audit_keeps_historical_scope_through_temp_toggles`、`test_baseline_fanout_contiguous_numbers`、`test_file_outputs_record_both_groups_public_log` |
| 按受理时规则分流；切换积压无串组/漏号/多副本 | `test_switch_under_backlog_has_no_cross_missing_or_duplicate`（含阻塞→撤回→释放的确定性序列、全局/组连续号、逐键唯一、版本对齐、文件对账） |
| 任一路输出变慢，查询 100% 成功，P99 增量 ≤ 15ms | `test_query_sla_with_slow_output[public/standing/temp]`、`test_queries_100_percent_successful_while_output_blocked`、drill Phase 5 |
| 复现并定位 Loguru 误用根因 | `test_naive_mutable_global_filter_can_leak_other_group`（可变全局 filter 确定性泄漏 B 组，对照冻结标志方案） |
| 黑盒服务入口 | `test_http_api_lifecycle_and_query`（绑定不可用时自动 skip）、`device_audit/server.py` |
| 整体端到端可重复 | `test_drill_scenario_passes_and_meets_sla`、`test_drill_cli_exit_code`、`python -m device_audit.drill` |

## 主要 API

```python
from device_audit import DeviceAuditService

svc = DeviceAuditService(
    state_dir="/var/log/device-audit",   # 可选：写 public/standing/temp.jsonl
    standing_groups=("device-group-beta",),  # 常设审计的历史固定范围
    enqueue=True,                        # 每个目的地独立 Loguru 队列+写线程
    sink_delays={"public": 0.0},         # 测试/演练用慢输出注入
)
out = svc.accept("device-group-alpha", request_id="A-1")  # 受理即定快照与编号
scope = svc.enable_temporary_audit("device-group-alpha")  # 同 PID 生效
svc.accept("device-group-alpha")
svc.accept("device-group-beta")
rev = svc.revoke_temporary_audit()                        # 排空后撤回
svc.drain()                                               # 等所有队列写完
report = svc.reconcile()                                  # 缺失/多出/重复/串组/断号
svc.query(destination="temp", group="device-group-alpha") # 纯内存查询
svc.numbers("public", "device-group-alpha")               # [(group_seq, request_id)]
svc.set_output_delay("public", 0.02)                      # 慢输出注入
svc.block_output("temp"); svc.release_output("temp")      # 完全阻塞/恢复
svc.close()
```

## 文件

- `device_audit/rules.py` — 不可变规则快照与版本发布表。
- `device_audit/ledger.py` — 受理/交付账本、查询索引、对账报告。
- `device_audit/sinks.py` — Loguru sink（JSONL + 账本 + 延迟/阻塞注入 + 行解析）。
- `device_audit/service.py` — `DeviceAuditService`：受理、启用/撤回协议、查询、对账、关闭。
- `device_audit/server.py` — 可选 stdlib HTTP 服务。
- `device_audit/drill.py` — 事故重演与验收演练（`python -m device_audit.drill`）。
- `device_audit/pytest.ini` — 包内 pytest 配置，避免宿主环境多余插件的严格告警影响收集。
- `device_audit/tests/test_audit_service.py` — 17 项验收测试（含 3 个慢输出参数化、
  确定性阻塞切换、12 轮并发切换压力、HTTP 端到端；本机沙箱禁止端口绑定时 HTTP 用例自动 skip）。

本实现不修改 `loguru/` 上游源码：所需能力（每 sink 独立 filter、enqueue 队列、
remove 排空）在 28349be 基线已具备；缺陷在服务侧的规则同步与撤回协议，
修复落在 `device_audit/` 包内，因此上游 Loguru 自身测试不受影响。
