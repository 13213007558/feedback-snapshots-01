# 离线队列审计快照：一致读、生命周期与压缩回收验收

对应任务 `SS-261208-W11`（WAL/LSM 并发与崩溃恢复）。本目录是围绕
[`plyvel/audit.py`](../plyvel/audit.py) 的**动态验收场**：不是一次性 CRUD
断言，而是按题目要求真实安排双 writer、后台压缩、压缩中 SIGKILL 对照组，
并采集文件保留/占用、跨进程持久性、回收时延与热键 P99 证据。

## 背景机制（为什么会出现题目中的两个现象）

Plyvel 1.5.1 直接暴露 LevelDB 1.23 的 C++ 生命周期：

- `db.snapshot()` 注册一个序列号快照；`snapshot.iterator(...)` 创建的原生
  迭代器在构造时取得快照序列号并在整个扫描期间固定可见性。
- 原生迭代器同时持有创建时刻的 `Version` 及其表文件句柄；后续压缩安装新
  Version 后，旧 SST 虽已不在当前版本的 `leveldb.sstables` 中，但只要旧
  迭代器还活着，`DeleteObsoleteFiles` 仍把这些文件视为 live，**目录项与
  打开句柄都保留**（本仓库实测：22 个候选文件在压缩后 22/22 保留，
  `lsof` 可见 22 个打开句柄）。
- LevelDB 的过期文件清扫只在压缩/flush/Open 末尾运行。**关闭最后一个游标
  只会释放被钉住的 Version，并不会立刻触发清扫**——所以审计结束后旧文件
  可能一直留在磁盘上，直到下一次压缩。
- 题目中“提前归还快照句柄、尚在读的游标随后返回新值”的反例，发生在
  *分页游标* 自己反复新建迭代器/点读、而快照句柄被提前关闭或绕过的用法
  下（见 `C8_naive_counterexample`，实测 120/120 行读到新一代值）。单个
  原生迭代器本身不会漂移，但应用层的分页生命周期没有被约束。

## 解决方案：`plyvel.audit`

纯 Python、构建在公开 Plyvel API 之上，无需重新编译扩展：

- `SnapshotLease`：一个租约**唯一拥有**一个 `plyvel.Snapshot`；所有审计
  迭代器都从租约创建并登记；`close()` 先关子游标/迭代器、再释放快照，
  幂等（首次返回 `True`，重复关闭返回 `False`），关闭后再读抛
  `RuntimeError`；支持上下文管理器。
- `AuditCursor`：整条审计扫描使用**一个**绑定租约快照的原生迭代器（前缀
  区间由 `start/stop=prefix_bounds(prefix)` 给出），不做逐页重建，因此
  每一行都属于同一个冻结世代；`close()` 同样幂等，租约关闭会连带关闭游标。
- `LeaseRegistry`：线程安全的在途租约登记与 `wait_drained()`，用于确认
  “所有旧游标收完”。
- `reclaim_candidates()`：游标全部关闭后，对审计区间做一次有界
  `compact_range` 触发 LevelDB 过期文件清扫，并轮询候选文件消失， deadline
  默认 2 秒；返回 sweep/wait 时延。
- `OfflineAuditQueue`：离线队列键布局（`queue:msg:*`、热键 `queue:hot`、
  同步确认写 `conf:*`）与热读路径，供场景与测试使用。

最小用法：

```python
import plyvel
from plyvel.audit import audit_scan, reclaim_candidates, prefix_bounds

db = plyvel.DB("/var/lib/queue.db", create_if_missing=True)
prefix = b"queue:msg:"
with audit_scan(db, prefix=prefix) as cursor:   # 租约随上下文持有
    for key, value in cursor:                   # 全程同一快照
        audit_one(key, value)
# 退出时游标与快照已按正确顺序关闭；随后触发回收并等待候选文件消失
# reclaim_candidates(db, db_path, candidates, ranges=[prefix_bounds(prefix)], timeout=2.0)
db.close()
```

## 运行验收

```sh
# 完整场景（约 1 分钟，产物写入 verify/ 与 $TMPDIR/plyvel-audit-acceptance）
.venv/bin/python verify/audit_acceptance.py --scale full
# 或： ./verify/run.sh full
# 快速冒烟（约 10 秒）
.venv/bin/python verify/audit_acceptance.py --scale smoke
```

可选参数：`--workdir DIR`（数据库与崩溃日志）、`--report PATH`、
`--markdown PATH`、`--skip-crash`。退出码 0 表示全部判据通过。

单元/集成测试（9 项，覆盖生命周期与回收机制）：

```sh
.venv/bin/python -m pytest test/test_audit_snapshot.py -o addopts="" -q
.venv/bin/python -m pytest -o addopts="" -q   # 含上游 55 项，共 64 项
```

## 判据与脚本检查项对应

| 题目验收要求 | 检查 ID | 取证方式 |
| --- | --- | --- |
| 为已有迭代读提供一致快照 | `C1_consistency` | 快照后双 writer 写 G1/G2、删除半数键并压缩；慢游标 1600 行逐行比对冻结 G0 值，要求 `rows=1600/1600, anomalies=0` |
| 关闭/重复关闭行为清楚 | `C2_close_semantics` | 游标与租约各关闭两次（返回值 `True/False`）、关闭后 `next/get` 抛 `RuntimeError`、租约关闭连带关闭子游标、registry 排空 |
| 双 writer | `C1/C3/C6` | 两个线程各自完成同步确认写、分奇偶分区更新/删除、队列 publish/ack；崩溃对照组同样双 writer 线程 |
| 一次后台压缩 | `C4_candidate_retention` | 游标读到 25% 时由独立线程执行**一次** `compact_range(audit:` 区间；采样目录并在压缩完成后核对候选集 |
| 压缩中异常结束对照组 | `C6_crash_control` | `roles.py crash-worker` 运行双 writer+一次压缩；驱动检测到新 SST 输出与旧候选共存的“压缩中”签名后 `SIGKILL`（要求返回码 `-9`、无 `done` 标记），失败自动重试至多 3 次 |
| 核对候选保留 | `C4` / `C6.kill_directory` | 正常组：压缩后 `22/22` 候选仍在目录且 `lsof` 见 22 个打开句柄；崩溃组：kill 瞬间旧候选与新输出文件共存 |
| 重开视图 | `C3` / `C6.readback` | 独立 `roles.py readback` 子进程以 `paranoid_checks=True` 重开，全量迭代扫描无损坏，再做恢复压缩 |
| 文件占用 | `C4.open_candidate_handles`、`C6.holders_after_*` | `plyvel.audit.find_open_table_files`（`lsof +D`，Linux 回退 `/proc/*/fd`）；崩溃进程死后与重开进程退出后均无持有者 |
| 已确认写在新进程可读 | `C3` / `C6` | 每条确认写 `sync=True` 并写 JSONL 收据；新进程逐条比对 base64 键值，要求 `missing=0,mismatched=0`（完整规模各 300 / 600 条） |
| 收完旧游标后 2 秒内释放可回收文件 | `C5_reclaim_deadline` | 租约关闭打点后执行回收清扫并 10ms 轮询候选消失；完整实测 `close->gone ≈ 0.07s`，阈值 2.0s，且残留打开句柄为 0 |
| 热键读取 P99 增幅 ≤ 25% | `C7_hotkey_p99_overhead` | 独立安静库，3 轮 × 12000 次：裸 `DB.get` vs 租约快照 `lease.get` 的 P99 比值；完整实测中位数 ≈ 1.08（最差轮 1.083），阈值 1.25 |
| 动态反例可被观察 | `C8_naive_counterexample` | 复现“提前归还快照句柄→后续分页走活库”，实测 120/120 行漂移，证明场景对该缺陷敏感 |

## 产物

- `acceptance-report.json`：最近一次 full 运行的机器可读结果（环境、每项
  通过状态、全部指标与崩溃证据）。
- `ACCEPTANCE_REPORT.md`：同一次运行的人类可读报告。
- 运行目录（默认 `$TMPDIR/plyvel-audit-acceptance/`）：各组 LevelDB 数据
  库、`candidate-receipts.jsonl`、`crash-control/attempt-*/worker.log` 与
  标记文件，可手工用 `.venv/bin/python verify/roles.py readback ...` 复查。

## 环境说明

在 macOS arm64 + Python 3.12 + Homebrew LevelDB 1.23 + 本仓库已编译的
`plyvel/_plyvel...so` 上验证；脚本仅使用标准库、`plyvel` 与系统 `lsof`
（缺失时 Linux 自动回退 `/proc` 扫描）。崩溃组使用 `SIGKILL` 真实杀进程，
不需要任何特权或本地端口。
