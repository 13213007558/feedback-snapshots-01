# 验证记录（FB-20261209-SS-T03）

## 已通过（本会话沙箱内可执行）

* 离线单测 + 全流程替身演练（确定性，连跑 3 次结果一致）：
  `.venv/bin/python -m pytest tests/test_bitfield_cutover.py tests/test_bitfield_cutover_drill_sim.py -q -o addopts=""`
  → `19 passed, 3 skipped`（3 个 Redis 集成用例在无 `LAB_OLD_HOST` 时跳过）。
  `test_bitfield_cutover_drill_sim.py` 用内存 Redis 替身执行**真实** `Drill`/`Router`/
  对账/报告代码与等价 Lua 语义，5 秒内完成 old→new→old 两轮切换，10 项验收门全过：
  两端 41/41 设备键与预言机字节一致、10665 条回执 0 mismatch、storm 12 个编号仅 12 条
  native 日志、重送与 48 并发 burst 全 duplicate、零失败、吞吐比 0.9356 ≥ 0.85。
* 随包 `APPLY_LUA` 原文在 LuaJIT（lupa）下用 Python BITFIELD 预言机作为
  `redis.call`  shim 执行：applied/duplicate/fenced、`FAIL` 返回 `null` 且后续操作
  继续、`OVERFLOW SAT/WRAP` 编码、幂等回执与 XADD 全部 `ALL_PASS`。
* `ruff check bitfield_cutover tests/test_bitfield_cutover.py tests/test_bitfield_cutover_drill_sim.py`
  → All checks passed；`ruff format` 已格式化新文件；`py_compile` 通过。
* 夹具故障前的真实 Redis 7.4.12（`LAB_OLD_HOST/LAB_NEW_HOST` 两个独立容器）探测已确认：
  `INCRBY` 回执为新值、`SET` 回执为旧值；`OVERFLOW FAIL` 越界操作回 `nil` 且不写入、
  同命令后续操作仍执行；Lua 中 `false→cjson.null` 归一化正确；32 线程并发同一
  `req_id` 的原子脚本结果为 1 applied / 31 duplicate，最终只加一次。

## 待夹具恢复后执行（真实双 Redis + 多容器）

本会话后半段，共享 Lima 夹具（`sysstore` / nerdctl，guest 内
`~/.local/share/nerdctl`）磁盘满，所有 `.feedback/lab.py` 请求在创建容器前即报
`no space left on device`（24 次轮询、约 32 分钟均失败，且 17:50 后同机其他任务的
`.lab` 也无成功结果，属夹具级故障）；本 Agent 的 Seatbelt 沙箱禁止连接 Lima/Docker
Unix socket 与本机 TCP，无法自行清理 guest 磁盘。

夹具恢复后（宿主侧通常需要清理 guest nerdctl 数据，例如
`limactl shell sysstore -- nerdctl container prune -f && nerdctl network prune -f`
并清理 `~/.local/share/nerdctl/filesystem-ops/*.in-progress`，必要时重建
`feedback-sysstore:20261210` 与 `redis:7.4-alpine` 镜像），在仓库根目录执行：

```sh
# 最快真实链路：边界矩阵 + 并发幂等 + 迁移自检
python3 .feedback/lab.py --peers 1 --seconds 120 -- \
  python3 -m bitfield_cutover.scenario --mode selftest
# 验收形态：3 个并发写入容器、快速完整两轮切换
QUICK=1 PEERS=3 LAB_SECONDS=220 bin/bitfield_cutover_drill
# 完整时间线（8 写线程/peer，默认限速 300 批次/秒/peer）
PEERS=3 LAB_SECONDS=240 bin/bitfield_cutover_drill
```

成功标志：stdout 末尾 `BITFIELD_CUTOVER_RESULT=PASS`、进程退出 0，
产物在 `bitfield_cutover/evidence/<LAB_EXPERIMENT>/report.json|report.md`
（10 项检查全 true，吞吐比 ≥ 0.85）。
