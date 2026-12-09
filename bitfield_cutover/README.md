# FB-20261209-SS-T03 — 跨 Redis 切换保持位字段运算回执

设备计量把几种短计数（`u16 total @bit0`、`u8 alarm @bit16`、`u8 batch @bit24`、
`signed i8 @bit32`）打包在**每个设备编号一个 Redis 字符串键**
`bfc:<experiment>:meter:<device>` 里。一个业务批次是一条带唯一 `req_id` 的
`BatchRequest`，内含同一键上的 1–4 个 `BITFIELD` 操作（`SET/INCRBY/GET`，
每个写操作可带 `WRAP/SAT/FAIL` 越界策略）。

本包给出题目要求的正确协议与可重复验收演练：

* **逐操作回执语义**：`SET` 回执是写前旧值，`INCRBY` 回执是按越界策略解析后的
  新值，`OVERFLOW FAIL` 的越界操作回执 `null` 且不写入、同命令后续操作仍执行。
  包内 `schema.py` 是独立的纯 Python 位字段预言机，按 Redis 的 MSB-first 位序、
  补码与三种溢出规则逐条顺序求值；演练把 Redis 真实回执、预言机预测、
  回读字节三方对账。
* **同一编号重送只生效一次**：`store.py` 的 `APPLY_LUA` 在**一个原子脚本**里完成
  幂等检查 → 围栏检查 → `BITFIELD` → 存回执 → 追加受理日志。并发重送同一
  `req_id` 时只有一个 `applied`，其余全部返回首份规范回执（测试与演练含 64/192
  并发重送）。
* **切换/切回保持每个编号的位字段语义**：不做“拷贝最终字节”，而是按受理日志
  **原样重放规范操作序列**。切换用服务端围栏（fence）+ 有序管线 drain +
  切换闸门保证无快照后丢失、无顺序错乱；每次切换前清除入端上一轮遗留的围栏。
  时间线：`baseline → boundary → storm → cutover_1(old→new) → steady(new)
  → cutover_2(new→old) → tail(old)`，两个方向各一次。
* **健康流量零失败 + 吞吐 ≥ 单端 85%**：多 peer 容器 × 多写线程持续打流，
  控制器汇总各轮请求数与窗口，输出 baseline 与切换窗口的批次/秒比值并设门。

## 运行方式（Linux 实验室夹具，两个独立 Redis 7.4）

仓库根目录执行（`.feedback/lab.py` 会创建全新的 `old`/`new` 两个 Redis 容器，
并把本工作树挂到容器 `/work`，`PYTHONPATH=/work` 直接使用本仓库的 redis-py 与本包）：

```sh
# 最快的机制自检：边界矩阵 + 并发幂等 + 一次迁移，单 peer，约 15–30s
python3 .feedback/lab.py --peers 1 --seconds 120 -- \
  python3 -m bitfield_cutover.scenario --mode selftest

# 单 peer 缩短时间线的完整切换/切回演练（本机迭代用）
python3 .feedback/lab.py --peers 1 --seconds 180 -- \
  python3 -m bitfield_cutover.scenario --quick

# 验收形态：3 个并发写入容器 × 每容器 4 写线程，完整时间线
bin/bitfield_cutover_drill                 # PEERS=3 QUICK 未设，LAB_SECONDS=240
QUICK=1 PEERS=3 bin/bitfield_cutover_drill # 3 peer 快速验收，约 1 分钟
```

每个 peer 容器带 `LAB_PEER=0..N-1`、`LAB_PEERS=N`、`LAB_EXPERIMENT=<tag>` 与
`LAB_OLD_HOST/PORT`、`LAB_NEW_HOST/PORT`。peer 0 是控制器；所有 peer 跑相同的
轮次协议，控制面键在 OLD 端 `bfc:<exp>:ctl:*`。

写流量按 peer 限速以保护夹具中 192 MiB 的 Redis 容器（`--rate-per-peer`，
实验室默认 quick=200、full=300 批次/秒/peer；传 `0` 为不限速）。吞吐门是
**同负载形状下切换窗口相对稳定单端基线的比值**，与绝对速率无关。

产物写入 `bitfield_cutover/evidence/<LAB_EXPERIMENT>/`（挂载回工作树）：

* `report.json` / `report.md` —— 10 项验收检查、吞吐、逐设备对账、回执 mismatch；
* `boundary.json` —— 两端各 13 个边界用例的 Redis 回执/预言机/回读明细；
* `timeline.json` —— 就绪、矩阵、两次切换围栏与 drain 计数、最终 drain；
* `peer-<n>.json` —— 每个容器的分轮计数、去重/围栏/模拟丢回执/错误样本。

成功时标准输出末尾打印 `BITFIELD_CUTOVER_RESULT=PASS`，控制器进程退出码 0；
任一验收门失败打印 `FAIL` 且退出码 1（`lab.py` 汇总各 peer 退出码）。

## 离线测试（无需 Redis）

```sh
.venv/bin/python -m pytest tests/test_bitfield_cutover.py tests/test_bitfield_cutover_drill_sim.py -q -o addopts=""
```

* `tests/test_bitfield_cutover.py`：21 个用例，覆盖溢出/补码/多操作顺序、
  wire token 构造、负载编号唯一性；3 个真实 Redis 集成用例在存在
  `LAB_OLD_HOST` 时自动启用（可在实验室容器内 `python3 -m pytest ...` 运行）。
* `tests/test_bitfield_cutover_drill_sim.py`：用内存 Redis 替身执行**真实的
  Drill/Router/对账代码**与等价 Lua 语义，5 秒内跑完整两轮切换并断言全部验收门。

## 代码地图

| 文件 | 职责 |
|---|---|
| `schema.py` | `FieldSpec`/`BitPacker`、WRAP/SAT/FAIL 与 `SET`(旧值)/`INCRBY`(新值) 回执预言机、序列重放 |
| `protocol.py` | `Op`/`BatchRequest` 规范信封、`tokens()` 生成最小 `OVERFLOW` 序列、JSON 序列化 |
| `store.py` | `Endpoint`（原子 `APPLY_LUA`、日志、幂等回执、围栏、控制面、管线 replay）、`Router`（缓存路由 + 围栏/歧义重试 + 切换闸门）、`drain_replay` |
| `boundary.py` | 13 个确定性边界用例，两端独立三方对账 |
| `workload.py` | 并发写线程负载（边界偏置）、跨 peer 相同 `req_id` 的 storm |
| `reconcile.py` | 规范段顺序重建、逐设备字节/逐请求回执对账、重送与并发 burst 探针、吞吐门、报告 |
| `scenario.py` | 多 peer 轮次编排、控制器时间线（两次切换）、指标聚合、`drill`/`selftest` CLI |

## 与题目验收条款的对应

1. **两个独立 Redis + 并发写入进程**：夹具 provision `old`/`new` 两个 Redis 7.4
   容器；`--peers 3` 起三个独立容器，每容器多写线程；报告记录两端地址与版本。
2. **切换和切回保留每个编号原本的位字段语义**：fence + 有序日志重放 + 切换闸门，
   `CANONICAL_SEGMENTS` 按时间线重建全局顺序；`41/41` 设备键在两端与预言机字节一致。
3. **越界结果、返回旧值、实际写入相互对应**：`boundary.json` 每个用例同时记录
   `redis_reply/oracle_reply/expected_reply` 与 `redis_fields/oracle_fields` 和 raw hex；
   全量 `receipts_checked` 与 `home_mismatches/replica_mismatches` 均为 0。
4. **同一编号重送只生效一次**：Lua 原子幂等 + storm（3 peer × 12 id × 16 并发）
   服务端只有 12 条 native 日志；终态抽样 16 个请求双端重送 + 48 并发 burst 全 duplicate。
5. **健康流量零失败**：`PeerCounters.failures` 与各 peer 错误样本聚合为 0；
   模拟的丢回执（确定性 ~2%）经同 `req_id` 重放走 duplicate 路径恢复，单独计数。
6. **窗口吞吐 ≥ 稳定单端 85%**：同一批 peer/线程数、同一负载形状下
   `ratio = (cutover_1+cutover_2 请求数)/(两段时长) / baseline rps`，门限 0.85。

> 说明：演练内置的“丢回执”是在客户端边界确定性模拟应答丢失（服务端已提交），
> 用来覆盖歧义结果后的幂等重送；真实网络断连/超时由 `Router` 的重试与同一
> `req_id` 去重保证同一语义。
