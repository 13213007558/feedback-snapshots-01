# GEO 空间索引迁移：双侧查询一致性验证（SS-261208-T17）

车辆索引建在 Redis GEO（底层是有序集合，成员名必须是**车辆编号**）。本包用
**两台相互独立的 Redis 7.4 实例（old / new）+ 两个读写负载容器**，在一次性
私有实验网络中真实执行一次区域索引切流，并把每一次圈选结果与「已确认提交
时间线」独立重建出的地点逐条核对。

它不是对 `redis/` 客户端库的改动，而是一套可复跑的端到端验证工程；被测
客户端就是本 worktree 里的 redis-py（实验室容器以 `PYTHONPATH=/work` 直接
导入 `/work/redis`），服务端是 fixture 拉起的 `redis:7.4-alpine`。

## 被测的正确切流协议

题目里的三类故障都对应明确的根因，验证程序按正确协议实现并逐项断言：

1. **同坐标、不同编号的两辆车**：GEO 成员用车辆 ID（`CAR-TWIN-A` /
   `CAR-TWIN-B`），坐标相同也只是两个成员。若错误地用坐标串当成员，第二次
   `GEOADD` 会覆盖第一个，附近查询漏车。自检里故意复现该错误写法，验证判据
   能抓到（mutation `coordinate-as-member`）。
2. **穿过交界的车 / 离开区域的旧位置**：每次位置发布都走
   `GEOADD key lon lat <vid>`（按 vid  upsert），并立刻 `GEOPOS` 读回确认；
   切流窗口采用双写（old 主、new 镜像，随后 new 主、old 镜像），迁移时从
   old 在线索引 `ZRANGE + GEOPOS` 全量导出再回放 new，并做成员/坐标 parity。
   移动后的新车位进入提交时间线，宽查询与贴边小查询都按最新已确认位置判定；
   故意只迁移旧快照、不回放移动的 mutation 会被判据抓到（`stale-snapshot`）。
3. **下线与回切重叠**：下线 = 对 GEO 键 `ZREM <vid>` 并 `GEOPOS` 确认消失；
   一次 `W-RB` 下线与 `NEW -> OLD` 回切在两个线程里并发（负载容器同时持续
   读写），回切后用完整时间线对 old/new 做 reconcile（缺则补、多则删），再
   在回切后的权威侧核对。只迁移快照、不回放 `ZREM` 的 mutation 会被抓到
   （`missing-removal`）。

## 场景与判据

地理模型以北京附近一点为区域中心 `C`，服务圆半径 1000 m；边界正东点 `E`
（距 `C` 1000 m）作为贴边小查询圆心。oracle 用 haversine 独立计算，并在
运行时用活的 `GEODIST` 标定地球半径，与 Redis GEO 对齐到亚米级；所有边界
见证车都留有 ≥20 m 余量，避免 geohash 编码歧义。

| 检查 | 查询 | 半径 | 断言 |
|---|---|---|---|
| `broad-5km` | 宽查询，中心 `C` | 5000 m | 结果集合 == 时间线在该 seq 的期望集合；无重复车辆 |
| `edge-hug-150m` | 贴边小查询，圆心在边界点 `E` | 150 m | 跨边界见证车按**当前**车位出现/消失，坐标误差 ≤3 m |
| `twin-60m` | 同坐标双车 | 60 m | 恰好返回 `CAR-TWIN-A` 与 `CAR-TWIN-B`，各一项 |
| `rollback-120m` | 回切/下线车周边 | 120 m | 下线提交后两侧及回切后 old 均不含 `W-RB` |
| `leave-old-250m` | 旧车位小圈 | 250 m | `W-LEAVE` 移到 7 km 外后不再被旧圈返回 |
| by-id | `GEOPOS` 按编号查见证车 | — | 每个 W-*/TWIN 编号的坐标/缺席与时间线一致 |

检查点顺序：`CP-00-seed/old` → `CP-01-pre-switch/old`（切换前发布的
`W-PRE` 等）→ 迁移 parity → 双写窗口 `CP-02-dual-old` 与
`CP-02-dual-new`（新侧试切一致）→ 切到 new 后 `CP-03-post-switch-new`
（切换后发布的 `W-POST`）与 mirror-old → 下线/回切重叠 →
`CP-04-offline-mirror-new` → 回切后 `CP-05-after-rollback-old/new`。

每一条查询都断言：期望集合 == 实际集合（`missing`/`extra` 为空）、
`len(ids) == len(set(ids))`（每车最多一项）、重复 ID 列表为空、返回坐标与
提交坐标一致。任何一条失败，编排进程以退出码 1 结束。

**写入零失败**：编排器的全部确认写与负载容器的持续读写分别计数，汇总
`attempts/confirmed/failed`；总失败数必须为 0。负载容器（`LAB_PEER>=1`）
按共享 `evidence/control.json` 的 `authority/dual/stop` 路由，对私有
`cv:load:*` 键做 120 车随机游走写入 + 周期圈选读，统计写入/读取失败与
延迟。

**P99**：独立键 `cv:stress:fleet500` 固定 500 台车，40 次预热后测量 500 次
混合半径圈选（100–5000 m，`WITHDIST/WITHCOORD`，端到端 redis-py 调用耗时），
old/new 两侧各自计算 P50/P95/P99，门限 **P99 ≤ 80 ms**。

## 运行方式

### 1. 隔离 Linux 实验室（本任务的验收环境，两台独立 Redis + 负载容器）

在被 lab worker 监视的准备好的 worktree 根目录（含 `.feedback/lab.py`）：

```sh
./cutover_verify/run_lab.sh            # peers=2：1 编排 + 1 负载，seconds=240
PEERS=3 ./cutover_verify/run_lab.sh    # 1 编排 + 2 负载
./cutover_verify/run_lab.sh smoke       # 仅连通性与 GEO 形状探针
```

`lab.py` 每次调用创建全新实验：`fs<hex>` 私有 internal 网络、`fs<hex>-old`
与 `fs<hex>-new` 两个 `redis:7.4-alpine` 容器（环境变量
`LAB_OLD_HOST/PORT`、`LAB_NEW_HOST/PORT`），以及 `--peers` 个挂载同一
worktree 到 `/work` 的客户端容器；同一条命令在每个 peer 容器里执行，靠
`LAB_PEER`（0=编排，≥1=负载）与 `LAB_EXPERIMENT` 区分角色和代次。

> 本次 attempt-002 的会话工作区是 `jobs/74756/workspace-002`，而批次 lab
> worker 固定监视 `jobs/74756/workspace/.lab` 并把该目录挂为客户端 `/work`。
> 因此实际执行时把本包同步到被监视的 `workspace/cutover_verify/`，并把请求
> JSON 写入 `workspace/.lab/<32hex>.request`（与 `.feedback/lab.py` 同构），
> 轮询同名 `.result`；证据与日志再回拷到 `workspace-002/cutover_verify/evidence/`。

### 2. 本机 Docker Compose 复现

```sh
docker compose -f cutover_verify/docker-compose.yml up \
  --abort-on-container-exit --exit-code-from verifier
```

起 `redis-old`、`redis-new`、`verifier`（LAB_PEER=0）、`load`（LAB_PEER=1）
四个容器；verifier 退出码即验收结论。纯逻辑 oracle 可在无 Redis 时自检：

```sh
PYTHONPATH=<repo-root> python -m cutover_verify.test_oracle
```

## 证据产物（`cutover_verify/evidence/`）

- `report.json`：完整机读报告——环境与 Redis 版本、标定半径、全部检查点
  逐条结果、迁移/回切 parity、三个 mutation 判据、两侧 P99、写计数、负载
  统计、完整提交时间线、各道闸门布尔值与 `overall_pass`。
- `summary.txt` / `orchestrator.log`：人读结论与带时间戳的过程日志。
- `commits.jsonl` / `ledger.json`：只含**已确认**提交的时间线（seq、车号、
  publish/offline、阶段、时间戳），是 oracle 的唯一事实来源。
- `control.json`：编排器写给负载容器的路由/停止控制（原子替换）。
- `load-stats-peer<N>.json`：每个负载容器的写/读计数、失败与延迟。

最终 stdout 以 `VERIFICATION ... PASS/FAIL` 与 `REPORT_JSON=...` 收尾；
进程退出码 0 当且仅当所有闸门通过。

## 最新一次实验室运行结果（2026-12-08 UTC，run `fsc7839301007444f7`）

在批次隔离 Linux 实验室以 `peers=2` 真实执行（请求回执
`jobs/74756/workspace/.lab/c7839301007444f7ae3580b6a9c8fa2f.result`，
lab 顶层退出码 0、两个 peer 退出码均为 0）：

- 拓扑：两台独立 `redis:7.4.12` 容器，old=`10.4.1.2:6379`、
  new=`10.4.1.3:6379`，位于一次性私有 internal 网络；客户端容器
  Python 3.13.5，导入 `/work/redis`（redis-py 8.2.0）；peer0 编排、
  peer1 为 120 车随机游走读写负载容器。
- 一致性：9 个检查点 × 5 类圈选 + 按编号 `GEOPOS`，共 **45 条断言全部
  PASS**；所有结果集均无重复车号（每车最多一项）；查询坐标与时间线提交
  坐标最大偏差 0.28 m。
- 时间线独立核出的关键计数：双写移动后宽查询期望 507（`W-LEAVE` 已到
  5 km 外）；`W-RB` 下线后 rollback 小查询 3→2，回切后 old/new 一致；
  同坐标双车小查询恒为 `CAR-TWIN-A`+`CAR-TWIN-B` 两项。
- 写入零失败：编排器 2028 次确认写（含 500 车种子与压测建键）0 失败；
  负载容器 12600 次写 + 324 次读 0 失败（合计 **14628 次写零失败**），
  负载读 P99 0.446 ms。
- 迁移/回切 parity：after-migration 与 final 均 508=508 成员，坐标最大
  漂移 0.134 m，reconcile 修复数为 0。
- 判据有牙齿：坐标当成员、只迁旧快照、不回放 `ZREM` 三个故意复现的缺陷
  分别被验证器捕获 `[True, True, True]`。
- 500 车圈选 P99：new **1.231 ms**、old **1.157 ms**（门限 80 ms，
  余量约 60 倍；500 次测量 + 40 次预热，含 `WITHDIST/WITHCOORD` 与
  redis-py 编解码）。
- 七道闸门（检查点全过、两侧写零失败、负载零失败、变异可检出、P99 达标、
  parity 通过、无致命错误）全 true，`evidence/report.json` 的
  `overall_pass=true`，编排进程退出码 0。

迭代痕迹：首次完整运行 `fsf17a5c0e9b2d4f6a` 的 45 条场景断言已全绿，
仅报告闸门把 reconcile 记录（无 `parity_ok` 字段）误计入 parity 闸门；
修正闸门聚合（只统计真正的 parity 报告）后，`fsc7839301...` 全绿。
两次运行的完整终端输出与原始 lab 回执保存在
`evidence/lab-receipts/` 与批次邮箱 `.lab/*.result`。

