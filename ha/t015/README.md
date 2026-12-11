# T015 — Que 行版本接管后的可领取性证据

本题在两个相互独立的 PostgreSQL（lab 的 `LAB_OLD_HOST` / `LAB_NEW_HOST`）上复现
Que `que_jobs.job_schema_version` 行版本契约在在线切流/回退中的两类故障，并验证修复。

## 契约背景（来自 Que 2.0 升级说明）

- `Que.job_schema_version`（`lib/que/version.rb`）是**行格式版本**：Que 1.x 写入 `1`
  （关键字参数在 `args` 内），Que 2 写入 `2`（位置参数在 `args`、关键字在 `kwargs`）。
- 领取 SQL（`lib/que/poller.rb`）与 NOTIFY 路由（migration 5 触发器）按该标志隔离世代；
  `que_lockers.job_schema_version` 登记 locker 能服务的世代。
- 官方平滑升级路径是保留 Que 1.x locker 排空全部 v1 行；默认严格同版本匹配必须保留
  （`spec/que/locker_spec.rb` 的 999_999 用例）。

## 本次修复

1. `Poller` 的版本过滤从加载期插值的等值改为参数化集合 `job_schema_version = ANY($4::integer[])`，
   新增 `claimable_versions:` / `takeover_versions:`，`Locker` 透传
   `claim_versions:` / `takeover_versions:`；默认集合仍是 `[Que.job_schema_version]`，行为不变。
2. 受控接管：新代 poller 可显式声明领取旧版本，并在**持有咨询锁的同一连接**上把被领旧行
   原子改盖为当前有效版本（`SQL[:takeover_job_schema_version]`），使旧代严格谓词随后不再
   命中——消除回退重叠窗口中一批同时被两世代视为可领。
3. 新增 `Que::Utils::VersionContract`（`Que.job_version_backlog` /
   `locker_schema_versions` / `uncovered_job_versions`）：按实际行版本给出积压与在册
   locker 世代，让“总数正确但整组无人可领”可见。
4. 兼容演练镜像内的 `json` gem 3.x（移除了 `JSON.parse(create_additions:)` 关键字）：
   `Que::Utils::JSONSerialization` 按 `JSON::VERSION` 决定是否传 `create_additions: false`，
   否则 Poller 结果中 jsonb 列的反序列化会在领取热路径直接抛错。旧版 json 行为不变。

## 演练拓扑（`drill.rb`）

- OLD 库：旧代库（`ha/t015/legacy_lib` 为 pristine HEAD lib 且 `job_schema_version=1`），
  旧代 locker `old-v1` 排空旧流。
- NEW 库（目标）：先只有严格 v2 locker，预置 24 条 flag=1 的 `seed` 组 → 复现饿死与
  版本覆盖缺口；随后挂旧代 v1 locker，就绪门关闭时作业被调用但重试、零成功回执，
  开门后 24 件各完成一次且行版本均为 1。
- 回退三段：`rb-old`（旧代自然结束）、`rb-take`（停旧代后新代接管，12 行原子改盖为 2）、
  `rb-over`（两代同时轮询同一 16 行批次，关闭 NOTIFY 强制周期竞争，断言每件仅一次产物）。
- 三个独立生产者进程持续提交：`writer-old`（旧代 Que→OLD，flag1）、`writer-new`
  （修复版 Que→NEW，flag2）、`writer-mix`（原生 PG 同时提交两库）。
- 健康短写：编排器内原始 HTTP 服务 `/health`，每次在 NEW 做一条小 INSERT；
  静默基线与全负载窗口各测 P95，断言涨幅 < 60 ms、零失败。

## 运行

在宿主机工作区执行（`.lab/lab.py` 会起一对全新 OLD/NEW postgres 与挂载 `/work` 的客户端）：

```bash
python3 .lab/lab.py --seconds 240 -- bash ha/t015/run.sh
```

仅跑契约测试：

```bash
python3 .lab/lab.py --seconds 120 -- ruby -I/work/lib ha/t015/version_contract_test.rb
```

先快速验证两种 locker 角色（旧代严格版 / 修复版接管策略）能注册并优雅停止：

```bash
python3 .lab/lab.py --seconds 120 -- bash ha/t015/smoke_roles.sh
```

产物：`ha/t015/evidence/result.json`（全部指标与 checks）、`ha/t015/evidence/report.md`、
`ha/t015/run/logs/*.log`、`ha/t015/run/writer-*.jsonl`。

## 验收映射

- C1 三路持续提交两独立库、零提交错误；
- C2 领取/盖章符合实际有效行版本（含接管改盖证据）；
- C3 合法旧工作（seed、rb-old、OLD 健康流）自然结束；
- C4 未就绪处理者有尝试记录但无成功回执；
- C5 健康短写 P95 涨幅 < 60 ms；
- C6 重叠批次无死工作、无重复产物（`exec_count` 全为 1）。
