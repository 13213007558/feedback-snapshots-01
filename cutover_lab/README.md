# 服务端游标交接：快照身份与续取边界（SS-261208-T25）

一个汇总进程用 SQLAlchemy 的服务端结果游标（PostgreSQL 命名游标 +
`stream_results` / `yield_per`）把 `export_items` 序列边读边写下游；
期间 OLD 库向 NEW 库做在线切流：写入在切换后持续落到 NEW，OLD 上仍有
未走完的游标，另有客户端拿着此前签发的续读位置回来。

本目录是该场景的**参考实现 + 可执行验收脚本**，全部在题目提供的 Linux
实验环境（`.feedback/lab.py` 拉起的两个 PostgreSQL 17 容器 `old`/`new`
+ 最多 4 个共享 `/work` 的独立客户端容器）中运行。

## 核心机制

- **确定视图身份 `ViewBinding`**（`tokens.py` / `views.py`）：每个导出视图
  绑定 `view_id`、写代际 `generation=old|new`、物理集群身份
  `pg_control_system().system_identifier`（两库必然不同）、`pg_export_snapshot()`
  导出的可复用快照 id、有序键 `(sort_key ASC, id ASC)` 与内容指纹。
- **快照 keeper**（`views.py` / `worker.py keeper`）：独立长驻进程持有
  `REPEATABLE READ` 事务并导出快照；任何导出/续读进程用
  `SET TRANSACTION SNAPSHOT '<id>'` 挂到**同一个确定视图**，因此切换期间的
  新增/删除对在途读不可见。
- **SQLAlchemy 服务端游标**（`stream.py`）：
  `stmt.execution_options(stream_results=True)` + `Result.yield_per(batch)`，
  psycopg3 实际创建 `psycopg.ServerCursor`（物理名形如 `c_<ctx>_<n>`），
  每批 256/512 行，不 `fetchall`、不在单流内累积全量。
  `CursorRegistry` 以 `(generation, view_id, stream_id)` 登记游标名，
  跨代际物理名绝不复用；续读令牌**不携带物理游标名**，恢复时一律新开游标。
- **续读令牌 `CLT1.<payload>.<sig>`**（`tokens.py`）：HMAC-SHA256 签名，
  载荷含视图绑定与最后一个已交付键 `(sort_key, id)`、已交付行数、批次。
  恢复时先连目标库取 `system_identifier` 并校验代际/集群，再查锚点表，
  全部通过后才用行构造器键集寻位
  `WHERE (sort_key, id) > (:sk,:id) ORDER BY sort_key, id` 续取。
- **失效位置明确分类**：`MALFORMED_TOKEN` / `BAD_SIGNATURE` /
  `VIEW_BINDING_MISMATCH` / `UNKNOWN_VIEW` / `BOUNDARY_INVALID`，
  CLI 拒绝时退出码 `3` 并写 `TOKEN_REJECTED`。
- **零重号零缺口审计**（`audit.py`）：审计端通过同一快照独立流式读取规范
  序列，与下游 JSONL 产物（含“首段 + 重载续段”拼接）逐行比对并计算
  SHA-256、重复 id、顺序回退、双侧余行。
- **内存计量**（`memory.py`）：`tracemalloc` 峰值 + `/proc` RSS 采样；
  验收另跑 10 万行专用流，阈值 12 MiB。

## 场景编排（`verify.py`）

三种角色，可用三种拓扑运行，代码路径完全相同：

| 角色 | 进程/容器 | 职责 |
| --- | --- | --- |
| writer (`--role writer`, LAB_PEER=0) | 独立写容器 | 建表、OLD 播种 12000 行（`sort_key=(id*13+5)%12`，大量同序键）；OLD 阶段插入 2.5k+、按计划删除；切流屏障处用 REPEATABLE READ 一致拷贝 OLD→NEW 并比对指纹；NEW 阶段持续插入 3.5k+ / 删除 |
| export (`--role export`, LAB_PEER=1) | 独立读/汇总容器 | 启动 OLD(NV0,V1,V2)+NEW(V3) 快照 keeper；V0 长游标节流跨切流；V1 全量；V2 读 4000 行后**进程退出模拟平滑重载**，新进程凭令牌挂同一快照键集续完；另一个晚到客户端取 V2 早期令牌读后缀；V3 新代际全量 + 中途令牌续读 |
| verifier (`--role verifier`, LAB_PEER=2) | 独立校验容器 | W1–W4 写入/迁移判据；A0–A5 序列哈希比对；B1 边界连续性；N1–N7 令牌矩阵与跨库键碰撞实证；C1–C2 游标名隔离与 ServerCursor 实证；M1–M2 12 MiB 内存判据；写 `verdict.json` / `verdict.flag` |

协调文件全部在共享工作树：
`cutover_lab/.runtime/<LAB_EXPERIMENT>/`（`boot.flag`、`cutover.flag`、
`export_done.flag`、`verdict.flag`、`views/*.json`、`tokens/`、`parts/*.jsonl`、
`reports/*.json`、`logs/`、`verdict.json`）。

## 运行方式（在仓库根目录、宿主 Python 3 执行）

单容器、进程级并发（最快自检，约 1–2 分钟，含排队）：

```sh
python3 .feedback/lab.py --seconds 240 -- \
  /opt/feedback-venv/bin/python -m cutover_lab.verify --mode solo
```

三独立容器拓扑（writer / export / verifier 各一个 peer 容器，真正的
“独立读写容器”）：

```sh
python3 .feedback/lab.py --peers 3 --seconds 240 -- \
  /opt/feedback-venv/bin/python -m cutover_lab.verify --role auto
```

也可以用宿主侧包装脚本：`sh cutover_lab/run_acceptance.sh solo` 或
`sh cutover_lab/run_acceptance.sh peers`。

纯令牌单测（宿主 `.venv` 或实验 venv 均可）：

```sh
.venv/bin/python -m pytest cutover_lab/test_tokens.py -q
```

成功时末行输出 `ACCEPTANCE_RESULT PASS`，`verdict.json` 中
`ok=true` 且全部 check 为 `PASS`；任一判据失败则退出码非 0。

## 验收结果

`--mode solo` 修复编排 bug 后一次通过：**22/22 checks PASS**，三个角色进程
退出码均为 0（证据：`cutover_lab/evidence/solo-acceptance.log`、
`cutover_lab/evidence/verdict-solo.json`、`cutover_lab/evidence/memprobe-solo.json`）。

- 写入：OLD 阶段 2580 插入 / 75 删除零错误；切流一致拷贝 14505 行，
  双侧指纹相等；NEW 阶段 3540 插入（177 批）/ 82 删除零错误，
  切换后写入持续成功。
- 序列审计（全部与同一快照的规范序列逐行一致、SHA-256 相同、
  `duplicate_count=0`、无顺序回退、无双侧余行）：
  V0 长游标跨切流 12194 行；V1 早期 OLD 视图 13127 行；
  V2 = 4000 首段（重载前进程退出）+ 10057 重载续段 = 14057 行；
  V2 晚到客户端早期令牌后缀 12521 行；V3 NEW 视图 14505 行；
  V3 中途令牌后缀 6825 行。
- 令牌守卫：跨代际/跨集群、伪造签名、垃圾串、未知视图 5 类失效位置
  全部返回预期 reason，正控令牌被本视图接受；实证同一分页元组
  `(3,6046)` 在 NEW 上返回不同视图的行（NEW 17963 行、哈希不同，
  OLD-V2 为 14000 行），而 OLD 令牌在 NEW 被 `VIEW_BINDING_MISMATCH`
  明确拒绝——分页位置在两库可碰撞，视图身份不可借用。
- 游标隔离：7 条导出的物理游标均为 `psycopg.ServerCursor`，
  名称 `c_ffff...._1` 全局唯一，old 代际 5 条与 new 代际 2 条命名集合
  不相交；续读全部新开游标并按键集寻位。
- 内存：各场景流 tracemalloc 峰值 0.22–0.38 MiB、RSS 增量约 0.04–0.06 MiB；
  专用 100000 行导出流（batch=512）峰值 **0.379 MiB**，距 12 MiB 上限
  约 31 倍余量。
- 三容器拓扑（`--peers 3 --role auto`）同样 **22/22 PASS**，lab 总退出码 0，
  peer0(writer)/peer1(export)/peer2(verifier) 退出码均为 0、无 stderr；
  证据：`cutover_lab/evidence/peers-acceptance.log`、
  `cutover_lab/evidence/verdict-peers.json`、
  `cutover_lab/evidence/peers-lab-result.json` 与
  `cutover_lab/evidence/peers-peer{0,1,2}.log`。该次数据量下各审计行数
  V0=12097、V1=13030、V2 拼接=13980、V3=14505、C1 后缀=12444、
  V3 后缀=6825，全部哈希一致；单流内存峰值最大 0.378 MiB。

首次联调（修复原子写 bug 前）的关键数据同样佐证机制本身：A1–A5 审计与
N1–N7 守卫在第一轮即全部通过。
