# 可复验的 ZODB FileStorage 撤销计划（批准绑定 + 后台执行）

对应任务 `FB-20261207-WORK-57368`：维护人员先从本地 ZODB FileStorage
事务历史中确认一组要撤销的修改，冻结为**可跨连接/跨进程传递的撤销计划**，
再由后台执行器在全新连接中复验并原子执行。

## 需求与实现对应

| 要求 | 实现位置 | 行为 |
| --- | --- | --- |
| 从事务历史确认要撤销的修改 | `src/ZODB/undoplan.py` `build_plan` | 基于 `storage.undoInfo()` 的不透明 undo id 与 `storage.iterator()` 的真实事务/记录；选择器支持事务描述、源 TID hex、undo id，可重复构成批量顺序 |
| 可复验的计划，保留实际事务及相关对象版本 | `UndoPlan`（JSON，schema `zodb-undo-plan/1`） | 记录每个步骤的 `undo_id`、`source_tid`、描述、时间、涉及 oid、记录 TID、回指旧版本 TID（`previous_tid`）、被撤销版本内容 `sha256`；顶层 `baseline_heads` 绑定每个相关对象计划时刻的 head TID 与内容指纹；FileStorage 只追加，原事务与旧版本始终保留并被 undo 记录的 `bp` 回指 |
| 计划可跨连接传递 | `plan.json` + CLI | 计划是纯 JSON 文件；执行器 `python -m ZODB.undoplan execute plan.json` 自行打开全新 `FileStorage`/`DB`（矩阵中以独立子进程运行，PID 与编排进程不同） |
| 相关对象有新提交 → 整体拒绝 | `_preflight` + `Rejection(related-object-new-commit)` | 执行前对所有步骤、所有相关 oid 做全量预检：当前 head TID 必须等于计划基线；任一相关 oid 前进即收集全部冲突并返回 `status=rejected`、退出码 `2`，**不调用任何 undo** |
| 其他对象的独立提交不能使计划作废 | 预检只绑定 `related_oids` | 无关 oid 的新事务仅写入 `preflight.new_transactions_since_plan` 作为证据，不参与拒绝判定 |
| 批量后半条失败，前半不落盘 | 单 TPC 批量 + 计划级全量预检 | 干净路径用一次 `DB.undoMultiple([...])` 把所有步骤并入**同一个事务**，只产生一条 undo 事务；存储层任一步失败抛 `MultipleUndoErrors` 并 TPC abort。计划级预检则在写之前拦截第二类冲突，双重保证 |
| 两个各有历史的持久对象 + 两个连接，分别插入无关/冲突提交 | `undo_plan_lab/` 矩阵 | `root.alpha`、`root.beta` 各有 5–6 个版本；连接 A（维护者）选计划，连接 B（`db.open()` 的第二连接）在计划与执行之间提交 |
| 分别检查重开对象、undo 历史、撤销事务记录 | `undo_plan_lab/world.py::verify_world` + `fsdump` | 每个场景产出 `verification.json`（新连接重读对象 + `undoInfo` + 全部事务记录）与 `fsdump.txt`（原始记录，含 undo 事务的 `bp` 回指） |

## 一键复验

在仓库根目录、使用自带虚拟环境：

```sh
# 一条命令跑完单元测试 + 五幕场景矩阵（退出码 0 即全部通过）
bash run_undo_plan_checks.sh

# 或分开运行：
.venv/bin/python -m undo_plan_lab.matrix
```

退出码 `0` 表示全部断言通过。最近一次完整运行结果：**单元测试 11/11、
矩阵 75/75 检查通过、5/5 场景通过**，汇总见 `undo-plan-evidence/report.json`
与 `undo-plan-evidence/report.txt`，完整控制台记录见
`undo-plan-evidence/checks-console.log`。矩阵每次运行会重建
`undo-plan-evidence/` 下的场景库与证据。

单元测试（计划契约、JSON 往返、无关提交容忍、相关冲突拒绝、批量原子成功/拒绝、
存储层中途回滚、CLI 进程内与子进程）也可单独运行：

```sh
.venv/bin/python -m unittest ZODB.tests.test_undoplan -v
```

## 场景矩阵与证据索引

证据根目录：`undo-plan-evidence/`。每个 act 目录包含 `plan.json`、
`result.json`、`verification.json`、`fsdump.txt`、`act-report.json`、
执行器日志和真实的 `Data.fs`。

1. `01-unrelated-commit/` — **无关提交**：单步计划撤销 `alpha-bad`
   （alpha 回到 `A-v1`）；连接 B 提交 `beta-unrelated-commit`
   （beta=`B-UNRELATED-COMMIT`）。执行成功（worker rc=0）；唯一 undo 事务只含
   alpha oid，其记录 `previous_tid` 等于 `alpha-v1` 的 TID；beta 的无关提交保留；
   7 个原始事务全部仍在历史中。
2. `02-conflicting-commit/` — **冲突提交**：同一 alpha 计划；连接 B 提交
   `alpha-conflict-commit`（alpha=`A-RIVAL-CONFLICT`）。worker rc=2、
   `status=rejected`，拒绝项给出 oid、`expected_tid=alpha-bad`、
   `actual_tid=rival` 及新版本清单；无 undo 事务，末事务即冲突提交，
   `Data.fs` last TID 不变；重开 alpha 仍是冲突值。
3. `03-batch-success/` — **批量成功**：计划 `[alpha-bad, beta-bad]` 两步；
   一次 `undoMultiple` 产生**一条** undo 事务，记录同时覆盖 oid 1/2，
   两条记录分别回指 `alpha-v1`/`beta-v1`；重开后 alpha=`A-v1`、beta=`B-v1`，
   原 `alpha-bad`/`beta-bad` 事务保留。
4. `04-batch-reject-second-half/` — **批量后半冲突**：两步批量；连接 B 推进
   第二个对象 beta（`beta-batch-conflict`）。预检整体拒绝（rc=2，拒绝目标为
   beta oid）；alpha 仍为 `A-BAD`（前半撤销未落盘），beta 保留冲突值；
   无 undo 事务。
5. `05-storage-midbatch-rollback/` — **存储层 TPC 回滚**：绕过计划预检直接
   `DB.undoMultiple([alpha-bad, beta-bad])`，且 beta 已有冲突提交；
   第二个 id 在 `FileStorage._txn_undo_write` 中抛
   `MultipleUndoErrors: Undo error 0x02: Some data were modified by a later
   transaction`（0x02 即 beta，alpha 第一步已暂存但随 TPC abort 全部回滚）；
   last TID 不变、无 `batch-attempt-rollback-proof` undo 事务、对象状态不变。

## 手工使用 CLI（三步）

```sh
# 1) 维护者从历史确认选择，生成计划（只读打开 Data.fs，不持锁）
.venv/bin/python -m ZODB.undoplan plan var/demo/Data.fs \
    --select alpha-bad --select beta-bad \
    --output var/demo/plan.json --created-by operator@example

# 2) 维护者/后台在另一进程执行（全新连接；可先把 plan.json 传到执行机）
.venv/bin/python -m ZODB.undoplan execute var/demo/plan.json \
    --result var/demo/result.json

# 3) 查看历史与对象版本头（JSON）
.venv/bin/python -m ZODB.undoplan history var/demo/Data.fs > var/demo/history.json
```

退出码：`0` 已提交；`2` 预检拒绝（计划仍有效，需重新选择/重建计划）；
`1` 执行错误（含计划格式错误、存储异常，错误写入 `result.json`）。

也可以在 Python 中直接使用库：

```python
from ZODB.FileStorage import FileStorage
from ZODB.undoplan import build_plan, execute_plan, UndoPlan

storage = FileStorage("var/demo/Data.fs")
plan = build_plan(storage, ["alpha-bad", "beta-bad"], created_by="operator")
storage.close()
plan.write("var/demo/plan.json")          # 跨连接/跨进程传递

result = execute_plan(UndoPlan.read("var/demo/plan.json"))
assert result.status == "committed", result.rejections
print(result.undo_tid)
```

## 计划文档契约（`zodb-undo-plan/1`）

- `storage.path`：目标 `Data.fs` 绝对路径；`storage.last_tid`：计划时刻存储末 TID。
- `steps[]`：批量顺序；`undo_id` 是 `undoInfo()` 返回的不透明 id（ASCII/base64
  形态，执行时由执行器编码回 FileStorage 需要的 bytes）；`source_tid` 是真实
  事务 8 字节 TID 的 hex；`objects[]` 记录该事务写入的每个 oid、记录 TID、
  被撤销版本内容哈希与 `previous_tid`（撤销后恢复的旧版本）。
- `baseline_heads`：`related_oids` 的权威基线（oid → 计划时刻 head TID +
  pickle SHA-256 + 大小）。执行器逐 oid 比对当前 head；TID 不一致即判定
  “相关对象在计划后有新提交”。

## 安全性与边界

- 执行器打开写模式 `FileStorage` 时会获取 `Data.fs.lock`（`zc.lockfile`）；
  因此编排方在启动后台 worker 前必须关闭规划侧的 DB/存储句柄（矩阵已这样做），
  这与真实“计划文件交给后台进程”的部署一致。
- 计划预检与 `undoMultiple` 在同一进程内顺序完成，且写锁独占；预检通过后到
  TPC 提交之间不存在另一个写者。存储层自身的后续修改检查（
  `_transactionalUndoRecord`）与单 TPC 原子性是第二层防线（场景 05 证明）。
- 本方案只新增模块与测试/实验包，不修改 ZODB 核心代码；撤销完全基于
  公开的 `undoInfo`/`iterator`/`DB.undoMultiple` 机制。
- 证据库中的业务类为 `undo_plan_lab.labmodel.LabRecord`；用自带 venv 或
  `PYTHONPATH=src` 从仓库根运行复验脚本即可正常反序列化查看对象。
