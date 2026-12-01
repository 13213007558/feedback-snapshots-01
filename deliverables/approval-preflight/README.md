# 多分支迁移的「已批准路径」预检（Alembic + SQLite 证据交付）

## 需求对应

数据库升级时存在两条分支，在下一版本由合并修订收口；操作方只批准了部分迁移。
需要一个**可选的执行前预检**：在真正执行前，列出将真正运行的修订及其依赖，
并强制所有会运行的修订（包括合并点在两条分支上的全部依赖）都落在批准范围内。
任一修订被拒绝时，程序必须停在规划阶段、不产生任何 DDL，且版本表
（`alembic_version`）仍然可读、保持原值。

本目录是该能力的最小可复现交付：

- 核心实现：`alembic/approval.py`（仓库内新增模块，纯增量，不修改 Alembic 既有代码）。
- 最小临时迁移脚本夹具：`fixtures/migrations/versions/*.py`（5 个修订，见下图），
  运行时由演示程序复制到 `$TMPDIR` 临时目录后再加载/执行。
- 批准清单夹具：`fixtures/approvals/*.json`（操作方的部分批准集）。
- 全路径证据演示：`run_demo.py`（48 项断言，子进程驱动真实 CLI + 独立 `sqlite3` 核查）。
- 单点拒绝复现脚本：`reproduce_rejection.sh`（直接展示「停在规划阶段 + 版本表可读」）。
- 自动化测试：`tests/test_approval_preflight.py`（7 个 `unittest` 用例，无需 pytest）。
- 最近一次完整运行的逐行证据：`TRANSCRIPT.txt`（由 `run_demo.py` 生成）。

## 迁移图（最小样本）

```
0001_base (基线, 建 base_info)
   ├──> a001_alpha (分支 A-1, 建 alpha_widget)
   │      └──> a002_alpha (分支 A-2, 给 alpha_widget 加 note 列)
   │             └──┐
   └──> b001_beta (分支 B-1, 建 beta_widget)
                  └──┴──> m0001_merge (下一版本合并, down_revision=("a002_alpha","b001_beta"),
                                        合并点自身建 merge_ledger)
```

真实运行顺序由 Alembic 自身的拓扑遍历决定，在本图上为
`b001_beta → a001_alpha → a002_alpha → m0001_merge`（两条分支交错，
并不按文件名或分支编号顺序）。因此批准检查不能只看目标修订，必须使用与
`alembic upgrade` 完全相同的计划遍历，并覆盖合并点的完整依赖闭包。

## 机制要点

- 规划复用运行时同一条路径：`alembic.approval.build_plan` 调用
  `ScriptDirectory._upgrade_revs(target, current_heads)`——这正是
  `alembic/command.py` 的 `upgrade()` 注入给迁移环境的工作计划函数；
  当前头取自 `MigrationContext.get_current_heads()` 对 `alembic_version`
  的只读查询（表不存在时返回空元组且不建表）。
- 每个计划项给出：执行序号、修订 id、规范化后的 `down_revision` 依赖
  （合并修订含两个分支尖）、分支标签、脚本首行变更说明、批准判定。
- 门禁在调用 `alembic.command.upgrade` **之前**执行：计划中任一修订不在
  批准白名单内即输出 `DENIED_REVISIONS` / `STOP_AT_PLANNING` 并以退出码
  `3` 结束；迁移函数一个都不会运行。
- 批准来源支持 `--approve id1,id2`（可重复）与 `--approved-file`
  （JSON `{"approved": [...]}`、裸 JSON 数组，或每行一个 id 的文本，
  `#` 注释；`*`/`all` 表示全量批准）。
- `--plan-only` 只做预检与门禁，不执行升级，可作为上线前的可选检查步骤。

## 复现方式

在仓库根目录（本快照自带 `.venv`，Python 3.12 + Alembic 1.20.2 + SQLAlchemy 2.1.9）：

```sh
# 1) 完整证据矩阵：合并前两条分支路径 + 合并后拒绝/放行 + 预检非变更性
.venv/bin/python deliverables/approval-preflight/run_demo.py
#    期望结尾：RESULT: 48/48 checks passed / DEMO OK（退出码 0）
#    完整输出同时写入 deliverables/approval-preflight/TRANSCRIPT.txt

# 2) 只复现验收关键点：拒绝 b001_beta -> 退出码 3、停在规划阶段、版本表仍为 0001_base
deliverables/approval-preflight/reproduce_rejection.sh
#    期望结尾：REJECTION_PROOF_OK ...

# 3) 自动化测试（stdlib unittest；若环境装有 pytest 也可直接 pytest tests/test_approval_preflight.py）
.venv/bin/python -m unittest tests.test_approval_preflight -v
```

也可以直接使用 CLI（手动指定任意临时迁移目录与 SQLite 文件）：

```sh
.venv/bin/python -m alembic.approval \
  --script-dir /path/to/migrations \
  --db-url "sqlite:////abs/path/app.db" \
  --target m0001_merge \
  --approved-file deliverables/approval-preflight/fixtures/approvals/approve_merge_minus_beta.json
echo "exit=$?"   # 3：规划阶段拒绝，数据库不变
```

## 场景与验收对照

| 场景 | 批准集 | 目标 | 程序行为 | SQLite 独立核查 |
| --- | --- | --- | --- | --- |
| 合并前·分支 A 路径 | `approve_branch_a.json`（base+a001+a002） | `a002_alpha` | `--plan-only` 列出 `a001→a002` 全部 APPROVED；随后受控升级 rc=0 | 版本=`a002_alpha`；`alpha_widget.note` 存在；无 `beta_widget`/`merge_ledger` |
| 合并前·分支 B 路径 | `approve_branch_b.json`（base+b001） | `b001_beta` | 受控升级 rc=0 | 版本=`b001_beta`；`beta_widget.code` 存在；无 `alpha_widget` |
| 合并后·部分批准被拒（核心） | `approve_merge_minus_beta.json`（A 链+合并点，**漏 b001**） | `m0001_merge` | 真实升级入口内置预检：报告真实顺序 4 个修订、合并依赖 `a002_alpha, b001_beta`、`b001_beta=DENIED`、`STOP_AT_PLANNING`，rc=3 | 进程退出后独立 `sqlite3` 查询：`alembic_version` 仍可读且为 `0001_base`；表仅有 `alembic_version`+`base_info` |
| 合并后·全量批准对照 | `approve_all.json`（5 个修订） | `m0001_merge` | 门禁通过后执行 `alembic upgrade`，rc=0，`UPGRADE_OK` | 版本=`m0001_merge`；`alpha_widget`/`beta_widget`/`merge_ledger` 全部存在且列齐全 |
| 可选预检非变更性 | `approve_all.json` | `m0001_merge` | `--plan-only` rc=0，`PLAN_OK` | 版本仍 `0001_base`，无新表 |

关键证据标记（可在 `TRANSCRIPT.txt` 中检索）：

- `PLAN_ORDER=b001_beta,a001_alpha,a002_alpha,m0001_merge` —— 将真正运行的修订与顺序。
- `dependency edges ... a002_alpha -> m0001_merge / b001_beta -> m0001_merge` —— 合并依赖。
- `DENIED_REVISIONS=b001_beta` 与 `STOP_AT_PLANNING`、进程退出码 `3` —— 停在规划阶段。
- `[raw sqlite3] SELECT version_num FROM alembic_version; -> [('0001_base',)]` —— 版本表仍可读且未变。

## 实现边界

- 新增 `alembic/approval.py` 仅依赖已安装的 Alembic/SQLAlchemy 公共 API
  （`Config`、`ScriptDirectory`、`MigrationContext`、`command.upgrade`），
  不修改 `alembic/command.py`、`alembic/script/revision.py`、
  `alembic/runtime/migration.py` 等既有文件，对现有测试与 CLI 零影响。
- 所有演示脚本与数据库均在 `$TMPDIR` 临时目录中生成；仓库内只保留可读的
  夹具、驱动、测试与本次运行的 `TRANSCRIPT.txt`。
