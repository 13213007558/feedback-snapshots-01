# 同一迁移的两条路径与可比较凭证（offline SQL vs. online DB）

同一个 Alembic 迁移（两个修订：`0001_accounts` → `0002_status`）分别走两条
现有路径，并产出**结构一致、可直接比较**的操作凭证。仅使用普通本地 SQLite。

## 两条路径

- 离线 SQL 审阅：`alembic upgrade head --sql`
  - 不连接数据库，只把 DDL 渲染成 SQL 文本；事务以字面量 `BEGIN;` / `COMMIT;`
    出现在脚本里。
- 实际数据库执行：`alembic upgrade head`
  - 对普通 SQLite 文件 `app.db` 执行；开启 `transaction_per_migration=True`，
    每个修订在各自的事务里提交。

两条路径在 `env.py` 中使用同一套 `context.configure(...)` 选项、同一个
`on_version_apply` 回调和同一处实现层插桩（`migration_audit.install_operation_audit`），
因此凭证口径一致。

## 记录了什么（只记操作类别，不记业务值/连接信息）

- 修订级事件：修订号、来源修订、方向（upgrade/downgrade）、时间戳。
- 操作类别：例如 `create_table`、`create_index`、`alter_table`、`drop_table` 等，
  按执行顺序记录并归属到对应修订；不记录列的业务取值。
- 事务事件：每个修订的 `BEGIN` / `COMMIT` 及时间戳，可据此辨认事务何时提交。
- 指纹 `fingerprint`：对“有序操作类别”做 SHA-256 截断，两条路径应当完全相同。
- 框架自用的 `alembic_version` 与审计表本身的语句被排除在操作类别之外。

凭证里不包含数据库连接 URL，也不包含任何行级业务数据。

## 产出物（运行后位于 `evidence/` 与 `app.db`）

- `evidence/offline_upgrade.sql`：离线渲染出的 SQL，含每修订的 `BEGIN/COMMIT`。
- `evidence/offline_credential.json`：离线路径凭证（操作类别、事务事件、指纹）。
- `evidence/online_credential.json`：在线路径凭证，结构与离线凭证一致。
- `app.db`：实际数据库，表 `migration_operation_audit` 持久化在线证据，
  其中 `phase='transaction' AND event='COMMIT'` 的行即各修订的提交时刻。

## 运行方式

```sh
# 用仓库自带虚拟环境里的 alembic
ALEMBIC=../.venv/bin/alembic ./run_demo.sh
```

脚本会清理旧产物，依次执行离线路径与在线路径，最后运行
`verify_evidence.py` 校验：

- 两条路径的有序操作类别完全一致；
- 两条路径的指纹完全一致；
- 应用的修订序列一致；
- 在线库中每个修订都能找到一条 `COMMIT` 记录。

校验通过会打印 `PASS: offline SQL and online DB evidence are comparable.`

## 文件说明

- `env.py`：两条路径共用的环境装配与插桩入口。
- `migration_audit.py`：实现层插桩、操作分类、事务观测、指纹与凭证读写。
- `verify_evidence.py`：两条路径凭证的可比性校验。
- `run_demo.sh`：一键复现。
- `versions/`：两个示例修订。
