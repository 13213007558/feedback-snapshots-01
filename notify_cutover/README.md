# 换手期提交后通知：只对应同一库的真实提交

`notify_cutover/` 是 `FB-20261209-SS-T17` 的可运行修复与验收演练。它在 Sequel
核心 `Database#after_commit` / `after_commit(savepoint: true)` 之上实现了一套
“提交即登记、回调只认本库真实提交、缺漏由 outbox 扫描补投”的通知子系统，并用
两套独立 PostgreSQL（`LAB_OLD_*` / `LAB_NEW_*`）做持续受压、渐进换手、连接
中断与积压恢复的端到端核对。

## 故障机理（与 Sequel 语义的对应）

题面现象由三个作用域不同的事实叠加造成，`lib/` 中的实现逐条规避：

1. **回调绑定到了没有事务的另一个库。** `Database#after_commit` 的契约是：
   当前连接上存在事务时把块挂到该事务的提交后列表；**不存在事务时立即执行块**
   （见 `lib/sequel/database/transactions.rb` 的 `after_commit` 与核心规格
   “should execute after_commit outside transactions”）。换手期若在 old 库的
   外层事务里调用 `new_db.after_commit { 发通知 }`，而 new 库此刻没有事务，
   回调会在外层写结束前就同步执行并打出“成功”日志。演练中的
   `naive_cross_db_callback_repro` 用真实 Sequel 复现了这一点：错误接线产生
   1 次假发送，而 old 库订单随后随 `Sequel::Rollback` 消失。
2. **保存点的完成范围与外层事务不同。** 普通 `after_commit` 挂在外层事务作用域；
   只有 `after_commit(savepoint: true)` 挂在当前保存点上：保存点回滚时其提交
   回调与行一起丢弃，保存点释放后回调才上移到外层；外层最终回滚时，上移的提交
   回调同样不执行。`WriteService#savepoint_rollback_scenario` 与
   `#outer_failure_after_release_scenario` 在 old/new 两侧各验证一次。
3. **连接中断使“回调成功”与“订单提交”脱钩。** 外层写在 old 库未结束时，对
   new 目标库的调用被 `pg_terminate_backend` 精确掐断（PG 模式）或注入等价的
   `Sequel::DatabaseDisconnectError`（SQLite 本地模式）；异常穿过 old 的事务块，
   Sequel 回滚 old 订单，提交回调不会运行。即便 COMMIT 应答丢失或回调本身失败，
   与订单同事务写入的 `nc_outbox` 行仍是持久真相，`Scanner` 按
   `(source, event_key)` 幂等补投，`ReceiptLedger` 的复合主键保证一条提交
   恰好一条收件记录。

因此核对不能只看“目标库里有没有同号订单”：`Oracle` 以**每个分片自己的
`nc_outbox`** 为提交真值，要求每条提交在**同一 source** 上恰有一条回执，
反之每条回执都能在其 source 库找到对应提交。

## 不变量与验收对照

| 题面验收 | 演练检查（`report.json` 的 `checks`） |
| --- | --- |
| 通知收件记录与真正完成的提交一一对应 | `receipts_one_to_one_with_commits`（committed==receipts，每键恰 1 条） |
| 消息来源必须属于同一库 | `receipt_source_matches_committing_database`（source 错配/幽灵回执为 0） |
| 保存点撤回不产生成功通知 | `savepoint_rollback_no_notify_old/new` |
| 外层事务失败不产生成功通知 | `outer_rollback_suppresses_commit_hooks_old/new`、`no_success_notification_for_rollback_or_outer_failure`、`cross_shard_interruption_rolls_back_outer_write`、`cutover_window_incident_did_not_create_notification` |
| 正常写入零失败 | `normal_load_zero_business_failures`（baseline+cutover 的 `failures=0`，连接级重试以同一 credential 幂等收敛） |
| 恢复后积压 2 秒内回到稳定区间 | `notification_backlog_drains_within_2_seconds`（实测毫秒级）+ `backlog_stays_in_stable_range_after_recovery` |
| 中断/丢回调后的最终一致 | `lost_hint_orphans_recovered_by_outbox_scan`、`writes_succeed_after_connection_interruption`、`cutover_traffic_reached_both_shards` |

## 文件

- `lib/notify_cutover.rb`：`Identity`（确定性 event_key）、`ReceiptLedger`
  （SQLite 持久收件台账，`(source,event_key)` 复合主键去重）、`ShardStore`
  （PG/SQLite 双模式 + `nc_outbox` 幂等表 + 原始 pg 连接）、`NotificationBus`
  （可暂停的收件边界，模拟接收端中断与积压）。
- `lib/service.rb`：`WriteService`（同事务写 outbox + 同库 `after_commit`
  接线、保存点/外层失败场景、跨库中断事件、孤儿种子、错误接线复现）、
  `FaultInjector`（`pg_stat_activity` + `pg_terminate_backend` 精确杀查询后端）、
  `Scanner`（0.1s 轮询双库 outbox 幂等补投与 drain 等待）。
- `lib/drill.rb`：`LoadGenerator`（多线程 paced 压测、连接错误幂等重试、P99）、
  `Oracle`（1:1/同源/回滚排除/孤儿恢复对账）、`Drill`（阶段编排与
  `report.json`）。
- `bin/drill.rb`：入口；自动识别 `LAB_OLD_HOST/LAB_NEW_HOST` 走真实 PG，
  `--local` 走文件 SQLite。
- `spec/hook_scope_spec.rb`：不依赖仓库 spec_helper 的 minitest 用例
  （7 例 29 断言，覆盖上述作用域、去重、扫描与 2 秒 drain）。
- `run/<run_id>/report.json` 与 `receipts.sqlite3`、`shard-*.sqlite3`：
  最近一次本地演练的机器证据。

## 运行

本地（macOS，使用仓库 `.venv` 的 Ruby 3.3 + minitest + sqlite3/pg gem，
加载本仓库 `lib` 的 Sequel）：

```sh
# 作用域/幂等/扫描单元测试
bash .feedback/ruby-env.sh notify_cutover/spec/hook_scope_spec.rb

# 快速端到端（SQLite 双分片，约 2 秒）
bash .feedback/ruby-env.sh notify_cutover/bin/drill.rb --local --quick

# 完整受压画像（90 baseline + 150 换手 + 60 积压）
bash .feedback/ruby-env.sh notify_cutover/bin/drill.rb --local --full
```

Linux 实验容器内的真实双 PostgreSQL（由 `.feedback/lab.py` 注入
`LAB_OLD_HOST/PORT`、`LAB_NEW_HOST/PORT`、`LAB_USER/PASSWORD/LAB_DB`，
镜像内含 pg/sqlite3/minitest gem，`-I/work/lib` 加载本工作区 Sequel）：

```sh
python3 .feedback/lab.py --peers 1 --seconds 240 -- \
  ruby -I/work/lib notify_cutover/bin/drill.rb --profile full
```

单条命令内完成全部角色（写入线程、提交回调、扫描补投、压测、故障注入、
对账），因此必须用**一次** lab 调用以共享同一对 PG 容器与运行态。退出码 0
且输出 `VERDICT: PASS` 表示全部验收检查通过；结构化结果在
`notify_cutover/run/<run_id>/report.json`（lab 模式下 `run_id` 取
`LAB_EXPERIMENT`）。

## 与 Sequel 核心的关系

本任务基线 `865e68107` 的 `lib/sequel/database/transactions.rb` 已正确实现
提交后钩子的作用域状态机（外层事务提交后才运行 `after_commit`；回滚运行
`after_rollback`；`after_commit(savepoint: true)` 随保存点回滚丢弃、随释放
上移），并有 `spec/core/database_spec.rb` 的逐条 SQL 顺序规格。事故的根因不是
核心状态机错误，而是换手应用把回调绑到了“当前没有事务的另一个库”（触发
`after_commit` 的立即执行契约）、未按保存点作用域注册、且缺少持久 outbox
对账。因此修复落在 `notify_cutover/` 的正确接线与对账层，**不改动 Sequel
核心的既有契约**（把普通 `after_commit` 改成保存点默认作用域会破坏
`spec/core/database_spec.rb` 中“savepoint 回滚后普通 after_commit 仍随外层
提交”的明确规格）。`spec/hook_scope_spec.rb` 与演练的 core probes 在真实
SQLite 事务/保存点上验证了这套语义；PG 模式的故障注入使用与同批已验证演练
相同的 `pg_terminate_backend` 手法。

## 本地验证记录

- `hook_scope_spec.rb`：7 runs / 29 assertions，全部通过。
- `--local --quick`：16+32 正常写入零失败；core 作用域探针全过；
  20 条积压恢复 drain 约 19–47 ms（预算 2000 ms）；对账 committed=receipts=73。
- `--local --full`：90 baseline + 150 换手（old/new 各半）+ 60 积压 + 2 孤儿；
  committed=receipts=305（其中 commit_hook 243、outbox_scan 62）；
  60 条积压 drain 107.3 ms；16 项检查全 PASS，退出码 0。

PG 模式的真实双库结果由 lab 运行写入 `run/<LAB_EXPERIMENT>/report.json`；
故障注入 SQL 与杀连接手法与同批已验证的 `cutover/lib/worker.rb`
（`pg_terminate_backend` + `pg_stat_activity` 等待）一致。

### 本次会话的环境备注

会话期间共享 Linux 实验夹具（Lima `sysstore` 内 rootless nerdctl 数据盘）
持续 `no space left on device`，连 `tools_only` 客户端容器都无法创建
（`.lab` 结果与后台重试日志可见同一 ENOSPC）；本机 Seatbelt 沙箱同时禁止
连接 Lima SSH 套接字/本机 TCP 与 PostgreSQL 的 SysV 共享内存，因此无法从
代理进程内清理夹具磁盘或起本地 PG。上述 SQLite 演练在**同一套
`lib/sequel/database/transactions.rb` 真实事务/保存点/钩子代码**上验证全部
作用域与对账不变量；PG 连接/DDL/故障注入路径已按同批已验证演练的约定编写，
并用不可达端口冒烟确认走到 `lib/sequel/adapters/postgres.rb` 的真实连接
（仅被沙箱网络拒绝）。夹具恢复后执行 README 中的 lab 命令即可产出
`mode=pg` 的 `report.json`；评审侧也可照 `jobs/74812` 评审夹具的方式用两个
本机 PostgreSQL 17 实例配合 `LAB_OLD_HOST/LAB_NEW_HOST` 运行同一入口。
