# T27 — 双 Redis 切流的租约恢复对账演练

对应题目 `FB-20261209-SS-T27`（Kombu + Redis，平滑换掉传输连接时对账租约恢复）。

## 运行（评测夹具，两个真实 Redis）

```sh
python3 .feedback/lab.py --seconds 220 -- \
  python /work/cutover_t27/drill.py
```

夹具按 `.lab/jobs.json` 为本任务 provision 两个 Redis 7.4 容器，命令内通过
`LAB_OLD_HOST/LAB_OLD_PORT` 与 `LAB_NEW_HOST/LAB_NEW_PORT` 访问旧端与目标端；
`PYTHONPATH=/work` 保证导入工作区中修补后的 Kombu。

可选：两个独立客户端容器同时加压（peer 1 运行独立双写负载角色）：

```sh
python3 .feedback/lab.py --peers 2 --seconds 220 -- \
  python /work/cutover_t27/drill.py
```

也可在任意有两个 Redis 的主机上本地运行：

```sh
T27_OLD_URL=redis://127.0.0.1:6390/0 T27_NEW_URL=redis://127.0.0.1:6391/0 \
  .venv/bin/python cutover_t27/drill.py
```

## 场景时间线

1. 并行发布线程持续向 old/new 两个独立实例双写同一批业务号
   （`N-*` 常规、`X-*` 长任务跨过 `visibility_timeout=0.7s`（旧端处理睡眠 2s）、
   `R-*` 前两次真实失败后重试成功、`P-*` 三次失败后入账死信）。
2. 每侧 4 个工作线程 + 1 个专用 `restore_visible` 扫描线程，各自持有独立
   Kombu Connection；消费、ack、reject 都走修补后的租约代次围栏。
3. `t≈9s` 对旧 Redis 注入 `DEBUG SLEEP 3` 停滞，模拟旧端故障与恢复连接窗口。
4. 故障解除后发布 24 个恢复突发，测量两端队列/未确认表回到稳定空深度的
   耗时（验收阈值 2s）。
5. 子进程 `roles.py shutdown-marker` 在旧端领取 3 条标记消息后不 ack 退出，
   由 Kombu QoS Finalize 执行 `restore_unacked_once` 退回专用队列，验证
   shutdown 恢复路径与 `kombu_lease.reason=shutdown` 归属戳记。
6. 对账并写出 `runs/<run_id>/report.json` 与全部 JSONL 证据，随后
   `verify.py` 逐条输出 PASS/FAIL；drill 退出码即验收结果。

## 关键机制（库修复）

`kombu/transport/redis.py`：

- 领取时的 `unacked_index` ZSET 分数作为**租约代次**；
- `restore_by_tag(..., expected_score=...)` 对 sweep / shutdown / reject
  三条恢复路径做代次 CAS：旧持有者的迟来恢复若发现记录已属于更新租期
  （已恢复并被再次领取），返回 `superseded`，不再制造第二份队列副本；
- `ack` 经 `ACK_LEASE` Lua 脚本按领取代次 CAS 删除，旧 owner 的迟来 ack
  不会删掉新交付的未确认记录；
- 每次恢复在消息头写入 `kombu_lease`（generation/tag/reason/lease_score/
  restored_at/owner），重投任务的归属可逐笔解释。

业务侧（本包 `ledger.py`）用 Redis Lua 原子提交作业表：同一业务号无论被
多少代次投递/双端重复处理，`job-effects` 恰好追加一行；真实失败走
`message.reject(requeue=True)` 的围栏重投并按 `(biz,side)` 计数重试。

## 证据文件（`cutover_t27/runs/<run_id>/`）

- `report.json`：汇总计数、时间线、故障与 SLA、账本终态、最终快照；
- `publish.jsonl`：每次双端发布的尝试/耗时/成败（正常提交零失败）；
- `deliveries.jsonl`：每次投递的 side/worker/attempt/outcome/租约戳记；
- `snapshots.jsonl`：每 0.5s 两端队列深度与未确认保留清单；
- `retention-<old|new>-final.json`：两端最终保留（unacked）清单；
- `redelivery-<old|new>.jsonl`：两端重投清单（含租约代次）；
- `marker-verify.json` / `marker-subprocess.json`：shutdown 退回探针；
- `recovery.json`：故障后队列深度恢复计时；
- `ledger-jobs`/`job-effects` 即最终业务号与作业表行数对账。

独立复评：

```sh
.venv/bin/python -m cutover_t27.verify cutover_t27/runs/<run_id>
```
