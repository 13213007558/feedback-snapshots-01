# dual_register — 双 SQLite 库原子登记与崩溃恢复

一次成功回执（receipt）代表**两份** SQLite 库都完成登记：主库（records）
写入关联记录，清单库（manifest）写入清单条目。每个库各有一张旁路表
`receipt_sidecar`，业务行与旁路行在**同一个事务**内提交，因此单个库
永远不会写一半；崩溃只可能留下**跨库**不一致。

## 提交协议（Coordinator）

1. `records_prepare`：主库事务写入业务行 + 旁路 `pending`
2. `records_confirm`：主库旁路置 `confirmed`
3. `manifest_prepare`：清单库事务写入业务行 + 旁路 `pending`
4. `manifest_confirm`：清单库旁路置 `confirmed`，随后才向调用方返回回执

## 恢复规则（Recovery，重新供查询前必须跑完）

- 两库旁路**都**是 `confirmed` 的回执保持已确认——两库各自的已确认旁路
  记录原样完整保留；
- 其余所有回执（一侧 pending、仅一侧 confirmed、一侧缺失）在两个库里
  都盖上 `incomplete`——未确认的组合始终有可区分的状态，绝不会出现
  “主库显示已确认、清单里查不到”；
- 已确认但缺业务行的回执记入报告的 `degraded`（同事务写入下不会发生，
  只可能是页级丢失，恢复不伪造另一侧的 payload）；
- 恢复**不做 checkpoint、不截断 WAL**，旧读者的快照保持原样。

## 查询一致性（Service）

`Service.start` 只有在恢复完成后才返回实例。清单列表与关联记录都只
在**两库旁路同时 confirmed** 时才对外提供，因此清单和关联记录永远来自
同一次业务确认。回执的联合状态：`confirmed` / `incomplete` / `pending`
（进行中）/ `nil`（未知）。

## 运行

```sh
# 故障演练：两个 32 MiB 样本、旧读者、崩溃注入、恢复计时、P99 基准
bash .feedback/ruby-env.sh dual_register/bin/fault_drill.rb

# 恢复矩阵测试（纯 Ruby 断言，无需 minitest）
bash .feedback/ruby-env.sh dual_register/test/test_dual_register.rb
```

实测（Apple Silicon）：两个 32 MiB 库恢复并重新供查约 1 ms（预算 3 s），
健康写入 P99 约 0.4 ms（预算 60 ms）。

## 性能来源

- 恢复是集合式 SQL（ATTACH 后 UNION/JOIN/upsert），不逐行往返；
- WAL + `synchronous=NORMAL`：健康提交为亚毫秒级，进程被杀时仍耐用；
  如需抗断电可把 `DualRegister::Database` 的 synchronous 调为 `FULL`；
- 恢复不触碰 WAL，避免为旧读者支付 checkpoint 成本。
