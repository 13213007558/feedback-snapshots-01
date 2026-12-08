# 记录定级明细表（机器生成）

| 定级 | 键 | 确认号 | 事务 | 操作 | 值 | 证据通道/来源 | 内序 | 被 post repair 发布 |
|---|---|---:|---|---|---|---|---:|---|---:|
| 旧代·待核对 | `biz:primary` | 100 | TX-BASE | put | `PRIMARY-OLD-ack100` | `original:000005.ldb#0` | 1 | 是 |
| 旧代·待核对 | `biz:primary` | 100 | TX-BASE | put | `PRIMARY-OLD-ack100` | `post:000005.ldb#0` | 1 | 是 |
| 旧代·待核对 | `biz:primary` | 100 | TX-BASE | put | `PRIMARY-OLD-ack100` | `pre:000005.ldb#0` | 1 | 否 |
| 旧代·待核对 | `biz:primary` | 201 | TX-A | put | `PRIMARY-T1-ack201` | `pre:000004.log#0` | 4 | 否 |
| 完整·权威 | `biz:primary` | 202 | TX-B | put | `PRIMARY-T2-FINAL-ack202` | `pre:000004.log#50` | 5 | 否 |
| 已删·旧值复活待核对 | `tmp:session:7` | 101 | TX-BASE | put | `TEMP-LIVE-ack101` | `original:000005.ldb#0` | 2 | 是 |
| 已删·旧值复活待核对 | `tmp:session:7` | 101 | TX-BASE | put | `TEMP-LIVE-ack101` | `post:000005.ldb#0` | 2 | 是 |
| 已删·旧值复活待核对 | `tmp:session:7` | 101 | TX-BASE | put | `TEMP-LIVE-ack101` | `pre:000005.ldb#0` | 2 | 否 |
| 完整删除·权威 | `tmp:session:7` | 203 | TX-A | delete | `(tombstone)` | `pre:000004.log#106` | 6 | 否 |
| 旧代·待核对 | `cfg:route` | 102 | TX-BASE | put | `ROUTE-OLD-ack102` | `pre:000005.ldb#0` | 3 | 否 |
| 完整·权威 | `cfg:route` | 204 | TX-B | put | `ROUTE-NEW-ack204` | `original:000007.ldb#0` | 1 | 是 |
| 完整·权威 | `cfg:route` | 204 | TX-B | put | `ROUTE-NEW-ack204` | `post:000007.ldb#0` | 1 | 是 |
| 完整·权威 | `cfg:route` | 204 | TX-B | put | `ROUTE-NEW-ack204` | `pre:000004.log#140` | 7 | 否 |
