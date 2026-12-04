# 历史 Hook 补发前的授权复核报告（换班双订阅）

- 任务编号：`FB-20261205-WORK-57236`
- 框架：Python 3.12 + pluggy 1.6.1.dev1159+fallback.ga3d3020f8（历史 hook `historic=True`）
- 报告生成时间（场景逻辑时钟）：2026-12-04T14:30:00+08:00
- 回调流水：实际处理 28 条、结果回调 27 条、新通知 4 条、生命周期 8 条；回执台账 13 条
- pluggy 历史调用记录数（`_call_history`）：12

## 1. 两个合法订阅：可读部门与接任时间不同

| 订阅 ID（=pluggy 注册名/原身份） | 身份 | 可读部门 | 接任时间 |
| --- | --- | --- | --- |
| duty-alpha | 旧值班插件 Alpha（平台支持组） | common、platform | 2026-12-04 08:00 +0800 |
| duty-bravo | 计费部门订阅 Bravo（计费支持组） | billing、common | 2026-12-04 12:00 +0800 |

范围规则：`事件部门 ∈ 可读部门` 且 `事件发生时间 ≥ 接任时间` 才属于该订阅；补发前对每条记录按订阅**当前范围**复核，签收时的范围快照写入回执。

## 2. 安装变更历史记录与范围命中

| 记录 | 部门 | 发生时间 | 当前状态 | duty-alpha | duty-bravo |
| --- | --- | --- | --- | --- | --- |
| H-01 | common | 09:05 | 有效 | 命中 | 不命中 |
| H-02 | platform | 09:20 | 有效 | 命中 | 不命中 |
| H-03 | common | 12:05 | 有效 | 命中 | 命中 |
| H-04 | platform | 12:30 | 有效 | 命中 | 不命中 |
| H-05 | billing | 12:45 | 有效 | 不命中 | 命中 |
| H-06 | billing | 13:00 | 有效 | 不命中 | 命中 |
| H-07 | common | 13:15 | 有效 | 命中 | 命中 |
| H-08 | platform | 13:30 | 已撤回 | 已撤回 | 已撤回 |
| N-01 | platform | 14:05 | 有效 | 命中 | 不命中 |
| N-02 | billing | 14:10 | 有效 | 不命中 | 命中 |
| N-03 | common | 14:15 | 有效 | 命中 | 命中 |
| N-04 | security | 14:20 | 有效 | 不命中 | 不命中 |

## 3. 三种情形对账（验收核心）

### 情形一：按当前范围不补发

| 记录 | 订阅 | 回放会话 | 当前范围复核依据 |
| --- | --- | --- | --- |
| H-05 | duty-alpha | alpha-reconnect | 按订阅 duty-alpha 当前范围复核：部门 'billing' 不在可读部门 ['common', 'platform'] 内 |
| H-06 | duty-alpha | alpha-reconnect | 按订阅 duty-alpha 当前范围复核：部门 'billing' 不在可读部门 ['common', 'platform'] 内 |
| H-01 | duty-bravo | bravo-join | 按订阅 duty-bravo 当前范围复核：发生时间 09:05 早于接任时间 12:00 |
| H-02 | duty-bravo | bravo-join | 按订阅 duty-bravo 当前范围复核：部门 'platform' 不在可读部门 ['billing', 'common'] 内 |
| H-04 | duty-bravo | bravo-join | 按订阅 duty-bravo 当前范围复核：部门 'platform' 不在可读部门 ['billing', 'common'] 内 |

说明：这些记录对该订阅的当前合法范围不可读（部门不符或发生早于接任时间），结果回调返回 `skip_out_of_scope_current`，不签收、不补发；它们可能在另一个订阅的范围内并被正常送达。

### 情形二：因上次中断仍待处理

| 记录 | 订阅 | 重接会话 | 新回执键 | 续补依据 |
| --- | --- | --- | --- | --- |
| H-04 | duty-alpha | alpha-reconnect | H-04#duty-alpha | 通过当前范围复核且本订阅尚无绑定回执，允许首次/续补送达 |
| H-07 | duty-alpha | alpha-reconnect | H-07#duty-alpha | 通过当前范围复核且本订阅尚无绑定回执，允许首次/续补送达 |

故障证据（实际处理回调）：

| 记录 | 订阅 | 会话 | 尝试 | 失败错误 |
| --- | --- | --- | --- | --- |
| H-04 | duty-alpha | alpha-initial | 4 | 普通故障：alpha-initial 处理 H-04 时下游回调失败（模拟一次性故障） |

说明：旧值班 `duty-alpha` 初次接入重放时，已顺序签收 H-01/H-02/H-03（含公共事件），随后在 H-04 遇到一次普通故障、注册重放中断；H-04 与尚未轮到的 H-07 均无 `(事件,订阅)` 回执。空档撤回 H-08 后，A 以原身份新建实例重连，凭共享回执台账跳过已签收项，把 H-04/H-07 作为中断遗留项续补签收。

### 情形三：另一订阅已处理

| 记录 | 新订阅 | 接入会话 | 已有回执的另一订阅 | 本订阅回执键 | 判定 |
| --- | --- | --- | --- | --- | --- |
| H-03 | duty-bravo | bravo-join | duty-alpha | H-03#duty-bravo | 通过当前范围复核且本订阅尚无绑定回执，允许首次/续补送达 |
| H-07 | duty-bravo | bravo-join | duty-alpha | H-07#duty-bravo | 通过当前范围复核且本订阅尚无绑定回执，允许首次/续补送达 |

说明：H-03/H-07 属两个订阅共同可读的 `common` 部门且发生在 B 接任时间之后，旧订阅 A 已先签收。回执键含订阅维度（`H-03#duty-alpha` 与 `H-03#duty-bravo` 是两条独立回执），因此 B 接入时不会被全局事件去重漏掉，同范围事件仍对 B 首次送达；报告同时用“另一订阅已处理”标记这一交叉事实。

## 4. 历史补发复核矩阵（按结果回调到达顺序）

| # | 记录 | 订阅 | 会话 | 处置代码 | 报告情形 | 回执键 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | H-01 | duty-alpha | alpha-initial | deliver_initial | 旧值班插件初次历史补发并签收 | H-01#duty-alpha |
| 2 | H-02 | duty-alpha | alpha-initial | deliver_initial | 旧值班插件初次历史补发并签收 | H-02#duty-alpha |
| 3 | H-03 | duty-alpha | alpha-initial | deliver_initial | 旧值班插件初次历史补发并签收 | H-03#duty-alpha |
| 4 | H-01 | duty-alpha | alpha-reconnect | skip_already_signed_self | 本订阅已签收（重接跳过） | — |
| 5 | H-02 | duty-alpha | alpha-reconnect | skip_already_signed_self | 本订阅已签收（重接跳过） | — |
| 6 | H-03 | duty-alpha | alpha-reconnect | skip_already_signed_self | 本订阅已签收（重接跳过） | — |
| 7 | H-04 | duty-alpha | alpha-reconnect | deliver_pending_after_interruption | 因上次中断仍待处理：原身份重接后续补并签收 | H-04#duty-alpha |
| 8 | H-05 | duty-alpha | alpha-reconnect | skip_out_of_scope_current | 按当前范围不补发 | — |
| 9 | H-06 | duty-alpha | alpha-reconnect | skip_out_of_scope_current | 按当前范围不补发 | — |
| 10 | H-07 | duty-alpha | alpha-reconnect | deliver_pending_after_interruption | 因上次中断仍待处理：原身份重接后续补并签收 | H-07#duty-alpha |
| 11 | H-08 | duty-alpha | alpha-reconnect | skip_withdrawn | 已撤回记录（不补发） | — |
| 12 | H-01 | duty-bravo | bravo-join | skip_out_of_scope_current | 按当前范围不补发 | — |
| 13 | H-02 | duty-bravo | bravo-join | skip_out_of_scope_current | 按当前范围不补发 | — |
| 14 | H-03 | duty-bravo | bravo-join | deliver_first_with_other_receipt | 另一订阅已处理（回执绑定事件+订阅），本订阅仍首次送达 | H-03#duty-bravo |
| 15 | H-04 | duty-bravo | bravo-join | skip_out_of_scope_current | 按当前范围不补发 | — |
| 16 | H-05 | duty-bravo | bravo-join | deliver_first_time | 新订阅按自身范围首次送达 | H-05#duty-bravo |
| 17 | H-06 | duty-bravo | bravo-join | deliver_first_time | 新订阅按自身范围首次送达 | H-06#duty-bravo |
| 18 | H-07 | duty-bravo | bravo-join | deliver_first_with_other_receipt | 另一订阅已处理（回执绑定事件+订阅），本订阅仍首次送达 | H-07#duty-bravo |
| 19 | H-08 | duty-bravo | bravo-join | skip_withdrawn | 已撤回记录（不补发） | — |

## 5. 历史处理回执台账（绑定事件与订阅，含签收时范围快照）

| 回执键 | 签收时间 | 该订阅处理序号 | 签收时可读部门 | 签收时接任时间 |
| --- | --- | --- | --- | --- |
| H-01#duty-alpha | 14:30:03 | 1 | common、platform | 08:00 |
| H-02#duty-alpha | 14:30:07 | 2 | common、platform | 08:00 |
| H-03#duty-alpha | 14:30:11 | 3 | common、platform | 08:00 |
| H-04#duty-alpha | 14:30:24 | 1 | common、platform | 08:00 |
| H-07#duty-alpha | 14:30:30 | 2 | common、platform | 08:00 |
| H-03#duty-bravo | 14:30:38 | 1 | billing、common | 12:00 |
| H-05#duty-bravo | 14:30:43 | 2 | billing、common | 12:00 |
| H-06#duty-bravo | 14:30:47 | 3 | billing、common | 12:00 |
| H-07#duty-bravo | 14:30:51 | 4 | billing、common | 12:00 |
| N-01#duty-alpha | 14:30:57 | 3 | common、platform | 08:00 |
| N-02#duty-bravo | 14:31:03 | 5 | billing、common | 12:00 |
| N-03#duty-bravo | 14:31:09 | 6 | billing、common | 12:00 |
| N-03#duty-alpha | 14:31:13 | 4 | common、platform | 08:00 |

## 6. 本地回调记录明细

### 6.1 实际处理回调（插件实收与故障尝试）

| seq | 时间 | 订阅 | 会话 | 记录 | 尝试 | 状态 | 错误/回执 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 3 | 14:30:02 | duty-alpha | alpha-initial | H-01 | 1 | started |  |
| 4 | 14:30:04 | duty-alpha | alpha-initial | H-01 | 1 | signed | H-01#duty-alpha |
| 6 | 14:30:06 | duty-alpha | alpha-initial | H-02 | 2 | started |  |
| 7 | 14:30:08 | duty-alpha | alpha-initial | H-02 | 2 | signed | H-02#duty-alpha |
| 9 | 14:30:10 | duty-alpha | alpha-initial | H-03 | 3 | started |  |
| 10 | 14:30:12 | duty-alpha | alpha-initial | H-03 | 3 | signed | H-03#duty-alpha |
| 12 | 14:30:14 | duty-alpha | alpha-initial | H-04 | 4 | started |  |
| 13 | 14:30:15 | duty-alpha | alpha-initial | H-04 | 4 | failed | 普通故障：alpha-initial 处理 H-04 时下游回调失败（模拟一次性故障） |
| 20 | 14:30:23 | duty-alpha | alpha-reconnect | H-04 | 1 | started |  |
| 21 | 14:30:25 | duty-alpha | alpha-reconnect | H-04 | 1 | signed | H-04#duty-alpha |
| 25 | 14:30:29 | duty-alpha | alpha-reconnect | H-07 | 2 | started |  |
| 26 | 14:30:31 | duty-alpha | alpha-reconnect | H-07 | 2 | signed | H-07#duty-alpha |
| 32 | 14:30:37 | duty-bravo | bravo-join | H-03 | 1 | started |  |
| 33 | 14:30:39 | duty-bravo | bravo-join | H-03 | 1 | signed | H-03#duty-bravo |
| 36 | 14:30:42 | duty-bravo | bravo-join | H-05 | 2 | started |  |
| 37 | 14:30:44 | duty-bravo | bravo-join | H-05 | 2 | signed | H-05#duty-bravo |
| 39 | 14:30:46 | duty-bravo | bravo-join | H-06 | 3 | started |  |
| 40 | 14:30:48 | duty-bravo | bravo-join | H-06 | 3 | signed | H-06#duty-bravo |
| 42 | 14:30:50 | duty-bravo | bravo-join | H-07 | 4 | started |  |
| 43 | 14:30:52 | duty-bravo | bravo-join | H-07 | 4 | signed | H-07#duty-bravo |
| 47 | 14:30:56 | duty-alpha | alpha-reconnect | N-01 | 3 | started |  |
| 48 | 14:30:58 | duty-alpha | alpha-reconnect | N-01 | 3 | signed | N-01#duty-alpha |
| 52 | 14:31:02 | duty-bravo | bravo-join | N-02 | 5 | started |  |
| 53 | 14:31:04 | duty-bravo | bravo-join | N-02 | 5 | signed | N-02#duty-bravo |
| 57 | 14:31:08 | duty-bravo | bravo-join | N-03 | 6 | started |  |
| 58 | 14:31:10 | duty-bravo | bravo-join | N-03 | 6 | signed | N-03#duty-bravo |
| 60 | 14:31:12 | duty-alpha | alpha-reconnect | N-03 | 4 | started |  |
| 61 | 14:31:14 | duty-alpha | alpha-reconnect | N-03 | 4 | signed | N-03#duty-alpha |

### 6.2 新通知回调（前后两个订阅各自收到的普通新事件）

| seq | 订阅 | 会话 | 新事件 | 部门 | 标题 | 范围依据 |
| --- | --- | --- | --- | --- | --- | --- |
| 49 | duty-alpha | alpha-reconnect | N-01 | platform | 新事件：平台灰度发布 | 部门与接任时间均命中当前范围 |
| 54 | duty-bravo | bravo-join | N-02 | billing | 新事件：计费费率配置更新 | 部门与接任时间均命中当前范围 |
| 59 | duty-bravo | bravo-join | N-03 | common | 新事件：公共告警通道切换 | 部门与接任时间均命中当前范围 |
| 62 | duty-alpha | alpha-reconnect | N-03 | common | 新事件：公共告警通道切换 | 部门与接任时间均命中当前范围 |

### 6.3 生命周期节点（接入 / 故障 / 撤回 / 重连 / 新订阅）

| seq | 时间 | 阶段 | 细节 |
| --- | --- | --- | --- |
| 1 | 14:30:00 | scenario_start | question_id=FB-20261205-WORK-57236; pluggy_version=1.6.1.dev1159+fallback.ga3d3020f8; historical_records=['H-01', 'H-02', 'H-03', 'H-04', 'H-05', 'H-06', 'H-07', 'H-08'] |
| 2 | 14:30:01 | history_ingested | count=8; hook=on_install_change(historic=True) |
| 14 | 14:30:16 | old_duty_fault | subscription_id=duty-alpha; event_id=H-04; error=普通故障：alpha-initial 处理 H-04 时下游回调失败（模拟一次性故障）; note=普通故障中断注册期历史重放；H-04 未签收，后续记录未轮到 |
| 15 | 14:30:17 | old_duty_detached | subscription_id=duty-alpha; note=清理半注册状态，等待以原身份重新接入 |
| 16 | 14:30:19 | gap_record_withdrawn | event_id=H-08; withdrawn_at=2026-12-04T14:30:18+08:00; unsigned=True; reason=安装变更已回滚，空档期间撤回该未签收历史记录 |
| 29 | 14:30:34 | old_duty_reconnected | subscription_id=duty-alpha; session=alpha-reconnect; identity_preserved=True; ledger_size=5 |
| 46 | 14:30:55 | other_department_subscribed | subscription_id=duty-bravo; departments=['billing', 'common']; takeover_at=2026-12-04T12:00:00+08:00 |
| 67 | 14:31:20 | live_new_events_dispatched | event_ids=['N-01', 'N-02', 'N-03', 'N-04']; channels=['call_historic immediate dispatch to alpha-reconnect + bravo-join'] |

## 7. 不变量核对

- ✅ **旧值班处理完公共事件后发生一次普通故障**：processing 失败尝试 1 条，生命周期故障节点 1 个：['普通故障：alpha-initial 处理 H-04 时下游回调失败（模拟一次性故障）']
- ✅ **旧值班初次补发签收公共/平台记录 H-01/H-02/H-03**：alpha-initial 实际签收：['H-01', 'H-02', 'H-03']
- ✅ **原身份重接对已签收项不重复处理**：alpha-reconnect 幂等跳过：['H-01', 'H-02', 'H-03']
- ✅ **因上次中断仍待处理的 H-04/H-07 重接后补签收**：待处理补发结果：['H-04', 'H-07']；回执齐备：True
- ✅ **空档撤回的未签收记录 H-08 不再发送**：H-08 实际处理 0 次，回执 None，撤回跳过结果 2 条
- ✅ **新订阅对另一订阅已处理的同范围事件仍首次送达**：带跨订阅回执标记的首投：['H-03', 'H-07']；H-03/H-07 均有 alpha 与 bravo 双回执：True
- ✅ **回执绑定事件与订阅且与签收回调一一对应**：回执 13 条，唯一键 13 个；签收回调键集合与台账一致：True
- ✅ **普通新事件按当前范围分发到前后两个订阅**：旧订阅 duty-alpha 新通知：['N-01', 'N-03']；新订阅 duty-bravo 新通知：['N-02', 'N-03']
- ✅ **报告可区分三种情形（当前范围不补发/中断待处理/另一订阅已处理）**：当前范围不补发 5 行；中断待处理 2 行；另一订阅已处理 2 行
- ✅ **pluggy 历史结果回调逐条记录且可按事件/订阅归因**：结果回调 27 条（预期 27）

## 8. 结论

全部 10 项核对中 10 项通过。补发决策以“每条记录被签收/复核时的订阅范围 + 绑定 (事件,订阅) 的回执”为准：当前范围外的记录不补发，中断遗留项重连续补且不重复签收，另一订阅已处理的同范围事件对新订阅仍首次送达；换班后的普通新事件按两个订阅各自的当前范围独立分发。
