# 换班双订阅的 pluggy 历史补发授权复核

对应任务 `FB-20261205-WORK-57236`：应用用 pluggy 的**历史 hook**
（`@hookspec(historic=True)` + `HookCaller.call_historic(result_callback=...)`）
补发已经发生的安装变更；支持端换班时有两个合法订阅，可读部门与接任时间不同。
本目录在 pluggy 公共 API 之上实现“补发前授权复核 + `(事件,订阅)` 签收回执”
层，并用本地回调与报告把剧本要求的三种情形区分开。

## 运行

```sh
# 仓库根目录（使用仓库自带 .venv，pluggy 为可编辑安装）
.venv/bin/python examples/shift_handover_replay/run_demo.py

# 验收测试（13 项）
.venv/bin/python -m pytest -q examples/shift_handover_replay/test_scenario.py

# 仓库默认套件也包含入口测试
.venv/bin/python -m pytest -q testing/test_shift_handover_replay.py
```

`run_demo.py` 会把中文报告与回调流水写到 `artifacts/`：

- `shift_handover_report.md`：对账报告（三类情形、复核矩阵、回执台账、回调明细、10 项不变量核对）；
- `shift_handover_report.json`：同一份结构化数据；
- `callback_processing.jsonl`：插件**实际处理**回调（含 H-04 的一次普通故障尝试）；
- `callback_results.jsonl`：pluggy **结果回调**收到的每个 `DeliveryOutcome`（27 条）；
- `callback_notifications.jsonl`：换班后两个订阅各自收到的**新通知**（A：N-01/N-03；B：N-02/N-03）；
- `callback_lifecycle.jsonl`：接入、故障、断连、空档撤回、重连、新订阅接入等节点。

## 剧本与数据

| 记录 | 部门 | 发生 | A `duty-alpha`（platform+common，08:00 接任） | B `duty-bravo`（billing+common，12:00 接任） |
| --- | --- | --- | --- | --- |
| H-01 | common | 09:05 | 初次签收 | 不补发（早于 B 接任） |
| H-02 | platform | 09:20 | 初次签收 | 不补发（部门不符） |
| H-03 | common | 12:05 | 初次签收（公共事件） | **另一订阅已处理，仍首次送达** |
| H-04 | platform | 12:30 | 初次处理时**普通故障**，未签收 | 不补发（部门不符） |
| H-05 | billing | 12:45 | 不补发（部门不符） | 首次送达 |
| H-06 | billing | 13:00 | 不补发（部门不符） | 首次送达 |
| H-07 | common | 13:15 | 重接后按中断遗留续补 | **另一订阅已处理，仍首次送达** |
| H-08 | platform | 13:30 | 空档撤回，任何重放都不发送 | 撤回跳过 |
| N-01 | platform | 14:05 | 新通知 | 范围外 |
| N-02 | billing | 14:10 | 范围外 | 新通知 |
| N-03 | common | 14:15 | 新通知 | 新通知 |
| N-04 | security | 14:20 | 范围外 | 范围外（政策省略） |

时间线：8 条历史先写入 historic hook（无订阅在线）→ A 以原身份注册，
`PluginManager.register` 触发历史顺序重放，签收 H-01/H-02/H-03 后在 H-04
抛出一次性 `OrdinaryFault`，注册重放中断并清理 → 空档撤回未签收的 H-08 →
A 用新插件实例、同一 `subscription_id` 重连，凭共享回执幂等跳过已签收项，
续补 H-04/H-07 → B（另一部门）接入，按自身范围首投 H-03/H-05/H-06/H-07 →
发布 4 条普通新事件，按各自**当前范围**即时分发。

## 三种报告情形对应的结果代码

- `skip_out_of_scope_current` —— **按当前范围不补发**（报告情形一，5 行观测）；
- `deliver_pending_after_interruption` —— **因上次中断仍待处理**（情形二，H-04/H-07）；
- `deliver_first_with_other_receipt` —— **另一订阅已处理**（情形三，B 对 H-03/H-07；
  跨订阅回执只作标记，`(事件,订阅)` 回执各自独立，故 B 仍首次送达）。

## 代码结构

- `shift_replay/domain.py`：`InstallEvent` / `Subscription`（部门+接任时间范围）/
  `ReceiptLedger`（主键 `(event_id, subscription_id)`，签收时范围快照）/
  `evaluate` 授权复核纯函数 / `DeliveryOutcome` 结果 DTO。
- `shift_replay/bus.py`：`@hookspec(historic=True)` 规格、`build_plugin_manager`、
  `SubscriptionPlugin`（hookimpl 内执行复核、处理、签收、回调与一次性故障注入）。
- `shift_replay/recorder.py`：三路回调记录器 + 确定性逻辑时钟 + JSONL 导出。
- `shift_replay/report.py`：Markdown/JSON 报告与 10 项不变量核对。
- `shift_replay/scenario.py`：固定剧本与 `run_scenario()` 入口。
- `test_scenario.py`：13 项 pytest 验收测试；`../../testing/test_shift_handover_replay.py`
  是仓库测试套件内的等价入口。

## 关键设计取舍

- **不改动 pluggy 源码**：只使用公开的历史钩子 API；范围授权与回执幂等是
  应用层政策，pluggy 负责记忆、注册期重放与 `result_callback`  fan-out。
- **撤回读当前状态**：历史 kwargs 持有的是可变事件句柄，空档撤回原地改写
  `status`，重放时自然跳过，避免“按旧范围/旧快照重放发出撤回项”。
- **回执双绑定**：全局按事件去重会漏掉新订阅（H-03/H-07 对 B 必须首投），
  因此去重键含订阅维度；重连只复用同一 `subscription_id` 的台账。
