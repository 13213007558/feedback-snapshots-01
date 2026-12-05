# 采样凭证场景：从采样决定一直对账到真正发送

回答值班问题：**同类请求为什么有的进入 X-Ray，有的只留下本地记录？**

本目录用仓库真实的采样/记录/发送契约（不是另写一套模拟逻辑）跑一个可控故事，
并保存两份证据：

- `evidence/sampling_evidence.jsonl` —— **采样证据**：每个正常请求实际采用的
  采样决定、决定来源（远端集中规则 / 本地回退 / 本地规则）、当时远端规则目录
  状态（`fresh` / `expired` / `unloaded`）、命中规则快照与指纹、以及对应片段的
  `trace_id` / `segment_id` / 规则名。
- `evidence/send_evidence.jsonl` —— **实际发送证据**：emitter 真实交接点的每条
  记录（`sent` / `dropped` / `failed`）；`sent` 行内嵌真正交给 emitter 的完整
  片段文档（`payload`）及其 `payload_sha256`。
- `evidence/reconciliation.json` —— 按 `credential_id` 把两份证据 join 后的
  逐请求对账与计数。
- `evidence/scenario_report.md` —— 面向值班的中文对账报告（表格 + 结论 + 自检）。

## 运行

```sh
# 仓库根目录，使用任务锁定的 .venv（Python 3.12 + requirements 锁定依赖）
.venv/bin/python scenarios/sampling_evidence/run_evidence_scenario.py

# 自定义证据输出目录（pytest 用 tmp_path 调用同一入口）
.venv/bin/python scenarios/sampling_evidence/run_evidence_scenario.py --output-dir /tmp/sampling-evidence
```

脚本结束时会执行 28 项内置断言；任一不满足以非零码退出。测试见
`tests/test_sampling_evidence.py`（`pytest tests/test_sampling_evidence.py`）。

## 可控部件

- `FakeClock` + `controlled_time`：把 SDK 使用的 `time.time` 换成可控时钟，
  让 `RuleCache` 的 1 小时 TTL 在一次运行内到期。
- `ControllableCatalog`：脚本化的远端规则目录（ duck-type `ServiceConnector`
  的 `fetch_sampling_rules` / `fetch_sampling_target` ），支持多个规则代次、
  quota/TTL/rate 目标、一次性拉取失败；刷新走真实的
  `RulePoller._refresh_cache`（失败时按生产逻辑吞异常）。
- `EvidenceEmitter` + `MemoryTransport`：配置为 recorder 的 emitter，在真实
  `send_entity` 交接点序列化片段并写发送证据；transport 可脚本化为
  `capture` / `drop` / `error`，用来复现“已采中但未发送”。

## 场景时间线（15 个正常 HTTP 请求，均走
`aws_xray_sdk.ext.util.calculate_sampling_decision` +
`recorder.begin_segment/end_segment` 的中间件同款路径）

| 阶段 | 时钟/目录 | 请求 | 结果分类 |
| --- | --- | --- | --- |
| `remote-healthy` | gen-1 新鲜；`checkout`(p10, 精确路径, rate1+quota)、`catalog-browse`(p20, quota0/rate0) | R01/R03 | 远端采中→真实发送 |
| | | R02 | 远端规则确定性拒绝 → 未采中 |
| `remote-expired` | 时钟 +3601s，缓存过期；加载无 TTL 的本地清单 | R04/R05 | 本地规则 `local-rule[0]`(GET `/fallback/*`, rate1) 采中→发送 |
| | | R06 | 同形 POST `/checkout/orders` 改由本地 `local-rule[1]` 决定 |
| | | R07 | 本地 Default(rate0) 拒绝 → 未采中 |
| `brief-fallback-outage` | 一次远端刷新抛错，缓存维持过期 | R08 | 本地采中，但 transport `drop` → **采中未发送** |
| | | R09 | 同形请求恢复 capture → 采中已发送 |
| `remote-recovered-same-name` | gen-2 恢复；**仍有规则名 `checkout`**（p5, `/checkout/*` 通配，指纹不同） | R10/R11 | 远端同名新规则采中→发送 |
| | | R12 | gen-2 `catalog-browse` 拒绝 → 未采中 |
| `continue-local-valid-rules` | gen-2 缓存再次过期；本地有效规则继续 | R13/R14 | 本地规则采中→发送 |
| | | R15 | 本地 Default 拒绝 → 未采中 |

最终计数：凭证 15；`not_sampled` 4；`sampled_sent` 10；`sampled_not_sent` 1。

## 三态如何分辨

- `not_sampled`：采样事件 `sampled=false`，recorder 建 `DummySegment`，
  `_send_segment` 因 `segment.sampled` 为假根本不调用 emitter；发送流无记录。
- `sampled_sent`：采样 `sampled=true` 且发送流有 `status=sent` 行，行内嵌的
  片段 `id/trace_id` 与采样证据的 `segment` 完全一致。
- `sampled_not_sent`：采样 `sampled=true`（真实 `Segment`），但发送流只有
  `dropped`/`failed` 记录且内存 emitter 没有片段；对账单列该状态。

## 同名规则 / 相同决定为何不会串因

每个请求签发唯一 `credential_id`（凭证号），并通过
`begin_segment(..., evidence_credential=...)` 显式传递；记录器把凭证号作为
临时属性盖在 segment 上（`Entity.to_dict` 序列化时剔除，不进入 X-Ray 文档），
emitter 据此把发送证据 join 回同一凭证。因此：

- R01/R03（gen-1 `checkout` p10）与 R10/R11（gen-2 `checkout` p5）规则名相同、
  决定相同，但凭证号、trace/segment id、规则指纹（priority+pattern+rate）与
  当时的 `rule_state` 各自独立；
- R01↔R03、R04↔R05、R08↔R09 即便决定与规则完全相同，也能按 `request_id` +
  凭证号 + 片段 id 找到各自原因。

## 可选凭证 API

```python
from aws_xray_sdk.core import AWSXRayRecorder, EvidenceLedger, EvidenceEmitter, MemoryTransport

ledger = EvidenceLedger()
recorder = AWSXRayRecorder()
recorder.configure(
    sampler=your_sampler,                 # 或默认 DefaultSampler（自动带证据事件）
    emitter=EvidenceEmitter(ledger, MemoryTransport()),
    evidence=ledger,
    sampling_rules=local_manifest,        # 本地回退规则
)
cred = ledger.issue(request={'method': 'GET', 'path': '/x', 'service': 'svc'},
                    request_id='req-1', phase='...')
with ledger.scope(cred):                  # 让 sampler 的规则状态事件挂到该凭证
    decision = calculate_sampling_decision(trace_header, recorder, sampling_req)
    segment = recorder.begin_segment('svc', sampling=decision, evidence_credential=cred)
    ...
    recorder.end_segment()

ledger.export('sampling_evidence.jsonl', 'send_evidence.jsonl', 'reconciliation.json')
```

不配置 `evidence` 时，recorder/sampler/emitter 完全保持原有行为（证据钩子默认
关闭且 sink 异常被隔离，不影响采样）。
