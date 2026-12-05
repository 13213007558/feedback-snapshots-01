# 采样决定 → 远端规则状态 → 实际发送 证据对账

- 场景：`sampling-decision-to-delivery`
- 时钟起点(UTC)：`2026-12-05T00:00:00+00:00`（可控时钟，TTL=3600s）
- 证据文件：`sampling_evidence.jsonl`（采样证据）、`send_evidence.jsonl`（实际发送证据）、`reconciliation.json`（对账）
- 计数：凭证 15；未采中 **4**；采中已发送 **10**；采中未发送 **1**；真实片段 10 条

## 逐请求对账（正常 HTTP 请求，同一中间件决策路径）

| 请求 | 阶段 | 请求 | 采用决定(来源/规则) | 远端缓存状态 | 片段 trace/segment | emitter 结果 | 结论 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R01 | remote-healthy | POST /checkout/orders | 远端集中规则 / `checkout` | fresh | `1-6b135400-78ba35c2`<br>`ac9dfe2b77300a97` | sent | 采中且已真实发送 |
| R02 | remote-healthy | GET /products/42 | 远端集中规则 / `catalog-browse` | fresh | `1-00000000-00000000`<br>`0000000000000000` | 未调用 | 未采中 (DummySegment，不调用 emitter) |
| R03 | remote-healthy | POST /checkout/orders | 远端集中规则 / `checkout` | fresh | `1-6b135400-bcd2f764`<br>`de95aba2e85d64ed` | sent | 采中且已真实发送 |
| R04 | remote-expired | GET /fallback/health | 本地规则回退 / `local-rule[0]` | expired | `1-6b136211-539db636`<br>`221a490b7f550184` | sent | 采中且已真实发送 |
| R05 | remote-expired | GET /fallback/metrics | 本地规则回退 / `local-rule[0]` | expired | `1-6b136211-39490fec`<br>`ff326550ba9bb58e` | sent | 采中且已真实发送 |
| R06 | remote-expired | POST /checkout/orders | 本地规则回退 / `local-rule[1]` | expired | `1-6b136211-b1fb1471`<br>`bae57d8c7021c87d` | sent | 采中且已真实发送 |
| R07 | remote-expired | GET /no-local-rule-matches | 本地规则回退 / `Default` | expired | `1-00000000-00000000`<br>`0000000000000000` | 未调用 | 未采中 (DummySegment，不调用 emitter) |
| R08 | brief-fallback-outage | GET /fallback/ready | 本地规则回退 / `local-rule[0]` | expired | `1-6b13624d-85f6f375`<br>`ba38e3d23871dbf1` | dropped | 已采中但未发送 (emitter 丢弃/失败) |
| R09 | brief-fallback-outage | GET /fallback/ready | 本地规则回退 / `local-rule[0]` | expired | `1-6b13624d-45830695`<br>`146de7b59085e605` | sent | 采中且已真实发送 |
| R10 | remote-recovered-same-name | POST /checkout/orders | 远端集中规则 / `checkout` | fresh | `1-6b136252-7a7e3c90`<br>`66166f58b04ac0ee` | sent | 采中且已真实发送 |
| R11 | remote-recovered-same-name | POST /checkout/orders | 远端集中规则 / `checkout` | fresh | `1-6b136252-91fc92cb`<br>`5c9c7a1e55454dfc` | sent | 采中且已真实发送 |
| R12 | remote-recovered-same-name | GET /products/9 | 远端集中规则 / `catalog-browse` | fresh | `1-00000000-00000000`<br>`0000000000000000` | 未调用 | 未采中 (DummySegment，不调用 emitter) |
| R13 | continue-local-valid-rules | POST /checkout/orders | 本地规则回退 / `local-rule[1]` | expired | `1-6b137063-d418b0ac`<br>`a060e13f34e5d52f` | sent | 采中且已真实发送 |
| R14 | continue-local-valid-rules | GET /fallback/live | 本地规则回退 / `local-rule[0]` | expired | `1-6b137063-6ae8083b`<br>`819a9cf37c9ba658` | sent | 采中且已真实发送 |
| R15 | continue-local-valid-rules | GET /unknown/route | 本地规则回退 / `Default` | expired | `1-00000000-00000000`<br>`0000000000000000` | 未调用 | 未采中 (DummySegment，不调用 emitter) |

## 值班结论：同类请求为什么去向不同

1. **未采中（4 个：R02、R07、R12、R15）**：采样决定为负，记录器创建 `DummySegment`，`_send_segment` 因 `segment.sampled` 为假而**不调用 emitter**。R02/R12 是远端 `catalog-browse` 规则 quota=0 且 rate=0 的确定性拒绝；R07/R15 是远端缓存过期后本地默认规则 fixed_target=0/rate=0 的拒绝。采样证据行保留了各自命中的规则快照与随机/配额细节。
2. **采中且真实发送（10 个）**：决定为规则名（远端，片段带 `aws.xray.sampling_rule_name`）或 `True`（本地回退，不带远端规则名），`EvidenceEmitter` 在真实 emitter 交接点序列化片段并写入 `send_evidence.jsonl`，每行内嵌完整片段文档与 sha256。
3. **已采中但未发送（1 个：R08）**：R08 与 R09 请求形状、命中的本地规则、采样决定完全相同，但 R08 的内存 transport 被脚本置为 `drop`：采样证据显示 `sampled=true`、来源 `local_fallback`、规则 `local-rule[0]`、缓存 `expired`；发送证据只有一条 `status=dropped` 记录（附被截留文档的 sha256），内存 emitter 中没有对应片段。对账因此把它单列为 `sampled_not_sent`，与“未采中”严格区分。
4. **远端规则过期 → 短暂回退 → 继续使用本地有效规则**：
   - 阶段 `remote-healthy`：gen-1 目录新鲜（`cache_status=fresh`），R01/R03 由远端 `checkout`（priority=10，精确路径）采样发出；
   - 时钟前进超过 `RuleCache.TTL=3600s` 后进入 `remote-expired`：`get_matched_rule` 返回 None，`DefaultSampler` 回退 `LocalSampler`，R04-R07 全部带 `fallback_reason=remote_rules_expired`；
   - `brief-fallback-outage`：一次 `fetch_sampling_rules` 抛错，`RulePoller._refresh_cache` 按生产逻辑吞掉异常，缓存维持过期，回退持续；
   - `remote-recovered-same-name`：gen-2 目录恢复且**也有名为 `checkout` 的规则**（priority=5、`/checkout/*` 通配，指纹不同），R10/R11 重新由远端发出；
   - `continue-local-valid-rules`：gen-2 缓存再次过期，本地清单没有 TTL，R13-R15 继续由本地有效规则决定。
5. **同名/同结果仍能各自归因**：R01/R03 与 R10/R11 的规则名都叫 `checkout`、决定都是“采中并发送”，但四条凭证的 `credential_id`、trace id、segment id 各不相同，采样证据中的 `matched_rule.fingerprint`/priority/路径与 `rule_state` （catalog 代次时刻）把 gen-1 与 gen-2 分开；R01 与 R03、R04 与 R05、R08 与 R09 即便采样决定相同，也通过 request_id + 凭证号 + 片段 id 逐一对账。

## 证据如何对上

每条请求有唯一 `credential_id`：
- `sampling_evidence.jsonl` 行内带 `credential_id`、`request_id`、决定与规则状态、`segment.segment_id/trace_id`；
- 记录器把同一 `credential_id` 作为**临时属性**盖在 segment 上（序列化时由 `Entity.to_dict` 剔除，不污染 X-Ray 文档）；
- `send_evidence.jsonl` 行由 emitter 在真实交接点写出，带同一 `credential_id`、segment id、`payload`（真实片段）与 `payload_sha256`；
- `reconciliation.json` 把两份流按凭证 join，输出 `not_sampled / sampled_sent / sampled_not_sent` 三态与原因。

## 自检结果

- [PASS] request_count
- [PASS] counts_matrix
- [PASS] expect-R01
- [PASS] expect-R02
- [PASS] expect-R03
- [PASS] expect-R04
- [PASS] expect-R05
- [PASS] expect-R06
- [PASS] expect-R07
- [PASS] expect-R08
- [PASS] expect-R09
- [PASS] expect-R10
- [PASS] expect-R11
- [PASS] expect-R12
- [PASS] expect-R13
- [PASS] expect-R14
- [PASS] expect-R15
- [PASS] R08_dropped_delivery
- [PASS] brief_outage_refresh_failure_recorded
- [PASS] memory_transport_captured_only_sends
- [PASS] credential_join_both_streams
- [PASS] same_name_distinct_fingerprint
- [PASS] distinct_identity-R01-R03
- [PASS] distinct_identity-R04-R05
- [PASS] distinct_identity-R10-R11
- [PASS] distinct_identity-R08-R09
- [PASS] credential_token_not_serialized
- [PASS] remote_fragment_rule_name
- [PASS] local_fragment_has_no_remote_rule_name
