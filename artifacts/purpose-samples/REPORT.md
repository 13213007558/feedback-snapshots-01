# 样例发布用途规范 · 生成顺序与 $ref 出处审计报告

- question_id: `FB-20261205-WORK-57232`
- generated_at (UTC): `2026-12-04T17:09:42.824699+00:00`
- catalog_fingerprint: `f77ebe2f8d03d5c8` -> `f77ebe2f8d03d5c8` (unchanged=True)
- source_declarations_unchanged: `True`
- raw_document_fingerprints_equal_across_orders: `True`
- cross_order_audit_signatures_equal: `True`
- **all_passed: `True`**

## 1. 虚构样例登记（同一组被主响应与回调引用）

| key | example_name | 用途批准 | 接线出处 | 唯一哨兵 |
| --- | --- | --- | --- | --- |
| `nr.direct.main-public` | `DirectMainPublicReceipt` | `public` | `direct-main` | `FIC57232-DM-PUB-01` |
| `nr.direct.callback-internal` | `DirectCallbackInternalReceipt` | `internal` | `direct-callback` | `FIC57232-DC-INT-02` |
| `nr.shared.alpha-public` | `NorthridgeSharedAlpha` | `public` | `shared-ref` | `FIC57232-SH-ALPHA-PUB-03` |
| `nr.shared.beta-public` | `NorthridgeSharedBeta` | `public` | `shared-ref` | `FIC57232-SH-BETA-PUB-04` |
| `nr.shared.gamma-internal` | `NorthridgeSharedGamma` | `internal` | `shared-ref` | `FIC57232-SH-GAMMA-INT-05` |

共享引用路由（`components/examples` 的 `$ref` 获准路径）：
- `main-response`: `/v1/shipments/` `post` -> `responses.201.content.application/json.examples`
- `callback-request`: `{$request.body#/callbackUrl}` `post` -> `requestBody.content.application/json.examples`（callback `ReceiptEventCallback`）

## 2. 生成矩阵（两种顺序 × 两种用途，落盘后重新解析）

| 顺序 | 用途 | 落盘文件 | $ref 数 | 直接声明 | 引用路径 | 内部哨兵命中 | 审计 | 库校验 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `public-first` | `public` | `schema_public-first_public.yaml` | 10 | 1 | 2 | 0 | PASS | ok |
| `public-first` | `internal` | `schema_public-first_internal.yaml` | 12 | 2 | 3 | 4 | PASS | ok |
| `internal-first` | `internal` | `schema_internal-first_internal.yaml` | 12 | 2 | 3 | 4 | PASS | ok |
| `internal-first` | `public` | `schema_internal-first_public.yaml` | 10 | 1 | 2 | 0 | PASS | ok |

## 3. 每个落盘文档的样例出处
### `schema_public-first_public.yaml` (purpose=public)

| 样例 | 批准 | 分类 | 出现位置 |
| --- | --- | --- | --- |
| `DirectMainPublicReceipt` | `public` | `direct-declaration` | direct@main-response `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/DirectMainPublicReceipt` |
| `DirectCallbackInternalReceipt` | `internal` | `absent` | - |
| `NorthridgeSharedAlpha` | `public` | `reference-only` | ref@main-response `#/components/examples/NorthridgeExampleAlpha` -> `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedAlpha`; ref@callback-request `#/components/examples/NorthridgeExampleAlpha` -> `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedAlpha` |
| `NorthridgeSharedBeta` | `public` | `reference-only` | ref@main-response `#/components/examples/NorthridgeExampleBeta` -> `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedBeta`; ref@callback-request `#/components/examples/NorthridgeExampleBeta` -> `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedBeta` |
| `NorthridgeSharedGamma` | `internal` | `absent` | - |

Gate 移除记录：
- `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedGamma` key=`NorthridgeSharedGamma` catalog=`nr.shared.gamma-internal` reason: sample approval=internal not allowed for public release
- `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/DirectCallbackInternalReceipt` key=`DirectCallbackInternalReceipt` catalog=`nr.direct.callback-internal` reason: sample approval=internal not allowed for public release
- `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedGamma` key=`NorthridgeSharedGamma` catalog=`nr.shared.gamma-internal` reason: sample approval=internal not allowed for public release
- `#/components/examples/NorthridgeExampleGamma` key=`NorthridgeExampleGamma` catalog=`nr.shared.gamma-internal` reason: shared component approval=internal not allowed for public release

### `schema_public-first_internal.yaml` (purpose=internal)

| 样例 | 批准 | 分类 | 出现位置 |
| --- | --- | --- | --- |
| `DirectMainPublicReceipt` | `public` | `direct-declaration` | direct@main-response `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/DirectMainPublicReceipt` |
| `DirectCallbackInternalReceipt` | `internal` | `direct-declaration` | direct@callback-request `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/DirectCallbackInternalReceipt` |
| `NorthridgeSharedAlpha` | `public` | `reference-only` | ref@main-response `#/components/examples/NorthridgeExampleAlpha` -> `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedAlpha`; ref@callback-request `#/components/examples/NorthridgeExampleAlpha` -> `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedAlpha` |
| `NorthridgeSharedBeta` | `public` | `reference-only` | ref@main-response `#/components/examples/NorthridgeExampleBeta` -> `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedBeta`; ref@callback-request `#/components/examples/NorthridgeExampleBeta` -> `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedBeta` |
| `NorthridgeSharedGamma` | `internal` | `reference-only` | ref@main-response `#/components/examples/NorthridgeExampleGamma` -> `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedGamma`; ref@callback-request `#/components/examples/NorthridgeExampleGamma` -> `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedGamma` |

### `schema_internal-first_internal.yaml` (purpose=internal)

| 样例 | 批准 | 分类 | 出现位置 |
| --- | --- | --- | --- |
| `DirectMainPublicReceipt` | `public` | `direct-declaration` | direct@main-response `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/DirectMainPublicReceipt` |
| `DirectCallbackInternalReceipt` | `internal` | `direct-declaration` | direct@callback-request `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/DirectCallbackInternalReceipt` |
| `NorthridgeSharedAlpha` | `public` | `reference-only` | ref@main-response `#/components/examples/NorthridgeExampleAlpha` -> `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedAlpha`; ref@callback-request `#/components/examples/NorthridgeExampleAlpha` -> `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedAlpha` |
| `NorthridgeSharedBeta` | `public` | `reference-only` | ref@main-response `#/components/examples/NorthridgeExampleBeta` -> `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedBeta`; ref@callback-request `#/components/examples/NorthridgeExampleBeta` -> `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedBeta` |
| `NorthridgeSharedGamma` | `internal` | `reference-only` | ref@main-response `#/components/examples/NorthridgeExampleGamma` -> `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedGamma`; ref@callback-request `#/components/examples/NorthridgeExampleGamma` -> `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedGamma` |

### `schema_internal-first_public.yaml` (purpose=public)

| 样例 | 批准 | 分类 | 出现位置 |
| --- | --- | --- | --- |
| `DirectMainPublicReceipt` | `public` | `direct-declaration` | direct@main-response `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/DirectMainPublicReceipt` |
| `DirectCallbackInternalReceipt` | `internal` | `absent` | - |
| `NorthridgeSharedAlpha` | `public` | `reference-only` | ref@main-response `#/components/examples/NorthridgeExampleAlpha` -> `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedAlpha`; ref@callback-request `#/components/examples/NorthridgeExampleAlpha` -> `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedAlpha` |
| `NorthridgeSharedBeta` | `public` | `reference-only` | ref@main-response `#/components/examples/NorthridgeExampleBeta` -> `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedBeta`; ref@callback-request `#/components/examples/NorthridgeExampleBeta` -> `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedBeta` |
| `NorthridgeSharedGamma` | `internal` | `absent` | - |

Gate 移除记录：
- `#/paths/~1v1~1shipments~1/post/responses/201/content/application~1json/examples/NorthridgeSharedGamma` key=`NorthridgeSharedGamma` catalog=`nr.shared.gamma-internal` reason: sample approval=internal not allowed for public release
- `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/DirectCallbackInternalReceipt` key=`DirectCallbackInternalReceipt` catalog=`nr.direct.callback-internal` reason: sample approval=internal not allowed for public release
- `#/paths/~1v1~1shipments~1/post/callbacks/ReceiptEventCallback/{$request.body#~1callbackUrl}/post/requestBody/content/application~1json/examples/NorthridgeSharedGamma` key=`NorthridgeSharedGamma` catalog=`nr.shared.gamma-internal` reason: sample approval=internal not allowed for public release
- `#/components/examples/NorthridgeExampleGamma` key=`NorthridgeExampleGamma` catalog=`nr.shared.gamma-internal` reason: shared component approval=internal not allowed for public release

## 4. 结论

- 公开文档（两种生成顺序）在落盘 YAML 中解析全部 `$ref` 后，不含任何 internal 批准样例或其哨兵；直接声明的内部回调样例与共享的内部 Gamma 组件均被移除。
- 内部文档（两种顺序）保留全部 5 个虚构样例；Alpha/Beta/Gamma 同时从主响应与回调请求的 `components/examples` 引用路径可达。
- 直接声明样例（`DirectMainPublicReceipt`、`DirectCallbackInternalReceipt`）以内联对象落盘；Alpha/Beta/Gamma 只通过获准的 `$ref` 引用路径出现（reference-only）。
- 目录指纹与源 `OpenApiExample` 快照在矩阵前后一致，四份原始文档指纹一致，证明先公开后内部 / 先内部后公开两种顺序相互独立，内部生成未被改写。
