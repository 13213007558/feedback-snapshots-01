# 很小的发布用途样例规范（DRF Spectacular × 主响应 / 回调共享虚构样例）

任务 `FB-20261205-WORK-57232` 的可执行规范与验证套件。所有公司、接口、样例数据
均为虚构，并在每个样例值中嵌入唯一哨兵（如 `FIC57232-SH-GAMMA-INT-05`），
用于在落盘文档中做独立的泄漏扫描。

## 1. 问题模型

合作方会直接拿 DRF Schema 的**主响应**和**回调（callback）操作**生成示例请求。
仓库里部分样例只批准内部使用，但它们与公开文档复用同一个序列化器组件
（`FulfillmentReceipt`）和同一组样例对象。仅在某个 operation 上过滤内联
`examples` 不够：

- 回调嵌套在 `paths.<path>.post.callbacks.*` 下，主响应过滤覆盖不到；
- 样例被提升到 `components/examples` 后通过 `$ref` 共享，operation 里只剩
  引用；不解析引用、不过滤共享组件，内部样例仍会从引用路径还原；
- 同进程连续生成两种用途时，类级装饰器上的 `OpenApiExample`、组件注册表等
  共享状态可能被前一次生成/过滤改写，导致顺序依赖。

## 2. 规范（唯一的策略约定）

1. **样例登记与批准**：`catalog.py` 中 5 个虚构样例，每个带
   `audience ∈ {public, internal}`、稳定 `key`、渲染后的 example map 名、
   `components/examples` 组件名和唯一哨兵。
2. **同一组共享**：`SHARED_GROUP = [Alpha(public), Beta(public), Gamma(internal)]`
   被同时接到两个获准路由（`APPROVED_REF_ROUTES`）：
   - 主响应：`POST /v1/shipments/` → `responses.201.content.application/json.examples`
     中的 `NorthridgeShared*` 条目是 `{"$ref": "#/components/examples/NorthridgeExample*"}`；
   - 回调：`post` 回调 `ReceiptEventCallback`（`{$request.body#/callbackUrl}`）
     → `requestBody.content.application/json.examples` 中同样的三个 `$ref`。
   完整样例对象只存于 `components/examples/NorthridgeExample{Alpha,Beta,Gamma}`。
3. **直接声明对照**：
   - `DirectMainPublicReceipt`（public）由 `@extend_schema(examples=[...], response_only=True)`
     原生内联到主响应 201；
   - `DirectCallbackInternalReceipt`（internal）由回调的
     `OpenApiRequest(examples=[...])` 原生内联到回调请求体。
4. **用途闸门**（`guard.py::release_for_purpose`，纯函数、先 `deepcopy`）：
   - `public`：删除所有 operation（含 callbacks/webhooks）内联 examples 中
     internal 批准的条目；删除 `components/examples` 中 internal 组件；
     清理指向已删组件的 `$ref` 条目；对未登记但含 internal 哨兵的条目做兜底删除。
   - `internal`：原样保留全部样例（返回与原始文档内容相等的深拷贝）。
   - 闸门只作用于生成后的文档树，**不修改** `OpenApiExample` 声明、catalog 或
     生成器；每个矩阵单元都新建 `SchemaGenerator`（独立 `ComponentRegistry`）。
5. **落盘审计**（`audit.py`）：从磁盘重新加载 YAML，解析全部内部 `$ref`
   （`refs.py` 的 JSON Pointer 解析），遍历 paths/callbacks/webhooks 的全部
   examples 站点，输出每个样例的出处分类：
   - `direct-declaration`：完整样例对象直接内联在 operation 的 examples map；
   - `reference-only`：内容只在 `components/examples`，经 `$ref` 可达；
   - `absent`：该用途文档中不存在。
   并对整篇落盘文档和“解析后可达的样例值”分别做 internal 哨兵与内部字段
   （`internal_ledger_code`）扫描。

## 3. 两种生成顺序矩阵

`matrix.py` 固定执行：

| 顺序 | 第一步 | 第二步 |
| --- | --- | --- |
| `public-first` | 生成→闸门 public→落盘 | 新生成器→闸门 internal→落盘 |
| `internal-first` | 生成→闸门 internal→落盘 | 新生成器→闸门 public→落盘 |

每个单元写 `schema_<order>_<purpose>.{yaml,json}`；另存未过滤的
`schema_raw_full.{yaml,json}`。汇总写 `report.json` 与 `REPORT.md`。

## 4. 运行

```sh
# 仅依赖 .feedback/requirements.txt 锁定的环境（Django/DRF/drf-spectacular/PyYAML/jsonschema）
.venv/bin/python run_purpose_samples.py
```

成功时退出码为 0，并在 `artifacts/purpose-samples/` 产出全部文档与报告。

仓库测试（需要 pytest，CI 的 `requirements/testing.txt`）：

```sh
pytest tests/test_purpose_samples.py -v
```

## 5. 本次观测结论（2026-12-04 运行）

- 4 个矩阵单元审计与 drf-spectacular 自带 `validate_schema` 全部 PASS，runner 退出码 0。
- 两种顺序的 public 文档字节级一致：各 10 个 `$ref`、internal 哨兵命中 0；
  仅保留 `DirectMainPublicReceipt`（direct）与 Alpha/Beta（两条获准引用路由、
  reference-only）；`DirectCallbackInternalReceipt` 与 `NorthridgeExampleGamma`
  及其两处 `$ref` 均被移除，所有 `$ref` 均可解析。
- 两种顺序的 internal 文档字节级一致且与 `schema_raw_full.yaml` 相同：
  各 12 个 `$ref`、4 处 internal 哨兵命中（两个 internal 样例的值与
  `internal_ledger_code` 各含一次哨兵子串）；5 个样例齐全，Alpha/Beta/Gamma
  均同时从主响应与回调请求的引用路径可达。
- `catalog_fingerprint` 与源 `OpenApiExample` 快照矩阵前后不变；4 份原始
  文档 SHA-256 一致；同用途跨顺序审计签名一致 —— 证明顺序独立、内部生成未被改写。

## 6. 文件

- `purpose_samples/catalog.py` — 样例登记、批准策略、哨兵与获准路由。
- `purpose_samples/runtime.py` — 独立运行的最小 Django 引导（pytest 下 no-op）。
- `purpose_samples/spec.py` — 最小 DRF/drf-spectacular 规范：共享序列化器、
  主视图、回调、直接样例与共享 `components/examples` 引用接线。
- `purpose_samples/refs.py` — 内部 `$ref` / JSON Pointer 解析与递归扫描。
- `purpose_samples/graph.py` — operation/callbacks/webhooks examples 站点遍历。
- `purpose_samples/guard.py` — 用途闸门（纯投影 + 移除记录）。
- `purpose_samples/audit.py` — 落盘文档解析、引用解析、出处分类与断言。
- `purpose_samples/matrix.py` — 双顺序矩阵、落盘、报告生成。
- `run_purpose_samples.py` — 命令行入口。
- `tests/test_purpose_samples.py` — 等价 pytest 验收（5 个测试）。
- `artifacts/purpose-samples/` — 本次落盘的 6 份 schema（YAML+JSON）+ `report.json` + `REPORT.md`。
