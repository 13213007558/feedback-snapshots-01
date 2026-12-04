# enum-contract-drill：drf-spectacular 枚举契约两版编排核验

面向“规范交给合作方生成客户端”的枚举治理场景，用**真实的 DRF + drf-spectacular
`SchemaGenerator`** 编排 v1 / v2 两版响应、交换端点注册顺序，并对 `$ref` 展开后的
取值与字段级弃用说明做逐字段核对、对版本差异做契约归因。

- 任务编号：`FB-20261205-WORK-57234`
- 一键运行：`./enum-contract-drill/run_drill.sh`（优先使用仓库 `.venv/bin/python`）
- 最近一次正式结果：**45/45 断言通过，退出码 0**（详见 [`契约核验报告.md`](./契约核验报告.md)
  与 `evidence/run-*/DRILL_REPORT.md`）
- 深度说明与落地模式：[`契约核验手册.md`](./契约核验手册.md)

## 一分钟运行

```sh
./enum-contract-drill/run_drill.sh
# 等价于：
.venv/bin/python enum-contract-drill/enum_contract_drill.py run
```

运行会执行 **9 次真实 schema 生成**（6 次硬化契约顺序/版本矩阵 + 2 次 stock 自动命名对照
+ 1 次 `ENUM_NAME_OVERRIDES` 哈希碰撞对照），打印 45 条断言结果，并把证据写入
`enum-contract-drill/evidence/run-<时间戳>-<id>/`（`evidence/LATEST.txt` 始终指向最新一次）：

- `evidence.json`：机器可读完整报告（断言、运行元数据、差异归因、表面指纹、9 份完整 schema）
- `DRILL_REPORT.md`：中文核验报告（同时刷新本目录 `契约核验报告.md`）
- `schema-<run_key>.yaml`：每次运行的真实 OpenAPI 3.0.3 文档（硬化运行均通过官方 schema 校验）
- `client-preview/*.ts`：按合作方/内部客户端表面展开的模拟 TypeScript 枚举产物
- `stderr-<run_key>.log`：生成过程警告/错误（硬化运行应为空文件）
- `console-output.log`：本次运行的完整控制台输出

pytest 自检（环境装有 pytest 时）：

```sh
.venv/bin/python -m pytest enum-contract-drill/tests -q -o addopts=
```

## 剧本（三个枚举语义身份）

| 枚举组件（规范名） | 语义 | v1 取值 | 下一版本变化 | 引用字段 / 端点 | 弃用策略 |
| --- | --- | --- | --- | --- | --- |
| `DeliveryChannelEnum` | 公开投递渠道，同一含义被两处复用 | `email/sms/push` | 不变 | `Notification.channel`（`GET /notifications/`）、`Preference.preferred_channel`（`GET /customers/preferences/`） | 活跃 |
| `FulfillmentModeEnum` | 对外履约方式（合作方契约） | `standard/express/overnight` | v2-public 新增 `drone` | `Order.mode`（`GET /orders/`） | 活跃 |
| `LegacyFulfillmentModeEnum` | 内部遗留路由策略，与上者共享显示值但语义不同 | `standard/express/overnight` | v2-internal 受控变异新增 `warehouse` | `LegacyOrder.legacy_mode`（`GET /legacy-orders/`） | **字段级 deprecated**，兼容窗口 v1–v2 冻结、v3 移除 |

端点注册顺序 A 为上表顺序，B 为完全逆序；生成时显式 `SORT_OPERATIONS=False`，
让 URL 注册顺序真正决定扫描顺序，以严格检验组件名的顺序无关性。

## 核验的关键结论

- 真等价的公开枚举跨两个字段去重为 **1 个组件**，两个字段 `$ref` 指向同一处；
  组件名固定，顺序 A/B 与 v1/v2 输出整份深相等。
- 同值异义的两个枚举保持 **2 个独立组件**（硬化配置共 7 个 schema 组件），
  不被取值哈希强合并；对照实验复现了 stock 自动命名的重复组件/警告与
  `ENUM_NAME_OVERRIDES` 哈希碰撞强合并。
- 弃用标记与兼容范围说明停留在**字段引用处**（`allOf: [{$ref}]` 同级的
  `deprecated`/`description`），枚举组件本体不含弃用信息。
- v1→v2-public 的契约变化只归因到 `FulfillmentModeEnum` → `Order.mode` → `GET /orders/`；
  v1→v2-internal 的内部枚举变化只影响 `LegacyFulfillmentModeEnum` →
  `LegacyOrder.legacy_mode` → `GET /legacy-orders/`，合作方三端点表面指纹与
  TypeScript 枚举预览与 v1 逐字一致。

## 组成

- `enum_contract_drill.py`：场景工厂、真实生成编排、`$ref` 展开/清册、差异与归因、
  客户端预览、断言与证据报告（仅依赖仓库已有的 Django/DRF/drf-spectacular/PyYAML/jsonschema）。
- `run_drill.sh`：一键入口（优先仓库 `.venv/bin/python`，可用 `PYTHON=` 覆盖）。
- `tests/test_enum_contract_drill.py`：pytest 包装自检（在 `tmp_path` 完整跑一遍）。
- `契约核验手册.md`：机制原理、决策模式与接入真实项目的步骤。
