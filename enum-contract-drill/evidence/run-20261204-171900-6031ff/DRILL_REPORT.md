# drf-spectacular 枚举契约两版编排核验报告

- 任务编号：`FB-20261205-WORK-57234`
- 运行 ID：`run-20261204-171900-6031ff`（2026-12-04T17:19:00）
- 环境：Python 3.12.11 / Django 6.1.3 / djangorestframework 3.18.3 / drf-spectacular 0.30.0
- 生成器：真实 `drf_spectacular.generators.SchemaGenerator`，默认后处理钩子 `drf_spectacular.hooks.postprocess_schema_enums`
- 结果：**45/45 断言通过，overall_pass=True**；共 9 次真实 schema 生成（含顺序交换与对照实验）

## 1. 结论（先看这一节）

剧本包含三个语义身份：两个共享同一显示值集合（v1 均为 `standard/express/overnight`）但弃用策略与字段语义不同的枚举——对外公开的 `FulfillmentModeEnum`（`Order.mode`，合作方契约，v2-public 新增 `drone`）与内部遗留的 `LegacyFulfillmentModeEnum`（`LegacyOrder.legacy_mode`，字段级弃用、兼容窗口 v1–v2 冻结、v3 移除，v2-internal 受控变异新增 `warehouse`）；以及一个复用同一含义的公开枚举 `DeliveryChannelEnum`，被 `Notification.channel` 与 `Preference.preferred_channel` 两个字段跨端点引用。

- **等价枚举去重成立**：`DeliveryChannelEnum` 在两个不同字段名下只生成一个组件、两个 `$ref` 指向同一处；组件名由 `ENUM_NAME_OVERRIDES` 按选择集哈希固定为语义名，与注册顺序无关。
- **同值异义不被强合并**：`FulfillmentModeEnum` 与 `LegacyFulfillmentModeEnum` v1 取值完全相同，但通过带 `component_name` 的字段子类绑定各自语义身份，始终是两个独立组件、两个稳定名称。
- **弃用说明跟随实际引用**：`LegacyOrder.legacy_mode` 的 `deprecated: true` 与中文兼容范围说明位于字段属性（`allOf: [{$ref}]` 的同级关键字）；枚举组件本体不含 `deprecated`，可被任意引用安全复用。
- **名称独立于扫描先后**：在 `SORT_OPERATIONS=False`（URL 注册顺序直接决定扫描顺序）下，v1/v2-public/v2-internal 三组顺序 A/B 生成的整份 schema 规范化 JSON 完全一致；硬化管线 6 次生成零警告零错误。
- **契约变更可归因**：v1→v2-public 仅 `FulfillmentModeEnum`（+`drone`）→ `Order.mode` → `GET /orders/`（partner 表面）改变；v1→v2-internal 仅 `LegacyFulfillmentModeEnum`（+`warehouse`）→ `LegacyOrder.legacy_mode` → `GET /legacy-orders/`（internal 表面）改变；内部变异后合作方三端点投影指纹与 v1 **完全相同**，无关生成客户端不受影响。

## 2. 真实组件数量与字段展开（硬化契约 v1，顺序 A）

`components.schemas` 共 **7** 个：3 个枚举组件 + 4 个序列化器组件。

| 组件 | 类型 | v1 展开取值 | 说明 |
| --- | --- | --- | --- |
| `DeliveryChannelEnum` | enum | `email`, `sms`, `push` | 公开渠道，两字段复用（真等价，去重为 1 个） |
| `FulfillmentModeEnum` | enum | `standard`, `express`, `overnight` | 对外履约方式，v2-public 新增 drone |
| `LegacyFulfillmentModeEnum` | enum | `standard`, `express`, `overnight` | 内部遗留路由，字段弃用，取值冻结 |
| `Order` | serializer | — | 端点响应组件 |
| `LegacyOrder` | serializer | — | 端点响应组件 |
| `Notification` | serializer | — | 端点响应组件 |
| `Preference` | serializer | — | 端点响应组件 |

| 字段（实际引用） | 展开组件 | 展开取值 | 字段级 deprecated | 弃用/语义说明摘录 |
| --- | --- | --- | --- | --- |
| `Order.mode` | `FulfillmentModeEnum` | `standard`, `express`, `overnight` | **False** | 当前对外履约方式（合作方公开契约）：订单实际采用的履约路由语义。取值集合随版本演进，新增枚举值会改变合作方生成客户端的枚举类型。 |
| `LegacyOrder.legacy_mode` | `LegacyFulfillmentModeEnum` | `standard`, `express`, `overnight` | **True** | 【已弃用】旧内部履约路由策略；与 FulfillmentModeEnum 仅共享显示值集合，字段语义与弃用策略完全不同。兼容范围：v1-v2 取… |
| `Notification.channel` | `DeliveryChannelEnum` | `email`, `sms`, `push` | **False** | 公开投递渠道，全平台同一含义；与 CustomerPreference.preferred_channel 复用同一个公开枚举 Delivery… |
| `Preference.preferred_channel` | `DeliveryChannelEnum` | `email`, `sms`, `push` | **False** | 客户偏好投递渠道；语义与 Notification.channel 完全相同，复用公开枚举 DeliveryChannelEnum。  * `e… |

## 3. 注册顺序交换核对

| 版本 | 顺序 A 组件数 | 顺序 B 组件数 | 整份 schema 深相等 |
| --- | --- | --- | --- |
| v1 | 7 | 7 | ✅ 是 |
| v2-public | 7 | 7 | ✅ 是 |
| v2-internal | 7 | 7 | ✅ 是 |

顺序 B 为 `urlpatterns` 完全逆序；生成时显式设置 `SORT_OPERATIONS=False`，因此遍历顺序就是注册顺序。组件名来自固定的语义身份（`component_name` / `ENUM_NAME_OVERRIDES`），不依赖扫描先后；drf-spectacular 组件注册表最终也按名称排序输出。

## 4. 两版响应的契约差异与归因

### 4.1 v1 → v2-public（对外枚举新增 `drone`）

| 变化层 | 对象 | 内容 |
| --- | --- | --- |
| 枚举组件 | `FulfillmentModeEnum` | 新增 ['drone']，移除 [] |
| 字段展开 | `Order.mode` | ['standard', 'express', 'overnight'] → ['standard', 'express', 'overnight', 'drone'] |
| 归因 | `FulfillmentModeEnum` | 引用字段 ['Order.mode']；操作 ['GET /orders/']；表面 ['partner'] |

### 4.2 v1 → v2-internal（内部枚举新增 `warehouse` 受控变异）

| 变化层 | 对象 | 内容 |
| --- | --- | --- |
| 枚举组件 | `LegacyFulfillmentModeEnum` | 新增 ['warehouse']，移除 [] |
| 字段展开 | `LegacyOrder.legacy_mode` | ['standard', 'express', 'overnight'] → ['standard', 'express', 'overnight', 'warehouse'] |
| 归因 | `LegacyFulfillmentModeEnum` | 引用字段 ['LegacyOrder.legacy_mode']；操作 ['GET /legacy-orders/']；表面 ['internal'] |

客户端表面指纹（选定路径操作 + 沿 `$ref` 闭包可达组件的规范化 JSON）：

| 表面 | v1 | v2-public | v2-internal |
| --- | --- | --- | --- |
| 合作方三端点 `['/orders/', '/notifications/', '/customers/preferences/']` | `554414aff6de` | 不同（捕捉到公开变更） | **相同（内部变更不波及）** |
| 内部端点 `['/legacy-orders/']` | `c9fa589ed8e6` | — | 不同（变异生效） |

指纹为表面投影规范化 JSON 的 sha256 前 12 位。另在证据目录 `client-preview/` 输出模拟客户端生成器的 TypeScript 枚举声明：合作方 v1 与 v2-internal 预览**逐字一致**，v2-public 预览的 `FulfillmentModeEnum` 出现 `DRONE`，而合作方表面不含内部 `LegacyFulfillmentModeEnum`。

## 5. 对照实验：为什么不能只靠按值去重 / 默认命名

- **stock 自动命名（`n-v1-a`）**：同一公开枚举在 `channel` 与 `preferred_channel` 两个字段名下被拆成 `ChannelEnum` 与 `PreferredChannelEnum` 两个内容相同的组件（共 8 个 schema 组件），并发出 “encountered multiple names for the same choice set” 警告；同值异义的一对被命名为 `ModeEnum` / `LegacyModeEnum`。输出虽对注册顺序稳定，但去重目标未达成、命名随字段名漂移。
- **`ENUM_NAME_OVERRIDES` 哈希键碰撞（`n-collision`）**：override 以选择集 `(value, label)` 哈希为键，两个同值异义枚举的哈希相同，配置两条同名映射触发 `ENUM_NAME_OVERRIDES has duplication issues` 错误，并把二者强合并为一个组件 —— 这正是“按值强合并破坏真实客户端契约”的机制证据。
- **结论**：真等价（同一枚举语义/类被复用）应去重并以规范名固定；仅显示值相同但语义/弃用不同的枚举，必须用 `component_name` 把组件身份绑定到语义，弃用说明放在字段引用处。

## 6. 推荐落地方案（可直接搬到合作方交付工程）

```python
# 1) 确实等价、跨字段复用的公开枚举：同一个枚举类 + ENUM_NAME_OVERRIDES
#    把取值哈希固定到规范组件名，后处理钩子会把所有引用去重到同一组件。
SPECTACULAR_SETTINGS = {
    "SORT_OPERATIONS": False,          # 让注册顺序真正可被交换检验
    "ENUM_NAME_OVERRIDES": {
        "DeliveryChannelEnum": "myapp.enums.DeliveryChannel",
    },
}

class NotificationSerializer(serializers.Serializer):
    channel = serializers.ChoiceField(choices=DeliveryChannel.choices,
                                      help_text="公开投递渠道，全平台同一含义。")

class PreferenceSerializer(serializers.Serializer):
    preferred_channel = serializers.ChoiceField(choices=DeliveryChannel.choices,
                                                help_text="复用同一公开枚举 DeliveryChannel。")

# 2) 取值集合相同但语义/弃用策略不同的枚举：用带 component_name 的字段子类
#    把组件身份绑定到枚举语义，绝不按取值哈希强合并；组件名跨版本/跨顺序稳定。
class FulfillmentModeField(serializers.ChoiceField):
    def __init__(self, **kw):
        kw.setdefault("choices", FulfillmentMode.choices)
        super().__init__(**kw)
FulfillmentModeField = extend_schema_field(
    {"type": "string", "enum": [v for v, _ in FulfillmentMode.choices],
     "description": build_choice_description_list(FulfillmentMode.choices)},
    component_name="FulfillmentModeEnum",
)(FulfillmentModeField)

# 3) 字段级弃用与兼容范围：deprecate_fields 打 deprecated，help_text 承载说明；
#    二者停留在字段引用处（allOf+/$ref 的同级关键字），不污染枚举组件。
@extend_schema_serializer(deprecate_fields=["legacy_mode"])
class LegacyOrderSerializer(serializers.Serializer):
    legacy_mode = LegacyFulfillmentModeField(
        help_text="【已弃用】兼容窗口 v1-v2 冻结取值，v3 移除；迁移到 Order.mode。"
    )

```

## 7. 复现方式与证据文件

```sh
./enum-contract-drill/run_drill.sh            # 一键编排 9 次真实生成并执行全部断言
# 或：
.venv/bin/python enum-contract-drill/enum_contract_drill.py run
.venv/bin/python -m pytest enum-contract-drill/tests -q -o addopts=
```

本次证据目录：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57234/workspace/enum-contract-drill/evidence/run-20261204-171900-6031ff`

| 文件 | 内容 |
| --- | --- |
| `evidence.json` | 完整机器报告：全部断言、9 次运行元数据、差异归因、表面指纹、9 份完整 schema |
| `DRILL_REPORT.md` / `契约核验报告.md` | 本报告（证据目录与演练根目录各一份） |
| `schema-<run_key>.yaml` | 每次运行的真实 OpenAPI 文档（可直接交给客户端生成器；硬化运行均通过 OAS 3.0 校验） |
| `stderr-<run_key>.log` | 生成过程的 drf-spectacular 警告/错误输出（硬化运行应为空） |
| `client-preview/*.ts` | 按客户端表面展开的模拟 TypeScript 枚举产物（合作方 v1/v2 对照 + 内部表面） |

## 8. 断言明细

| ID | 结果 | 断言 | 细节 |
| --- | --- | --- | --- |
| `h-v1-a-component-set` | ✅ | 硬化契约 v1 顺序A：真实组件数量=7 且名称集合精确 | actual=['DeliveryChannelEnum', 'FulfillmentModeEnum', 'LegacyFulfillmentModeEnum', 'LegacyOrder', 'Notification', 'Order', 'Preference'] |
| `h-v1-b-component-set` | ✅ | 硬化契约 v1 顺序B：真实组件数量=7 且名称集合精确 | actual=['DeliveryChannelEnum', 'FulfillmentModeEnum', 'LegacyFulfillmentModeEnum', 'LegacyOrder', 'Notification', 'Order', 'Preference'] |
| `order-swap-v1-deep-equal` | ✅ | v1 交换端点注册顺序（A vs B，SORT_OPERATIONS=False）后 schema 完全一致 | canonical JSON 相等 |
| `order-swap-v2public-deep-equal` | ✅ | v2-public 交换注册顺序后 schema 完全一致 |  |
| `order-swap-v2internal-deep-equal` | ✅ | v2-internal 交换注册顺序后 schema 完全一致 |  |
| `shared-public-enum-single-component` | ✅ | 复用同一含义的公开枚举 DeliveryChannel 只生成一个组件 | 组件=['DeliveryChannelEnum'] |
| `shared-public-enum-two-fields-same-ref` | ✅ | Notification.channel 与 Preference.preferred_channel 展开后指向同一组件且取值相同 | refs=['Notification.channel', 'Preference.preferred_channel'] |
| `shared-public-enum-values-labels` | ✅ | 公开枚举组件承载完整取值与 value-label 说明 | * `email` - Email \| * `sms` - SMS \| * `push` - Push |
| `overlap-enums-remain-distinct` | ✅ | FulfillmentModeEnum 与 LegacyFulfillmentModeEnum 取值相同但作为两个语义组件并存 | 两组件 v1 取值均为 standard/express/overnight，但名称与引用各自独立 |
| `field-values-Order-mode` | ✅ | 字段 Order.mode 展开 $ref 后的取值集合正确 | ref=FulfillmentModeEnum values=['standard', 'express', 'overnight'] |
| `field-values-LegacyOrder-legacy_mode` | ✅ | 字段 LegacyOrder.legacy_mode 展开 $ref 后的取值集合正确 | ref=LegacyFulfillmentModeEnum values=['standard', 'express', 'overnight'] |
| `field-values-Notification-channel` | ✅ | 字段 Notification.channel 展开 $ref 后的取值集合正确 | ref=DeliveryChannelEnum values=['email', 'sms', 'push'] |
| `field-values-Preference-preferred_channel` | ✅ | 字段 Preference.preferred_channel 展开 $ref 后的取值集合正确 | ref=DeliveryChannelEnum values=['email', 'sms', 'push'] |
| `legacy-field-deprecated-and-note` | ✅ | LegacyOrder.legacy_mode 字段级 deprecated=true 且说明含弃用策略与兼容范围 | deprecated=True note=【已弃用】旧内部履约路由策略；与 FulfillmentModeEnum 仅共享显示值集合，字段语义与弃用策略完全不同。兼容范围：v1-v2 取值冻结、不再新增… |
| `deprecation-not-on-enum-component` | ✅ | 弃用标记不出现在被共享/复用的枚举组件上（弃用跟随实际引用） | 三个枚举组件均无 deprecated 关键字 |
| `active-field-not-deprecated-Order-mode` | ✅ | 活跃字段 Order.mode 不带 deprecated | deprecated=False |
| `active-field-not-deprecated-Notification-channel` | ✅ | 活跃字段 Notification.channel 不带 deprecated | deprecated=False |
| `active-field-not-deprecated-Preference-preferred_channel` | ✅ | 活跃字段 Preference.preferred_channel 不带 deprecated | deprecated=False |
| `clean-generation-h-v1-a` | ✅ | h-v1-a 真实生成过程无 drf-spectacular 警告/错误 | warnings=[] errors=[] |
| `clean-generation-h-v1-b` | ✅ | h-v1-b 真实生成过程无 drf-spectacular 警告/错误 | warnings=[] errors=[] |
| `clean-generation-h-v2public-a` | ✅ | h-v2public-a 真实生成过程无 drf-spectacular 警告/错误 | warnings=[] errors=[] |
| `clean-generation-h-v2public-b` | ✅ | h-v2public-b 真实生成过程无 drf-spectacular 警告/错误 | warnings=[] errors=[] |
| `clean-generation-h-v2internal-a` | ✅ | h-v2internal-a 真实生成过程无 drf-spectacular 警告/错误 | warnings=[] errors=[] |
| `clean-generation-h-v2internal-b` | ✅ | h-v2internal-b 真实生成过程无 drf-spectacular 警告/错误 | warnings=[] errors=[] |
| `v2-public-new-value-added` | ✅ | v2-public 的 FulfillmentModeEnum 新增 drone 且组件名保持不变 | values=['standard', 'express', 'overnight', 'drone'] |
| `v2-public-only-target-changes` | ✅ | v2-public 中渠道/遗留枚举及其余序列化器组件与 v1 逐字节一致 | DeliveryChannelEnum / LegacyFulfillmentModeEnum / Notification / Preference / LegacyOrder 未变 |
| `diff-attribution-public` | ✅ | v1→v2-public 差异归因：仅 FulfillmentModeEnum / Order.mode / GET /orders/ 改变 | {"enum_components": ["FulfillmentModeEnum"], "fields": ["Order.mode"], "attribution": {"component": "FulfillmentModeEnum", "values_added": ["drone"], "values_re… |
| `partner-surface-fingerprint-detects-public-change` | ✅ | 合作方表面指纹能捕捉公开枚举演进（正向对照） | v1 与 v2-public 合作方投影指纹不同 |
| `v2-internal-new-value-isolated` | ✅ | v2-internal 的 LegacyFulfillmentModeEnum 新增 warehouse，名称稳定 | legacy values=['standard', 'express', 'overnight', 'warehouse'] |
| `internal-mutation-partner-client-unchanged` | ✅ | 内部枚举新增值后，合作方三端点投影（路径+可达组件）指纹与 v1 完全一致 | partner surface fingerprint identical |
| `internal-mutation-internal-surface-changes` | ✅ | 内部端点表面指纹如期变化（变异确实落在内部契约） |  |
| `diff-attribution-internal` | ✅ | v1→v2-internal 差异归因：仅 LegacyFulfillmentModeEnum / LegacyOrder.legacy_mode / GET /legacy-orders/ | {"enum_components": ["LegacyFulfillmentModeEnum"], "fields": ["LegacyOrder.legacy_mode"], "attribution": {"component": "LegacyFulfillmentModeEnum", "values_adde… |
| `contrast-native-duplicates` | ✅ | 对照（默认自动命名）：复用公开枚举被拆成 ChannelEnum+PreferredChannelEnum 两个组件 | components=['ChannelEnum', 'LegacyModeEnum', 'LegacyOrder', 'ModeEnum', 'Notification', 'Order', 'Preference', 'PreferredChannelEnum'] |
| `contrast-native-overlap-split-with-warning` | ✅ | 对照：同值异义的两个枚举按字段名生成 ModeEnum/LegacyModeEnum 并发出多名称警告 | warnings=['multiple-names-for-same-choice-set'] |
| `contrast-native-order-stable-but-no-dedup` | ✅ | 对照：stock 输出在交换顺序后也一致，但去重目标未达成（重复组件+警告） | 顺序稳定性由组件排序/名称派生保证；语义去重仍需显式身份 |
| `contrast-override-hash-collision` | ✅ | 对照：两个同值枚举写进 ENUM_NAME_OVERRIDES 触发 duplication 错误并被强合并为一个组件 | errors=['multiple-names-for-same-choice-set'] components=['DeliveryChannelEnum', 'LegacyFulfillmentModeEnum', 'LegacyOrder', 'Notification', 'Order', 'Preferenc… |
| `oas-valid-h-v1-a` | ✅ | h-v1-a 产出的 OpenAPI 文档通过官方 3.0 schema 校验 | jsonschema OpenAPI 3.0 校验通过 |
| `oas-valid-h-v1-b` | ✅ | h-v1-b 产出的 OpenAPI 文档通过官方 3.0 schema 校验 | jsonschema OpenAPI 3.0 校验通过 |
| `oas-valid-h-v2public-a` | ✅ | h-v2public-a 产出的 OpenAPI 文档通过官方 3.0 schema 校验 | jsonschema OpenAPI 3.0 校验通过 |
| `oas-valid-h-v2public-b` | ✅ | h-v2public-b 产出的 OpenAPI 文档通过官方 3.0 schema 校验 | jsonschema OpenAPI 3.0 校验通过 |
| `oas-valid-h-v2internal-a` | ✅ | h-v2internal-a 产出的 OpenAPI 文档通过官方 3.0 schema 校验 | jsonschema OpenAPI 3.0 校验通过 |
| `oas-valid-h-v2internal-b` | ✅ | h-v2internal-b 产出的 OpenAPI 文档通过官方 3.0 schema 校验 | jsonschema OpenAPI 3.0 校验通过 |
| `client-preview-partner-stable-under-internal-change` | ✅ | 模拟客户端生成：内部枚举变异后合作方枚举预览（TS）与 v1 逐字一致 | partner preview bytes=345 |
| `client-preview-partner-sees-public-new-value` | ✅ | 模拟客户端生成：v2-public 的合作方枚举预览包含 drone 且组件名稳定 | 合作方表面不包含内部 LegacyFulfillmentModeEnum |
| `client-preview-internal-surface-sees-warehouse` | ✅ | 模拟客户端生成：内部表面预览包含 LegacyFulfillmentModeEnum 与 warehouse |  |
