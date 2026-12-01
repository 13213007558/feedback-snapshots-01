# 审批数据两版格式的版本化双向转换接入

把同一个公开审批 DTO（`Approval`，attrs）用 cattrs 的**生成式转换**写成两版线格式，并在**同一个 `cattrs.Converter` 环境**里让公开 DTO 与归档版 TypedDict 并存：

- **v1 旧单层 JSON**：历史 camel/业务键，扁平一层，结构上省略新版嵌套字段 `risk`。
- **v2 分段归档**：`format/version` 信封 + `header / people / assessment / decisions` 四段，保留规范局部字段名与完整嵌套信息。

服务过渡期同时收发两版；本包提供双向 `dump/load` 与可执行验收证据。

## 运行验收

```sh
# 完整场景报告（52 项断言，含两版产物、缺项/空值语义、顺序交换、缓存隔离）
.venv/bin/python verify_approval_versions.py
# 或
.venv/bin/python -m approval_versioning.verify

# pytest 回归（本环境未装 pytest-benchmark，需按 .feedback/README.md 关闭默认 addopts）
.venv/bin/python -m pytest -q -o addopts= tests/test_approval_versioning.py
```

脚本退出码 `0` 表示全部检查通过；报告逐行打印两版真实写出的 JSON 与每项断言。

## 结构

| 文件 | 职责 |
| --- | --- |
| `approval_versioning/models.py` | 公开 DTO（`Approval`/`Approver`/`RiskAssessment`）、v1 契约 `ApprovalLegacy`、v2 归档 TypedDict（`ApprovalArchive` 与各 Segment、`ApproverRecord`）、样例对象 |
| `approval_versioning/codec.py` | `VersionedApprovalCodec` / `build_codec`：单一 Converter、共享自定义 hook、两版独立生成规则包、版本标签注册、段投影、缓存取证 |
| `approval_versioning/verify.py` | 任务验收场景 `run_acceptance()` 与报告 |
| `tests/test_approval_versioning.py` | 同等断言的 pytest 套件（两种注册顺序参数化） |
| `verify_approval_versions.py` | 根级运行入口 |

## 字段映射

| 公开 DTO 字段 | v1 旧单层键 | v2 分段路径 | 说明 |
| --- | --- | --- | --- |
| `approval_id` | `approvalId` | `header.approval_id` | 改名规则由生成 hook 的 `override(rename=...)` 承担 |
| `title` | `subject` | `header.title` | 旧版历史命名 |
| `status` | `state` | `header.status` | 同上 |
| `submitted_at` | `submittedAt`（字符串） | `header.submitted_at`（字符串） | 注册了自定义 `datetime` hook：`2026-11-30T09:05:30Z` ↔ aware datetime |
| `approvers[]` | `approvers[].uid/displayName/approverRole/badgeTitle` | `people.approvers[].person_id/name/role/badge` | 数组元素 attrs `Approver` 与 TypedDict `ApproverRecord` **共用局部字段名** `person_id/name/role/badge`，两版线键各自独立 |
| `risk` | **省略（不写出、读入跳过）** | `assessment.risk.{level,score,factors}` | 旧版省略的嵌套字段；v1 读回回落默认 `None`，v2 无损往返 |
| `note` | `comment`（显式 `null`） | `decisions.note`（显式 `null`） | 样例值为 `None`；缺键读回哨兵 `UNSET`，与显式 null 的 `None` 可区分 |

## 关键机制：一个转换器，两版规则不串用

1. 每个 codec 只创建一个 `cattrs.Converter`。共享的 `datetime` 自定义 hook、公开 DTO 的默认 attrs 生成 hook、归档 TypedDict 的生成 hook 都在这一个 dispatch 环境中。
2. v1/v2 分别调用 `cattrs.gen.make_dict_unstructure_fn` / `make_dict_structure_fn`，传入**各自的 override 映射**，得到两个不同的生成函数（函数上挂有 `.overrides` 规则表）。审批人数组通过根字段的 `override(unstruct_hook/struct_hook=...)` 注入版本专属的 `Approver` 生成 hook。
3. 两版生成函数以 `NewType` 标签 `V1LegacyWire` / `V2ArchiveWire` 为键注册到同一 Converter。`MultiStrategyDispatch.dispatch` 是 `lru_cache`，标签不同 → 缓存条目不同 → 先预热 v1 不会让 v2 读取复用 v1 的改名规则。
4. `order=("v1","v2")` 与 `order=("v2","v1")` 构建两个全新 codec；验收断言两版产物深度一致、读回一致、规则表一致，并在“先热 v2 再读 v1”的反向顺序下复核。
5. 验收第 8 节给出**对照组**：若对同一 `Approver` 类型只注册一套 v1 规则并依赖类型级缓存，预热后再读 v2 局部名载荷会抛 `ClassValidationError`——这正是本接入用“版本标签 + 独立生成包”规避的串版风险。

## 语义约定

- **缺项**：线字典中没有该键。生成式 structure hook 对带默认值的字段生成 `if key in o` 守卫，缺键时使用 attrs 默认值；`Approval.note` 的默认值是哨兵 `UNSET`，因此缺项与显式 `null`（读回 `None`）在 DTO 层面可区分。
- **显式空值**：键存在且值为 `null`，经 `Optional` 处理得到 `None`；样例对象的 `note=None` 在两版产物中都表现为真实的 `null` 键。
- **v1 的有损边界**：旧格式无法承载 `risk`，所以 `v1(load(v1(dump(obj)))) == attrs.evolve(obj, risk=None)`；其余字段（含显式 null、自定义时间、审批人）全部保持。v2 路径对同一对象完全无损。
