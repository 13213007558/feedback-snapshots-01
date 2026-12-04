# plugin_gate — 签收清单与入口复核门禁

对应任务 UID 57241（《入选插件指向的元数据更新复核》）。解决的问题：

- 管理员先签收一份 Python 插件清单，进程**晚一些**才允许启用入口；
- 发布期间清单/分发元数据可能更新，但**分发包名与入口显示名保持不变**；
- 启用时不能只认条目名字，必须复核**实际登记**（发现缓存 → `entry_points.txt`
  记录文本 → `EntryPoint.load()` 真实导入），并对“旧计划仍可用”与“需要重新审阅”
  给出可追查的逐项区别。

本包只依赖 `importlib_metadata` 的稳定公开 API（环境中即以可编辑方式安装的本仓库
`importlib_metadata`；无该包时回退到标准库 `importlib.metadata`），不修改
`importlib_metadata/` 内任何文件，也不依赖仓库测试数据。

## 一键演示

在仓库根目录执行：

```sh
.venv/bin/python demo_plugin_gate.py
```

脚本会在系统临时目录（`$TMPDIR`）创建一个**临时分发** `demo-plugins 1.0.0`，
在组 `demo.plugins` 下登记两条初始入口：

| 入口显示名 | 初始指向 | 测试模块返回的本地标记 |
| --- | --- | --- |
| `alpha` | `demoplugins.alpha:activate` | `local-marker-alpha-v1` |
| `beta` | `demoplugins.beta:activate` | `local-marker-beta-v1` |

随后只更新 `alpha` 一项指向到 `demoplugins.alpha_v2:activate`（新增
`alpha_v2.py`，标记 `local-marker-alpha-v2`），分发包名、版本、两个入口名均不变；
`beta` 的 `entry_points.txt` 行原样保留。

演示分六阶段，其中两次复核/启用都在**独立子进程**中运行（模拟“签收在前、启用进程
晚启动”，天然绕开发现缓存）：

1. 构造临时分发与两条入口；
2. 管理员签收 `manifest-v1` → 生成 HMAC-SHA256 回执 `plan-v1.json`，每条记录绑定
   签收时刻实际登记的逐项指纹；
3. 只改写 alpha 指向（输出 unified diff）；
4. 晚启动的 worker 用 `plan-v1` 复核当前实登记：beta `OLD_PLAN_STILL_VALID` 并真实
   加载；alpha `NEEDS_RE_REVIEW` 被旧计划拒绝授权，另以**未授权诊断探针**证明新指向
   确实加载 `alpha_v2.py` 并返回 v2 标记；
5. 管理员按新发现重新签收 `plan-v2`（beta 的指纹与 v1 完全相同）；
6. 用 `plan-v2` 启用：alpha 从 `alpha_v2.py` 加载返回 `local-marker-alpha-v2`，
   beta 继续从 `beta.py` 加载返回 `local-marker-beta-v1`。

产物写入 `plugin_gate_demo_output/`：

- `report.md` — 中文证据报告（指纹对账表、加载证据、自检清单、事件链）；
- `comparison.json` — 旧计划 vs 新发现的逐项对账（含判定与加载证据）；
- `plan-v1.json` / `plan-v2.json` / `manifest-v1.json` / `manifest-v2.json`；
- `review-old-plan.json` / `review-new-plan.json` — 两次复核的结构化结果；
- `audit.jsonl` — 追加式 JSONL 追查事件链（签收、发现、验签、逐项判定、授权加载、
  诊断探针、完成）；
- `update-alpha-pointer.json` — 单项更新前后文本与 diff；
- `fixture-site/` — 最终临时分发的工作区副本（可用下面的 worker 命令持久复现）；
- `admin-key.json` — 本地模拟管理员密钥（HMAC，权限 600；仅用于演示）。

运行自动化测试：

```sh
.venv/bin/pytest tests/test_plugin_gate_review.py -q
```

单独运行“晚启动的启用进程”（对已保留的 `fixture-site` 复核旧计划）：

```sh
.venv/bin/python demo_plugin_gate.py worker \
  --plan plugin_gate_demo_output/plan-v1.json \
  --key plugin_gate_demo_output/admin-key.json \
  --site plugin_gate_demo_output/fixture-site \
  --group demo.plugins \
  --audit /tmp/manual-audit.jsonl \
  --report /tmp/manual-review.json \
  --label manual --probe-drift
```

## 判定语义

| 判定码 | 含义 | 门禁行为 |
| --- | --- | --- |
| `OLD_PLAN_STILL_VALID` | 回执签名有效，且该条目的签名指纹 == 重新发现的实登记指纹 | 调用 `EntryPoint.load()` 真实导入并启用，记录模块文件与标记 |
| `NEEDS_RE_REVIEW` | 稳定坐标（分发包名 + 组 + 入口显示名）相同，但指纹不一致（指向文本/版本等已变） | 旧回执不对该项授权，不按旧计划加载；需重新审阅签收 |
| `MISSING_FROM_REGISTRY` | 计划中的稳定坐标在当前注册表不存在 | 不启用 |
| `NOT_COVERED_BY_SIGNED_PLAN` | 当前发现的条目不在已签收计划内 | 不启用 |
| `SIGNATURE_INVALID` | 回执 HMAC 校验失败 | 全部失败关闭，不加载任何条目 |

## “未改条目依据哪项证明继续”

beta 继续启用所依据的是**逐项登记指纹证明**，而不是名称：

```
fingerprint = sha256(canonical_json({
  "schema": "plugin-gate/registration/v1",
  "distribution": "demo-plugins",      # 分发包声明名
  "distribution_version": "1.0.0",      # 分发声明版本
  "group": "demo.plugins",              # 入口组
  "entry_name": "beta",                 # 入口显示名（稳定）
  "entry_value": "demoplugins.beta:activate",  # entry_points.txt 记录的目标文本
}))
```

该指纹在三处相等：`plan-v1.json` 中管理员 HMAC 签收的 beta 证明、更新后启用进程实时
重算的指纹、`plan-v2.json` 重新签收时记录的同一指纹。启用进程先验证回执签名，再清
发现缓存重新扫描，指纹相等才执行 `ep.load()`，并把 `module.__file__`、返回的本地标记、
`sys.modules` 命中情况写入报告与审计链。

## 模块结构

- `plugin_gate/model.py` — 记录类型、规范化 JSON、指纹与判定码；
- `plugin_gate/signing.py` — 清单构造、HMAC 签收回执与验签；
- `plugin_gate/registry.py` — 缓存失效、受控路径发现、`EntryPoint.load()` 取证；
- `plugin_gate/gate.py` — `review_receipt()` 逐项对账与门禁决策（唯一决策点）；
- `plugin_gate/audit.py` — 跨进程追加的 JSONL 审计日志；
- `plugin_gate/fixture.py` — 临时分发与两条入口、单项指向更新；
- `plugin_gate/report.py` — 控制台复核文本渲染；
- `demo_plugin_gate.py`（仓库根）— `all` 编排与 `worker` 子命令；
- `tests/test_plugin_gate_review.py` — 8 个验收测试（含端到端脚本与 worker CLI）。

## 安全说明与边界

- 演示中的 HMAC 密钥是本地随机生成的模拟管理员保管材料，用于让“签收—验签”链可运行、
  可篡改检测；生产环境应替换为管理员签名密钥/PKI 与真实审批流。
- 诊断探针（`--probe-drift`）会导入变更后的模块以收集“新指向确实可加载”的证据，
  其 `authorized=false`，与授权启用在报告和审计中严格区分；测试模块无副作用，只返回
  本地标记。正式门禁默认不会为漂移条目执行加载。
- 发现扫描通过 `Distribution.discover(path=[site])` 限定到临时分发根目录；真实部署中
  可改为对 `sys.path` / 受管 site-packages 调用 `entry_points(group=...)`。
