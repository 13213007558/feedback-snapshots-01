# 插件清单签收与入口复核演示报告（UID 57241）

## 1. 结论摘要

管理员先签收插件清单（`plan-v1`，HMAC-SHA256 回执，内含每条入口在签收时刻的
**实际登记指纹**）；启用进程在发布更新之后才运行，重新发现注册表并逐项对账。

本次用一个临时分发 `demo-plugins 1.0.0` 在组 `demo.plugins` 下模拟两条入口
`alpha`、`beta`；发布更新**只把 alpha 的指向**从 `demoplugins.alpha:activate` 改为
`demoplugins.alpha_v2:activate`，分发包名与两个入口显示名保持不变。

- **beta（未改条目）→ `OLD_PLAN_STILL_VALID`（旧计划尚可用）**：plan-v1 签收时绑定的
  逐项指纹 = 更新后实时发现的指纹 = plan-v2 中记录的同一指纹；回执签名有效。
  因此 beta 可以继续依据 **plan-v1 回执中该条目的登记指纹证明（及管理员 HMAC 签收、
  审计链）** 被授权启用，且 `EntryPoint.load()` 真实加载 `beta.py` 并返回
  `local-marker-beta-v1`。
- **alpha（改向条目）→ `NEEDS_RE_REVIEW`（需要重新审阅）**：稳定坐标
  （分发包 `demo-plugins` / 组 `demo.plugins` / 显示名 `alpha`）未变，但入口文本与
  指纹改变。旧计划对 alpha 不再授权，门禁不加载它；诊断探针确认新指向真实解析到
  `alpha_v2.py` 并返回 `local-marker-alpha-v2`。管理员重新审阅并签收 `plan-v2` 后，
  alpha 才在新回执下被授权真实加载。

判定码写入 `comparison.json`、`review-*.json` 与 `audit.jsonl`，事后可逐条追查。

## 2. 临时分发与更新 diff

临时 site 目录：`/tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site`（运行结束后最终副本保存在 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57241/workspace/plugin_gate_demo_output/fixture-site`）。

更新 `entry_points.txt` 的唯一差异：

```diff
--- entry_points.txt (plan v1 release)
+++ entry_points.txt (updated release)
@@ -1,3 +1,3 @@
 [demo.plugins]
-alpha = demoplugins.alpha:activate
+alpha = demoplugins.alpha_v2:activate
 beta = demoplugins.beta:activate
```

更新后分发仍声明 `Name: demo-plugins`、`Version: 1.0.0`，入口名仍为 `alpha`、`beta`。
所有测试模块只定义 `MARKER` 常量与 `activate()`，返回本地标记，无其他行为。

工作区中保留的最终分发副本 `/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57241/workspace/plugin_gate_demo_output/fixture-site` 文件清单：

```text
demo_plugins-1.0.0.dist-info/METADATA
demo_plugins-1.0.0.dist-info/RECORD
demo_plugins-1.0.0.dist-info/entry_points.txt
demo_plugins-1.0.0.dist-info/top_level.txt
demoplugins/__init__.py
demoplugins/__pycache__/__init__.cpython-312.pyc
demoplugins/__pycache__/alpha_v2.cpython-312.pyc
demoplugins/__pycache__/beta.cpython-312.pyc
demoplugins/alpha.py
demoplugins/alpha_v2.py
demoplugins/beta.py
```

## 3. 指纹对账：旧计划证明 vs 新发现

指纹输入为 `(schema, distribution, distribution_version, group, entry_name, entry_value)`
的规范化 JSON 的 SHA-256，带 `sha256:` 前缀。

| 入口 | 分发包 | plan-v1 指向 | plan-v1 指纹 | 更新后实登记指纹 | plan-v2 指纹 | 三处是否一致 |
| --- | --- | --- | --- | --- | --- | --- |
| alpha | demo-plugins | demoplugins.alpha:activate | `sha256:2bd92bdf0befc750f400` | `sha256:d6f537ab0efa8b952146` | `sha256:d6f537ab0efa8b952146` | 不一致 |
| beta | demo-plugins | demoplugins.beta:activate | `sha256:1720d437dc21634f47bf` | `sha256:1720d437dc21634f47bf` | `sha256:1720d437dc21634f47bf` | 一致 |

## 4. 旧计划（plan-v1）复核结果（更新后、晚启动的进程）

| 入口 | 旧计划指向 | 实时指向 | 判定 | 授权实际加载 | 未授权诊断探针 |
| --- | --- | --- | --- | --- | --- |
| alpha | `demoplugins.alpha:activate` | `demoplugins.alpha_v2:activate` | `NEEDS_RE_REVIEW` | 授权加载: 无（旧计划拒绝） | 诊断探针: `/tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site/demoplugins/alpha_v2.py` → `local-marker-alpha-v2` |
| beta | `demoplugins.beta:activate` | `demoplugins.beta:activate` | `OLD_PLAN_STILL_VALID` | 授权加载: `/tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site/demoplugins/beta.py` → `local-marker-beta-v1` | 诊断探针: - |

关键加载证据（来自 `review-old-plan.json`）：

- beta 授权加载：`module_file=/tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site/demoplugins/beta.py`，
  marker=`local-marker-beta-v1`，
  `in_sys.modules=True`。
- alpha 旧计划下 `authorized_load=null`（门禁拒绝）；诊断探针：
  `module_file=/tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site/demoplugins/alpha_v2.py`，
  marker=`local-marker-alpha-v2`，`authorized=false`。

## 5. 重新签收 plan-v2 后的启用结果

| 入口 | 判定 | 实际加载模块文件 | 返回本地标记 | 进入 sys.modules |
| --- | --- | --- | --- | --- |
| alpha | `OLD_PLAN_STILL_VALID` | `/tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site/demoplugins/alpha_v2.py` | `local-marker-alpha-v2` | 是 |
| beta | `OLD_PLAN_STILL_VALID` | `/tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site/demoplugins/beta.py` | `local-marker-beta-v1` | 是 |

- alpha 在 plan-v2 下授权加载
  `/tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site/demoplugins/alpha_v2.py` →
  `local-marker-alpha-v2`。
- beta 继续加载
  `/tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site/demoplugins/beta.py` →
  `local-marker-beta-v1`，所依据的证明与第 3 节相同。

## 6. 未改条目继续依据的证明

beta 的继续启用不依赖“名字没变”这一表面条件，而是依赖可验证的逐项证据链：

1. 管理员签收的 `plan-v1.json` 中 beta 行含有 `fingerprint` 与签收时刻的完整
   `registered` 快照（版本、入口文本、dist-info 路径）；
2. 整个回执由本地管理员密钥做 HMAC-SHA256 签名（`signature` 字段），启用进程先验签；
3. 启用时重新扫描实际登记（先清 `importlib` 与 `importlib_metadata` 发现缓存），
   用相同输入重算指纹并逐字段比对；
4. 指纹相等 → `OLD_PLAN_STILL_VALID` → 才调用 `ep.load()` 真实导入并记录模块文件与标记；
5. 全程事件写入 `audit.jsonl`，plan-v2 中 beta 指纹与 plan-v1 完全相同，证明该条目
   跨越发布更新持续有效。

## 7. 自检清单

- [x] 初始分发恰好登记 alpha、beta 两条入口
- [x] plan-v1 回执 HMAC 签名可验证
- [x] alpha 指向确实发生变化
- [x] beta 行文本保持不变
- [x] 新指向模块 alpha_v2.py 已就位
- [x] 旧计划回执签名仍有效（计划本身未被篡改）
- [x] 未改条目 beta 判定为旧计划仍可用
- [x] 被改指向的 alpha 判定为需要重新审阅
- [x] beta 的逐项指纹证明延续匹配
- [x] alpha 在旧计划下不被授权加载
- [x] beta 经 EntryPoint.load 真正加载并返回本地标记 beta-v1
- [x] beta 实际加载模块文件可查: /tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site/demoplugins/beta.py
- [x] beta 模块确实进入 sys.modules（真实导入而非名称匹配）
- [x] alpha 新指向以“未授权诊断探针”真实加载 alpha_v2 并返回 alpha-v2 标记
- [x] alpha 新指向解析到新模块文件: /tmp/claude-501/plugin-gate-temp-dist-5i7xo_3w/site/demoplugins/alpha_v2.py
- [x] plan-v2 回执 HMAC 签名可验证
- [x] 未改条目 beta 的证明指纹在 plan-v1、更新后实登记、plan-v2 三处完全相同
- [x] alpha 重新签收绑定了新的登记指纹
- [x] plan-v2 下 alpha 新指向复核匹配
- [x] plan-v2 下 beta 仍复核匹配
- [x] alpha 按新签收真正加载 alpha_v2 模块并返回 local-marker-alpha-v2
- [x] beta 继续从原 beta.py 加载并返回 local-marker-beta-v1
- [x] 审计 JSONL 包含完整追查事件链（21 条事件）

## 8. 追查事件链（`audit.jsonl`，共 21 条；完整 JSON 载荷见该文件）

 1. `17:16:03` `demo_started`
 2. `17:16:03` `fixture_built`
 3. `17:16:03` `plan_signed`
 4. `17:16:03` `release_pointer_updated`
 5. `17:16:03` `review_started` — old-plan-vs-updated-registry
 6. `17:16:03` `receipt_verified`
 7. `17:16:03` `discovery_performed`
 8. `17:16:03` `drift_probe_loaded` — marker=local-marker-alpha-v2
 9. `17:16:03` `entry_reviewed` — alpha / NEEDS_RE_REVIEW
10. `17:16:03` `entry_enabled` — marker=local-marker-beta-v1
11. `17:16:03` `entry_reviewed` — beta / OLD_PLAN_STILL_VALID
12. `17:16:03` `review_finished` — old-plan-vs-updated-registry
13. `17:16:03` `plan_signed`
14. `17:16:03` `review_started` — re-signed-plan-v2-enablement
15. `17:16:03` `receipt_verified`
16. `17:16:03` `discovery_performed`
17. `17:16:03` `entry_enabled` — marker=local-marker-alpha-v2
18. `17:16:03` `entry_reviewed` — alpha / OLD_PLAN_STILL_VALID
19. `17:16:03` `entry_enabled` — marker=local-marker-beta-v1
20. `17:16:03` `entry_reviewed` — beta / OLD_PLAN_STILL_VALID
21. `17:16:03` `review_finished` — re-signed-plan-v2-enablement

## 9. 复现方式

```sh
.venv/bin/python demo_plugin_gate.py
# 或指定产物目录 / 临时目录
.venv/bin/python demo_plugin_gate.py --output-dir /tmp/plugin-gate-out --temp-root /tmp
# 自动化测试
.venv/bin/pytest tests/test_plugin_gate_review.py -q
```

独立 worker 也可单独运行（即“晚一些才启动的启用进程”；把 `<site>` 换成本次临时
分发的 site 目录，独立审计文件避免与整跑记录混淆）：

```sh
.venv/bin/python demo_plugin_gate.py worker --plan plugin_gate_demo_output/plan-v1.json --key plugin_gate_demo_output/admin-key.json --site <site> --group demo.plugins --audit /tmp/plugin-gate-manual-audit.jsonl --report /tmp/plugin-gate-manual-review.json --label manual --probe-drift
```
