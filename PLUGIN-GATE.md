# 交付说明：插件清单签收与入口复核（UID 57241）

本目录在 `importlib_metadata` 快照之上新增了一个**自包含**的门禁演示与测试，未改动
`importlib_metadata/` 任何上游文件。

**一条命令复现完整验收场景：**

```sh
.venv/bin/python demo_plugin_gate.py
```

预期结尾输出 `DEMO_OK`，并在 `plugin_gate_demo_output/report.md` 生成中文证据报告。

**场景覆盖（与任务验收原话逐项对应）：**

- 管理员先签收清单（`plan-v1.json`，HMAC 回执 + 每条入口的实际登记指纹），启用由
  独立 `worker` 子进程在更新之后才执行；
- 临时分发 `demo-plugins` 模拟两条初始入口 `alpha`/`beta`，仅更新 `alpha` 一项指向
  （`alpha:activate` → `alpha_v2:activate`），分发包名与入口显示名保留；
- 启用时清缓存重新发现实际登记，逐项比对签名指纹：
  - `beta` → `OLD_PLAN_STILL_VALID`：旧计划证明仍可用，`EntryPoint.load()` 真实加载
    `beta.py`，返回 `local-marker-beta-v1`；其依据是 plan-v1 中 HMAC 签收的逐项指纹
    与更新后实登记、plan-v2 三处一致；
  - `alpha` → `NEEDS_RE_REVIEW`：旧计划拒绝授权；诊断探针证明新指向加载
    `alpha_v2.py` 返回 `local-marker-alpha-v2`；重新签收 plan-v2 后才授权真实加载；
- 全部判定、加载模块路径、标记与事件写入 `plugin_gate_demo_output/audit.jsonl`
  （21 条事件）和 `comparison.json`，可追查；
- 测试插件模块只返回本地标记。

**验证：**

```sh
.venv/bin/pytest tests/test_plugin_gate_review.py -q   # 8 passed
```

机制、判定码、证明链与手动 worker 用法见 `plugin_gate/README.md`；完整证据见
`plugin_gate_demo_output/report.md` 与 `plugin_gate_demo_output/`。
