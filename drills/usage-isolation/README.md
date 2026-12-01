# 发布用途隔离演练（in-toto usage isolation drill）

本目录用一个**只写本地标记**的小程序和**临时测试签名**，复现并验收
“正式交付”与“同名演练”在生成、持久化归档、验证候选选择三个阶段的隔离。

## 背景

构建工程师用 `in-toto-mock` 反复演练同一个发布步骤（例如 `release`），
正式流水线也会把同名步骤的交付记录放进供复核的目录。若两类记录只靠
`<step>.<keyid>.link` 文件名区分，同步骤、同功能键的多个候选会互相覆盖，
验证器也无法表达“只允许正式用途”的策略。

本次在 in-toto 中新增了可选的 Link 用途字段与显式用途策略层：

- `in_toto/models/link.py`：`Link.usage` 可选字段（取值如 `formal` / `drill`），
  并定义 `USAGE_FORMAL`、`USAGE_DRILL` 与标签格式校验。`usage` 为空时
  `signable_bytes` 与旧版本完全一致，旧记录的签名仍可被现有入口验证。
- `in_toto/runlib.py`：`in_toto_run(..., usage=None)` 透传用途；
  `in_toto_mock(..., usage="drill")` 默认把 mock 产物标记为演练用途。
- `in_toto/in_toto_run.py`、`in_toto/in_toto_mock.py`：新增 `--usage` 参数
  （mock 默认 `drill`，run 默认不写用途，保持向后兼容）。
- `in_toto/usage_policy.py`：归档、候选评估与策略选择库 + 诊断 CLI
  （`python -m in_toto.usage_policy select|inspect`，注册名
  `in-toto-usage-select`）。它扫描归档中的**全部**候选文件，逐条给出
  usage、签名校验、来源授权、选中/排除与理由；结果按确定性顺序输出，
  与归档顺序无关；选中项可暂存为 `in-toto-verify` 要求的规范文件名。
- 正式验证入口 `in-toto-verify` / `in_toto.verifylib.in_toto_verify`
  行为不变：缺用途资料的旧文件仍走原有加载、验签、阈值与规则流程。

## 一键复跑

从仓库根目录执行（使用仓库自带 `.venv`，无需网络）：

```sh
.venv/bin/python drills/usage-isolation/run_drill.py
```

脚本会重建 `evidence/`，生成全部证据并在结束时输出
`ALL 22 CHECKS PASSED`（任一验收项失败则退出码为 1）。

## 演练内容

1. 生成三对临时 Ed25519 测试密钥：`root`（签布局）、`func`（布局登记的
   发布功能键，正式记录与两份演练共用）、`legacy`（未登记来源，用于旧记录）。
2. 构建并签名单步骤布局 `release.layout`（步骤 `release`，threshold=1，
   仅授权 `func`）。
3. 依次生成四份记录：
   - 正式交付：`in-toto-run --usage formal --signing-key func_priv.pem`；
   - 演练 A/B：`in-toto-mock --usage drill` 运行 `marker_step.py`，
     再用 `in-toto-sign` 以同一 `func` 键签名（保留未签名 `release.link`
     调试产物）；
   - 旧记录：`in-toto-run` 以未登记的 `legacy` 键签名，并删除 JSON 中的
     `usage` 字段模拟历史文件。
4. 按两种顺序归档到 `evidence/archives/order-generation/` 与
   `evidence/archives/order-reversed/`，候选使用唯一文件名并写
   `archive-manifest.json`（sha256、usage、keyid）。
5. 对每个归档调用用途策略选择器（带布局做签名/授权核对），把唯一选中的
   `formal` 暂存为 `release.<func-keyid8>.link`，再调用真实入口
   `in-toto-verify`（`--verification-keys root_pub.pem`）。
6. 旧记录兼容性：`in-toto-sign --verify` 用 legacy 公钥校验缺用途的旧文件
   （退出 0）；再把旧记录放入链接目录调用 `in-toto-verify`，得到明确的
   `ThresholdVerificationError`（退出 1），证明现有入口能处理旧文件并给出
   可核对结论。
7. 失败韧性：注入“标记命令返回 3”（mock 仍产出带 `return-value=3` 的诊断
   链接）与“生成命令不存在”（mock 退出 1、无链接）；比对正式记录在失败
   前后的 sha256，并重跑选择器与 `in-toto-verify`。

## 证据索引（`evidence/`）

- `DRILL_REPORT.md`：中文汇总报告（返回值、选择依据表、检查清单）。
- `summary.json`：全量命令 argv/退出码/日志路径与检查结果。
- `layout/`、`keys/`：签名布局与临时测试密钥。
- `runs/01-formal/...`、`runs/02-drill-a/...`、`runs/03-drill-b/...`、
  `runs/04-legacy/...`：每份记录的独立工作目录、标记文件与链接。
- `archives/*/candidates/` 与 `archive-manifest.json`：两种顺序的归档。
- `selection/*/decision.json`：每个候选的逐条选择依据；`selection/*/staged/`
  为喂给正式验证器的规范链接目录。
- `verify/verify-order-*.log`：真实 `in-toto-verify` 完整输出；
  `verify/layout-signature-library.json`：库级布局验签返回值。
- `transcript/`：所有 CLI 调用的命令行、退出码与完整输出。
- `failure/failure-resilience.json`、`formal-hashes-before/after-failure.json`：
  失败注入与保留性结论。

## 单独使用选择器

```sh
# 查看单个候选读出的用途/签名身份
.venv/bin/python -m in_toto.usage_policy inspect \
  --file evidence/archives/order-generation/candidates/01__drill-a__release__*.link

# 显式正式用途策略 + 布局信任核对 + 暂存规范链接（决策 JSON 打印到 stdout）
.venv/bin/python -m in_toto.usage_policy select \
  --archive evidence/archives/order-generation \
  --step release \
  --layout evidence/layout/release.layout \
  --allowed-usage formal \
  --stage evidence/selection/manual-staged

# 然后用实际验证入口复核暂存目录
.venv/bin/in-toto-verify \
  --layout evidence/layout/release.layout \
  --verification-keys evidence/keys/root_pub.pem \
  --link-dir evidence/selection/manual-staged -v
```

## 自动化测试

新增 `tests/test_usage_policy.py`（10 个用例）覆盖：`Link.usage` 校验与
旧签名字节兼容、mock 默认 `drill`、run 透传 `formal`、两顺序选择一致性、
drill 同键但被用途排除、未登记旧记录判定、暂存目录经真实
`in_toto_verify` 库入口验证通过、CLI 入口。

```sh
.venv/bin/python -m pytest -q -o addopts= tests/test_usage_policy.py \
  tests/models/test_link.py tests/models/test_envelope.py \
  tests/test_rulelib.py
```

注：本沙箱内 GPG 相关测试因 `gpg` 子进程超时无法运行（与本特性无关）；
其余模型/CLI/verifylib 非 GPG 测试均通过。
