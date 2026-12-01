# in-toto 发布用途隔离演练报告

- 生成时间：2026-12-01 16:27:44 UTC
- Python：3.12.11（`/Users/apple/Documents/用户反馈项目/run-control/launch-20261202-0000/jobs/57026/workspace/.venv/bin/python`）
- in-toto：`3.0.0`（可编辑安装，指向本工作区）
- 步骤名：`release`；标记程序：`drills/usage-isolation/marker_step.py`（只写本地标记）
- 签名：本次临时生成的 Ed25519 测试密钥，存于 `evidence/keys/`，无网络访问

## 1. 演练序列与产物

按顺序生成四份记录：

| 顺序 | 记录 | 生成入口 | 用途 `usage` | 签名来源 |
| --- | --- | --- | --- | --- |
| 1 | 正式交付 `formal` | `in-toto-run --usage formal` | `formal` | 已登记功能键 `func` |
| 2 | 同名演练 `drill-a` | `in-toto-mock --usage drill` + `in-toto-sign` | `drill` | 同一已登记功能键 `func` |
| 3 | 同名演练 `drill-b` | `in-toto-mock --usage drill` + `in-toto-sign` | `drill` | 同一已登记功能键 `func` |
| 4 | 旧记录 `legacy` | `in-toto-run`（独立旧键）并移除 `usage` 字段 | 缺失 | 未登记来源键 `legacy` |

临时密钥 keyid：root=`17d451b87a5bd7a5`，func=`6cf4c371460530a6`，legacy=`5a3c8d7a457a5cc8`。

四份记录分别在两个归档目录中按不同顺序归档：

- `evidence/archives/order-generation/`：归档顺序 formal → drill-a → drill-b → legacy
- `evidence/archives/order-reversed/`：归档顺序 legacy → drill-b → drill-a → formal
- 每个候选以 `<序号>__<记录id>__<步骤>__<keyid8>.link` 唯一命名，并由 `archive-manifest.json` 记录 sha256、用途与签名 keyid；归档顺序不影响选择结果。

## 2. 布局验签返回值

- 库入口 `in_toto.verifylib.verify_metadata_signatures(...)` 调用结果：`verified=True`，返回值 `None`（成功时按接口约定返回 `None`，未抛出异常）。
- 实际 CLI `in-toto-sign --verify -f release.layout -k root_pub.pem` 退出码：`0`（日志：`evidence/transcript/00-layout-sign-verify.log`）。
- 两次 `in-toto-verify` 正式验证的第一步同样执行布局验签，退出码见下节。
- 结构化留存：`evidence/verify/layout-signature-library.json`。

## 3. 候选选择依据（明确用途策略）

策略 `UsagePolicy(allowed_usages=('formal',), verify_signatures=True)`：仅允许 `formal` 用途；并用布局中登记的键校验签名与步骤授权。选择入口为 `python -m in_toto.usage_policy select`（调试/诊断入口），完整 JSON 决策（含每个候选的逐条理由）见各 `selection/<order>/decision.json`。

### 归档顺序 `order-generation`

- 选择器退出码：`0`；选中记录：`['formal']`；选中 sha256：`498994281462464e2ef3fb72`
- 暂存给正式验证器的规范文件：`release.6cf4c371.link`，与正式记录字节一致：`True`
- 实际验证入口 `in-toto-verify` 退出码：`0`，通过结论：`True`；日志：`evidence/verify/verify-order-generation.log`

| 候选文件 | usage | 签名 keyid | 签名校验 | 来源已登记 | 结论 | 选择依据（摘要） |
| --- | --- | --- | --- | --- | --- | --- |
| `00__formal__release__6cf4c371.link` | `formal` | `6cf4c371` | `6cf4c371` | `True` | **选中** | usage 'formal' matches allowed usages ['formal']；signature verifies under layout-registered key '6cf4c371'；source key '6cf4c371' is a registered functionary authorized for step 'release'；SELECTED: candidate is a permi... |
| `01__drill-a__release__6cf4c371.link` | `drill` | `6cf4c371` | `6cf4c371` | `True` | **排除** | usage 'drill' is outside allowed usages ['formal']; same-named rehearsal/drill candidate is not a permitted formal use；signature verifies under layout-registered key '6cf4c371'；source key '6cf4c371' is a registered fu... |
| `02__drill-b__release__6cf4c371.link` | `drill` | `6cf4c371` | `6cf4c371` | `True` | **排除** | usage 'drill' is outside allowed usages ['formal']; same-named rehearsal/drill candidate is not a permitted formal use；signature verifies under layout-registered key '6cf4c371'；source key '6cf4c371' is a registered fu... |
| `03__legacy__release__5a3c8d7a.link` | `缺失` | `5a3c8d7a` | `-` | `False` | **排除** | link carries no usage field (legacy record without usage metadata)；explicit usage policy allows ['formal'] only; untagged legacy candidate is not selectable；signature does not verify under any key registered in the la... |

### 归档顺序 `order-reversed`

- 选择器退出码：`0`；选中记录：`['formal']`；选中 sha256：`498994281462464e2ef3fb72`
- 暂存给正式验证器的规范文件：`release.6cf4c371.link`，与正式记录字节一致：`True`
- 实际验证入口 `in-toto-verify` 退出码：`0`，通过结论：`True`；日志：`evidence/verify/verify-order-reversed.log`

| 候选文件 | usage | 签名 keyid | 签名校验 | 来源已登记 | 结论 | 选择依据（摘要） |
| --- | --- | --- | --- | --- | --- | --- |
| `00__legacy__release__5a3c8d7a.link` | `缺失` | `5a3c8d7a` | `-` | `False` | **排除** | link carries no usage field (legacy record without usage metadata)；explicit usage policy allows ['formal'] only; untagged legacy candidate is not selectable；signature does not verify under any key registered in the la... |
| `01__drill-b__release__6cf4c371.link` | `drill` | `6cf4c371` | `6cf4c371` | `True` | **排除** | usage 'drill' is outside allowed usages ['formal']; same-named rehearsal/drill candidate is not a permitted formal use；signature verifies under layout-registered key '6cf4c371'；source key '6cf4c371' is a registered fu... |
| `02__drill-a__release__6cf4c371.link` | `drill` | `6cf4c371` | `6cf4c371` | `True` | **排除** | usage 'drill' is outside allowed usages ['formal']; same-named rehearsal/drill candidate is not a permitted formal use；signature verifies under layout-registered key '6cf4c371'；source key '6cf4c371' is a registered fu... |
| `03__formal__release__6cf4c371.link` | `formal` | `6cf4c371` | `6cf4c371` | `True` | **选中** | usage 'formal' matches allowed usages ['formal']；signature verifies under layout-registered key '6cf4c371'；source key '6cf4c371' is a registered functionary authorized for step 'release'；SELECTED: candidate is a permi... |

两种归档顺序选中的正式记录 sha256 完全相同，证明候选选择与归档顺序/目录遍历顺序无关。

## 4. 旧记录（缺用途资料、来源未登记）的处理

- 旧记录由未登记的 `legacy` 临时键签名，文件中已移除 `usage` 字段模拟历史产物。
- 现有签名入口 `in-toto-sign --verify` 用 legacy 公钥校验该旧文件：退出码 `0`，说明新增可选字段后旧签名字节兼容。
- 将该旧记录以规范文件名放入链接目录后调用实际 `in-toto-verify`：退出码 `1`；验证器正常解析（不因缺 `usage` 报错），在签名/阈值阶段判定来源未登记并抛出 `ThresholdVerificationError`，日志：`evidence/transcript/verify-legacy-unregistered.log`。
- 结论：existing in-toto-verify entry parsed the usage-less old record, found its source key unregistered/invalid for the authorized functionary, and raised ThresholdVerificationError (exit 1)

## 5. 演练生成失败时的保留性验证

- 失败命令（标记程序返回 3）：`in-toto-mock` 退出码 `0`，仍写出诊断链接，记录的 `return-value=3`。
- 硬生成失败（命令不存在）：`in-toto-mock` 退出码 `1`，未写出链接（`no_link_written=True`）。
- 正式记录哈希前后一致：`True`（覆盖正式运行链接、两份归档中的正式候选、暂存链接、布局与两份清单）。
- 失败后归档候选数仍为 4，归档未被污染：`True`。
- 失败后重跑选择器：退出码 `0`，仍选中同一正式记录：`True`；重跑 `in-toto-verify`：退出码 `0`，通过：`True`。
- 结构化证据：`evidence/failure/failure-resilience.json`、`evidence/failure/formal-hashes-before-failure.json`、`evidence/failure/formal-hashes-after-failure.json` 及同目录日志。

## 6. 验收检查清单

| 检查项 | 结果 | 说明 |
| --- | --- | --- |
| layout-signature-library-returns | ✅ 通过 | verify_metadata_signatures -> None |
| layout-signature-cli-verify | ✅ 通过 | in-toto-sign --verify exit=0 |
| generate-formal | ✅ 通过 | in-toto-run --usage formal exit=0, link=release.6cf4c371.link |
| generate-drill-a | ✅ 通过 | mock exit=0, sign exit=0, signed=release.6cf4c371.link |
| generate-drill-b | ✅ 通过 | mock exit=0, sign exit=0, signed=release.6cf4c371.link |
| generate-legacy-unregistered | ✅ 通过 | in-toto-run legacy key exit=0 |
| legacy-missing-usage-still-verifies | ✅ 通过 | in-toto-sign --verify on usage-less old record exits 0 |
| archive-order-generation | ✅ 通过 | archived 4 candidates in order ['formal', 'drill-a', 'drill-b', 'legacy'] |
| archive-order-reversed | ✅ 通过 | archived 4 candidates in order ['legacy', 'drill-b', 'drill-a', 'formal'] |
| selection-order-generation-selects-formal-only | ✅ 通过 | selected=['formal'] sha=498994281462 |
| selection-order-generation-stages-canonical | ✅ 通过 | staged release.6cf4c371.link byte-identical to formal record |
| verify-order-generation-real-entry-passes | ✅ 通过 | in-toto-verify exit=0 |
| selection-order-reversed-selects-formal-only | ✅ 通过 | selected=['formal'] sha=498994281462 |
| selection-order-reversed-stages-canonical | ✅ 通过 | staged release.6cf4c371.link byte-identical to formal record |
| verify-order-reversed-real-entry-passes | ✅ 通过 | in-toto-verify exit=0 |
| selection-order-independent | ✅ 通过 | both archival orders select the same formal bytes |
| legacy-record-handled-by-real-verify | ✅ 通过 | in-toto-verify exit=1 with a clear threshold/authorization conclusion |
| failed-step-command-is-diagnosable | ✅ 通过 | mock preserved diagnostic link with return-value=3 |
| hard-generation-failure-exits-nonzero | ✅ 通过 | missing-command mock exit=1, no link written |
| formal-records-survive-failure | ✅ 通过 | sha256 of formal link, both archives, staging and layout unchanged |
| archives-not-polluted-by-failed-drills | ✅ 通过 | both archives still contain exactly the four intended candidates |
| diagnostics-survive-failure | ✅ 通过 | selector still picks formal and in-toto-verify still passes |

## 7. 复跑方式与产物索引

```sh
# 从仓库根目录
.venv/bin/python drills/usage-isolation/run_drill.py

# 仅查看候选选择决策（也可直接用已生成的归档）
.venv/bin/python -m in_toto.usage_policy select \
  --archive drills/usage-isolation/evidence/archives/order-generation \
  --step release \
  --layout drills/usage-isolation/evidence/layout/release.layout \
  --allowed-usage formal \
  --stage drills/usage-isolation/evidence/selection/manual-staged
```

关键产物：
- `evidence/summary.json`：全量命令返回码与检查结果
- `evidence/generation.json`：四份记录的生成命令与日志索引
- `evidence/archives/*/archive-manifest.json`：两种顺序的归档清单
- `evidence/selection/*/decision.json`：候选选择与逐条依据
- `evidence/verify/verify-*.log`：真实 `in-toto-verify` 输出
- `evidence/failure/failure-resilience.json`：失败注入与保留性结论
