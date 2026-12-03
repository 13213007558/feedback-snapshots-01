# 自动对账报表：可选封包与诊断策略

基于 XlsxWriter `constant_memory` 模式，按“先汇总、后明细”的日常顺序流式生成
含 `汇总`、`明细` 两个工作表的对账工作簿，并在封包成功、最终输出确认通过后
才发布到固定位置。

## 流水线三阶段

1. `build`：在每次运行独立的 `tmp/run-<id>/` 目录中流式写两个工作表，
   每个工作表的行数据先落到行临时文件。
2. `package`：`workbook.close()` 触发封包，工作表 XML 等部件先成为待封包
   临时文件，再写入暂存工作簿 `staged/staged.xlsx`。
3. `confirm`：用标准库 `zipfile` 校验暂存簿结构与 CRC、读回数据，
   通过后 `os.replace` 原子替换固定位置 `published/reconciliation.xlsx`，
   替换后再次校验。任何失败都不会触碰已发布的旧报表。

## 可选策略 `PackagingPolicy`

- `retain_sheets`：故障时保留哪些工作表（`汇总`/`明细`）的处理状态。
- `diagnostics`：获准落盘的诊断种类，未列出的一律不写出。默认仅
  `traceback` 与 `environment` 两类文本诊断，不含业务数据文件。
  可选 `sheet_state`、`row_tmp`、`package_file`、`staged_workbook`。
- `fault`：验证用受控故障（`package_midway` / `final_confirm`），
  日常运行为 `None`。

## 三类文件各自的清理时机

- 流式行临时文件：工作表封包装配时由 XlsxWriter 自行 `unlink`；
  故障中未装配的行临时文件在运行收尾时清理，获准保留的复制到
  `diagnostics/<run-id>/` 后再删原件。
- 待封包 XML / 暂存工作簿：成功路径写入 zip 后由库删除 XML、暂存簿经
  `os.replace` 移走；失败时未获准诊断保留的在收尾删除，获准的复制进
  诊断目录后删除 `staged/` 原件。
- 已发布报表：流水线从不自动删除，只有确认通过的新成品才能原子替换它。

## 回执与重跑判断

每次运行在 `receipts/` 写下结构化 JSON（另存 `receipt.json` 最新副本），
含阶段、故障、两张表的处理状态、故障时刻磁盘上的临时文件清单、获准写出
的诊断、固定位置成品状态，以及 `can_rerun_same_input` 与理由。值班员结合
回执与实际剩余文件即可判断能否用同一批输入重跑（输入指纹写入回执）。

## 验证

```sh
python -m unittest reconcile_report.tests.test_pipeline -v
python -m reconcile_report.demo            # 两类故障 + 同批重跑的端到端演示
```

演示固定使用两部门样例（见 `sample_data.py`），断言固定位置始终能打开
完整工作簿、重跑前后汇总与明细数据逐格一致、临时目录按阶段清空。
