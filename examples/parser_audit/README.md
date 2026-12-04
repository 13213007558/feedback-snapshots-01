# YARD 解析扩展启用离线核对（parser-extension audit）

安全审阅策略：**只允许登记过、且在本次运行中获批准的 YARD 解析扩展参与构建**。
YARD 的构建会复用持久索引（`.yardoc`），并且 `YARD::Parser::SourceParser` 会按
文件 SHA1 校验和跳过未变更文件（`lib/yard/parser/source_parser.rb` 中
`return if Registry.checksums[file] == checksum`）。因此“索引里有某个扩展留下的
标记对象”只能证明它在**过去某次**运行过，不能证明批准的扩展**这次**真的运行过。

本目录与 `lib/yard/parser_audit/` 提供一组完全离线的核对，对命令行入口与 Ruby
入口分别取得三层证据并给出一致处置。

## 运行

```sh
# 仓库根目录，使用任务给定的 Ruby 3.3 环境
sh .feedback/ruby-env.sh ruby examples/parser_audit/run_offline_checks.rb
```

成功时末尾打印 `RESULT: PASS`，退出码为 0；任何处置不一致或契约断言失败时退出码为 1。
运行会重建 `examples/parser_audit/_audit_work/`，并刷新
`examples/parser_audit/AUDIT_REPORT.md`（中文报告）与 `_audit_work/summary.json`。

## 两个只记标记的本地扩展

- `examples/parser_audit/extensions/marker_alpha.rb` — 识别 `.mkalpha`，对象前缀 `MARK_ALPHA`
- `examples/parser_audit/extensions/marker_beta.rb` — 识别 `.mkbeta`，对象前缀 `MARK_BETA`

二者都继承 `YARD::ParserAudit::MarkerParser`：`parse` 时只做两件事——
向本次运行的调用迹线追加一条记录、注册一个带 run 溯源 docstring 的
`YARD::CodeObjects::ConstantObject`。扩展文件**不会自行注册**到
`SourceParser`；注册只由 `YARD::ParserAudit::DecisionGate` 在记录本次启用决定后执行。

登记目录（catalogue）是 `lib/yard/parser_audit/catalogue.rb` 中的唯一事实源；
批准策略是 `approvals/*.json`（`both.json`、`alpha-only.json`、`both-warm.json`）。

## 双入口

- 命令行入口：真实的 `bin/yardoc` 子进程，通过 YARD 原生的 `-e/--load` 钩子加载
  `yardoc_bootstrap.rb`（`YARD::CLI::Command#load_script`，在选项解析阶段、解析源码前执行）。
- Ruby 入口：同一进程内调用 `YARD::CLI::Yardoc.new.run(*argv)`，传入相同的 `-e` 引导与参数。

两端都经过同一个 `DecisionGate`（读 `YARD_AUDIT_*` 环境变量），证据都落盘后再由
`YARD::ParserAudit::Evidence` 统一判定，因此处置向量可直接比较。

另有一个面向审阅者的单阶段 CLI：

```sh
sh .feedback/ruby-env.sh ruby bin/yard-parser-audit \
  --db /tmp/audit/cache.yardoc --evidence-dir /tmp/audit/ev --run-id demo \
  --approve marker_alpha,marker_beta [--use-cache] \
  [--format text|json] examples/parser_audit/fixtures/alpha.mkalpha ...
```

单元/场景测试在 `spec/parser_audit/parser_audit_spec.rb`（完整开发 bundle 下
`bundle exec rspec spec/parser_audit`）。

## 三层证据与三类处置

| 证据层 | 文件 | 回答的问题 |
| --- | --- | --- |
| 启用决定 | `<cell>/evidence/decisions.json` | 本次 run 对每个登记扩展的决定：`installed` / `denied` / `unknown_approval`，绑定 `run_id`、策略名、进程号 |
| 实际调用 | `<cell>/evidence/invocations-<run-id>.jsonl` | 扩展解析器 `#parse` 本次是否真的被调用：文件、字节数、源 SHA1、时间、PID |
| 最终成品 | `<cell>/cache.yardoc/` + `baseline-<run-id>.json` + `phase-report.json` | 索引中的标记对象；与运行前快照按路径+内容指纹分区为 `fresh` / `regenerated` / `stale`，对象 docstring 记录创建它的 run |

每个扩展的处置（`Evidence`）：

- `executed`（**已执行**）：决定为 `installed` 且本次迹线至少有一条调用。
- `approved_not_executed`（**未执行**）：已批准并安装，但本次迹线为空
  （典型：暖缓存 + 未变更输入被校验和短路）。
- `not_approved`（**未批准**）：本次决定为 `denied`；索引里残留的同名对象只是旧缓存。

## 场景矩阵（脚本自动执行并断言）

1. `seed-both-cold`：两个扩展均批准、冷建缓存 → 两端均 `executed`，
   新生 `MARK_ALPHA_ALPHA_MKALPHA`、`MARK_BETA_BETA_MKBETA`。
2. `narrow-alpha-reuse`：仅批准 `marker_alpha`，复制阶段一缓存并复用（`-c`）；
   新增缓存未收录的输入 `inputs/alpha_narrow.mkalpha` 强制 alpha 本次真实调用：
   - `marker_alpha` = `executed`：新生 `MARK_ALPHA_ALPHA_NARROW_MKALPHA`，
     原 `MARK_ALPHA_ALPHA_MKALPHA` 因校验和命中被跳过、作为 `stale` 旧对象保留；
   - `marker_beta` = `not_approved`：决定 `denied`、零调用，
     `MARK_BETA_BETA_MKBETA` 仅作为宽许可旧缓存对象 `stale` 残留。
3. `warm-both-unchanged`：两个扩展仍都批准，但只给未变更的原始输入并复用校验和 →
   两端两个扩展均为 `approved_not_executed`（**未执行**），零调用、全部对象 `stale`。

每个阶段都分别跑 CLI 与 Ruby 入口，脚本断言两端处置向量完全一致，并校验上述契约；
完整结果见 `AUDIT_REPORT.md` 与 `_audit_work/summary.json`。
