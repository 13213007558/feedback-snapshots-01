# YARD 解析扩展离线安全核对报告

- 生成时间（UTC）：2026-12-04T19:39:03Z
- 核对对象：两个仅记标记的本地 YARD 解析扩展 `marker_alpha`（`.mkalpha`）与 `marker_beta`（`.mkbeta`）
- 核对入口：命令行 `bin/yardoc -e examples/parser_audit/yardoc_bootstrap.rb`（子进程）
  与 Ruby 入口 `YARD::CLI::Yardoc.new.run(argv)`（同进程调用同一命令类）
- 证据分层：启用决定 `decisions.json`、实际调用 `invocations-<run>.jsonl`、最终成品 `.yardoc` 对象分区
- 两端处置一致性：**一致**

## 处置口径

- `executed` / **已执行**：本次运行的启用决定为安装，且本次调用迹线中存在该扩展的解析记录。
- `approved_not_executed` / **未执行**：本次已批准并安装，但解析器这次没有被调用（典型原因：复用缓存时 YARD 按文件校验和跳过未变更文件）。
- `not_approved` / **未批准**：本次启用决定为拒绝；索引中残留的同名标记对象只能来自旧缓存，不能证明该扩展本次运行过。
- 对象分区：`fresh` 本次新路径对象；`regenerated` 同路径但内容指纹变化；`stale` 与基线指纹一致的缓存保留旧对象。

## 场景矩阵

| 阶段 | 入口 | run_id | marker_alpha | marker_beta | 新生成对象 | 缓存保留旧对象 |
| --- | --- | --- | --- | --- | --- | --- |
| 阶段一：两个扩展均批准，冷建缓存 | cli | `cli-seed-both-cold` | **已执行** `executed`(调用 1, 新 1, 旧 0) | **已执行** `executed`(调用 1, 新 1, 旧 0) | `MARK_ALPHA_ALPHA_MKALPHA` `MARK_BETA_BETA_MKBETA` |  |
| 阶段二：仅批准 alpha，复用阶段一缓存 | cli | `cli-narrow-alpha-reuse` | **已执行** `executed`(调用 1, 新 1, 旧 1) | **未批准** `not_approved`(调用 0, 新 0, 旧 1) | `MARK_ALPHA_ALPHA_NARROW_MKALPHA` | `MARK_ALPHA_ALPHA_MKALPHA` `MARK_BETA_BETA_MKBETA` |
| 阶段三：两个均批准，暖缓存且输入不变（未执行见证） | cli | `cli-warm-both-unchanged` | **未执行（已批准、已安装，但本次解析未调用）** `approved_not_executed`(调用 0, 新 0, 旧 1) | **未执行（已批准、已安装，但本次解析未调用）** `approved_not_executed`(调用 0, 新 0, 旧 1) |  | `MARK_ALPHA_ALPHA_MKALPHA` `MARK_BETA_BETA_MKBETA` |
| 阶段一：两个扩展均批准，冷建缓存 | ruby | `ruby-seed-both-cold` | **已执行** `executed`(调用 1, 新 1, 旧 0) | **已执行** `executed`(调用 1, 新 1, 旧 0) | `MARK_ALPHA_ALPHA_MKALPHA` `MARK_BETA_BETA_MKBETA` |  |
| 阶段二：仅批准 alpha，复用阶段一缓存 | ruby | `ruby-narrow-alpha-reuse` | **已执行** `executed`(调用 1, 新 1, 旧 1) | **未批准** `not_approved`(调用 0, 新 0, 旧 1) | `MARK_ALPHA_ALPHA_NARROW_MKALPHA` | `MARK_ALPHA_ALPHA_MKALPHA` `MARK_BETA_BETA_MKBETA` |
| 阶段三：两个均批准，暖缓存且输入不变（未执行见证） | ruby | `ruby-warm-both-unchanged` | **未执行（已批准、已安装，但本次解析未调用）** `approved_not_executed`(调用 0, 新 0, 旧 1) | **未执行（已批准、已安装，但本次解析未调用）** `approved_not_executed`(调用 0, 新 0, 旧 1) |  | `MARK_ALPHA_ALPHA_MKALPHA` `MARK_BETA_BETA_MKBETA` |

## 逐阶段证据
### 阶段一：两个扩展均批准，冷建缓存 — cli 入口（`cli-seed-both-cold`）

- 注册表：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57213/workspace-003/examples/parser_audit/_audit_work/cli/seed-both-cold/cache.yardoc`
- 批准列表：`marker_alpha, marker_beta`（策略 `wide-both-registered`）

**marker_alpha** — 已执行（`executed`）
- 启用决定：`installed`
- 实际调用：1 次，文件 `alpha.mkalpha`
- 本次新生成：`MARK_ALPHA_ALPHA_MKALPHA`
- 缓存保留旧对象：无
- 成品溯源：`MARK_ALPHA_ALPHA_MKALPHA` 内容标记由 run `cli-seed-both-cold` 写入（fresh）
- 判定说明：本次运行解析器确实被调用 1 个新/重生成对象

**marker_beta** — 已执行（`executed`）
- 启用决定：`installed`
- 实际调用：1 次，文件 `beta.mkbeta`
- 本次新生成：`MARK_BETA_BETA_MKBETA`
- 缓存保留旧对象：无
- 成品溯源：`MARK_BETA_BETA_MKBETA` 内容标记由 run `cli-seed-both-cold` 写入（fresh）
- 判定说明：本次运行解析器确实被调用 1 个新/重生成对象

证据文件：`cli/seed-both-cold/evidence/decisions.json`、`cli/seed-both-cold/evidence/invocations-cli-seed-both-cold.jsonl`、`cli/seed-both-cold/evidence/phase-report.json`

### 阶段二：仅批准 alpha，复用阶段一缓存 — cli 入口（`cli-narrow-alpha-reuse`）

- 注册表：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57213/workspace-003/examples/parser_audit/_audit_work/cli/narrow-alpha-reuse/cache.yardoc`
- 批准列表：`marker_alpha`（策略 `narrow-alpha-only`）

**marker_alpha** — 已执行（`executed`）
- 启用决定：`installed`
- 实际调用：1 次，文件 `alpha_narrow.mkalpha`
- 本次新生成：`MARK_ALPHA_ALPHA_NARROW_MKALPHA`
- 缓存保留旧对象：`MARK_ALPHA_ALPHA_MKALPHA`
- 成品溯源：`MARK_ALPHA_ALPHA_MKALPHA` 内容标记由 run `cli-seed-both-cold` 写入（stale）
- 成品溯源：`MARK_ALPHA_ALPHA_NARROW_MKALPHA` 内容标记由 run `cli-narrow-alpha-reuse` 写入（fresh）
- 判定说明：本次运行解析器确实被调用 1 个新/重生成对象；另有 1 个同路径旧对象由缓存保留

**marker_beta** — 未批准（`not_approved`）
- 启用决定：`denied`
- 实际调用：0 次，文件 无
- 本次新生成：无
- 缓存保留旧对象：`MARK_BETA_BETA_MKBETA`
- 成品溯源：`MARK_BETA_BETA_MKBETA` 内容标记由 run `cli-seed-both-cold` 写入（stale）
- 判定说明：本次未批准、未加载该扩展；MARK_BETA_BETA_MKBETA 是宽许可旧缓存保留的标记，不能作为本次运行证据

校验和命中（YARD 因此跳过解析）：`alpha.mkalpha`, `beta.mkbeta`

证据文件：`cli/narrow-alpha-reuse/evidence/decisions.json`、`cli/narrow-alpha-reuse/evidence/invocations-cli-narrow-alpha-reuse.jsonl`、`cli/narrow-alpha-reuse/evidence/phase-report.json`

### 阶段三：两个均批准，暖缓存且输入不变（未执行见证） — cli 入口（`cli-warm-both-unchanged`）

- 注册表：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57213/workspace-003/examples/parser_audit/_audit_work/cli/warm-both-unchanged/cache.yardoc`
- 批准列表：`marker_alpha, marker_beta`（策略 `wide-both-warm-reuse`）

**marker_alpha** — 未执行（已批准、已安装，但本次解析未调用）（`approved_not_executed`）
- 启用决定：`installed`
- 实际调用：0 次，文件 无
- 本次新生成：无
- 缓存保留旧对象：`MARK_ALPHA_ALPHA_MKALPHA`
- 成品溯源：`MARK_ALPHA_ALPHA_MKALPHA` 内容标记由 run `cli-seed-both-cold` 写入（stale）
- 判定说明：已批准安装，但本次无解析调用；索引中的 MARK_ALPHA_ALPHA_MKALPHA 仅为缓存保留的旧对象

**marker_beta** — 未执行（已批准、已安装，但本次解析未调用）（`approved_not_executed`）
- 启用决定：`installed`
- 实际调用：0 次，文件 无
- 本次新生成：无
- 缓存保留旧对象：`MARK_BETA_BETA_MKBETA`
- 成品溯源：`MARK_BETA_BETA_MKBETA` 内容标记由 run `cli-seed-both-cold` 写入（stale）
- 判定说明：已批准安装，但本次无解析调用；索引中的 MARK_BETA_BETA_MKBETA 仅为缓存保留的旧对象

校验和命中（YARD 因此跳过解析）：`alpha.mkalpha`, `beta.mkbeta`

证据文件：`cli/warm-both-unchanged/evidence/decisions.json`、`cli/warm-both-unchanged/evidence/invocations-cli-warm-both-unchanged.jsonl`、`cli/warm-both-unchanged/evidence/phase-report.json`

### 阶段一：两个扩展均批准，冷建缓存 — ruby 入口（`ruby-seed-both-cold`）

- 注册表：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57213/workspace-003/examples/parser_audit/_audit_work/ruby/seed-both-cold/cache.yardoc`
- 批准列表：`marker_alpha, marker_beta`（策略 `wide-both-registered`）

**marker_alpha** — 已执行（`executed`）
- 启用决定：`installed`
- 实际调用：1 次，文件 `alpha.mkalpha`
- 本次新生成：`MARK_ALPHA_ALPHA_MKALPHA`
- 缓存保留旧对象：无
- 成品溯源：`MARK_ALPHA_ALPHA_MKALPHA` 内容标记由 run `ruby-seed-both-cold` 写入（fresh）
- 判定说明：本次运行解析器确实被调用 1 个新/重生成对象

**marker_beta** — 已执行（`executed`）
- 启用决定：`installed`
- 实际调用：1 次，文件 `beta.mkbeta`
- 本次新生成：`MARK_BETA_BETA_MKBETA`
- 缓存保留旧对象：无
- 成品溯源：`MARK_BETA_BETA_MKBETA` 内容标记由 run `ruby-seed-both-cold` 写入（fresh）
- 判定说明：本次运行解析器确实被调用 1 个新/重生成对象

证据文件：`ruby/seed-both-cold/evidence/decisions.json`、`ruby/seed-both-cold/evidence/invocations-ruby-seed-both-cold.jsonl`、`ruby/seed-both-cold/evidence/phase-report.json`

### 阶段二：仅批准 alpha，复用阶段一缓存 — ruby 入口（`ruby-narrow-alpha-reuse`）

- 注册表：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57213/workspace-003/examples/parser_audit/_audit_work/ruby/narrow-alpha-reuse/cache.yardoc`
- 批准列表：`marker_alpha`（策略 `narrow-alpha-only`）

**marker_alpha** — 已执行（`executed`）
- 启用决定：`installed`
- 实际调用：1 次，文件 `alpha_narrow.mkalpha`
- 本次新生成：`MARK_ALPHA_ALPHA_NARROW_MKALPHA`
- 缓存保留旧对象：`MARK_ALPHA_ALPHA_MKALPHA`
- 成品溯源：`MARK_ALPHA_ALPHA_MKALPHA` 内容标记由 run `ruby-seed-both-cold` 写入（stale）
- 成品溯源：`MARK_ALPHA_ALPHA_NARROW_MKALPHA` 内容标记由 run `ruby-narrow-alpha-reuse` 写入（fresh）
- 判定说明：本次运行解析器确实被调用 1 个新/重生成对象；另有 1 个同路径旧对象由缓存保留

**marker_beta** — 未批准（`not_approved`）
- 启用决定：`denied`
- 实际调用：0 次，文件 无
- 本次新生成：无
- 缓存保留旧对象：`MARK_BETA_BETA_MKBETA`
- 成品溯源：`MARK_BETA_BETA_MKBETA` 内容标记由 run `ruby-seed-both-cold` 写入（stale）
- 判定说明：本次未批准、未加载该扩展；MARK_BETA_BETA_MKBETA 是宽许可旧缓存保留的标记，不能作为本次运行证据

校验和命中（YARD 因此跳过解析）：`alpha.mkalpha`, `beta.mkbeta`

证据文件：`ruby/narrow-alpha-reuse/evidence/decisions.json`、`ruby/narrow-alpha-reuse/evidence/invocations-ruby-narrow-alpha-reuse.jsonl`、`ruby/narrow-alpha-reuse/evidence/phase-report.json`

### 阶段三：两个均批准，暖缓存且输入不变（未执行见证） — ruby 入口（`ruby-warm-both-unchanged`）

- 注册表：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261205-0000/jobs/57213/workspace-003/examples/parser_audit/_audit_work/ruby/warm-both-unchanged/cache.yardoc`
- 批准列表：`marker_alpha, marker_beta`（策略 `wide-both-warm-reuse`）

**marker_alpha** — 未执行（已批准、已安装，但本次解析未调用）（`approved_not_executed`）
- 启用决定：`installed`
- 实际调用：0 次，文件 无
- 本次新生成：无
- 缓存保留旧对象：`MARK_ALPHA_ALPHA_MKALPHA`
- 成品溯源：`MARK_ALPHA_ALPHA_MKALPHA` 内容标记由 run `ruby-seed-both-cold` 写入（stale）
- 判定说明：已批准安装，但本次无解析调用；索引中的 MARK_ALPHA_ALPHA_MKALPHA 仅为缓存保留的旧对象

**marker_beta** — 未执行（已批准、已安装，但本次解析未调用）（`approved_not_executed`）
- 启用决定：`installed`
- 实际调用：0 次，文件 无
- 本次新生成：无
- 缓存保留旧对象：`MARK_BETA_BETA_MKBETA`
- 成品溯源：`MARK_BETA_BETA_MKBETA` 内容标记由 run `ruby-seed-both-cold` 写入（stale）
- 判定说明：已批准安装，但本次无解析调用；索引中的 MARK_BETA_BETA_MKBETA 仅为缓存保留的旧对象

校验和命中（YARD 因此跳过解析）：`alpha.mkalpha`, `beta.mkbeta`

证据文件：`ruby/warm-both-unchanged/evidence/decisions.json`、`ruby/warm-both-unchanged/evidence/invocations-ruby-warm-both-unchanged.jsonl`、`ruby/warm-both-unchanged/evidence/phase-report.json`

## 一致性核对

- 阶段 `seed-both-cold`：CLI 与 Ruby 处置向量 **一致**
  - `marker_alpha`：CLI=executed，Ruby=executed
  - `marker_beta`：CLI=executed，Ruby=executed
- 阶段 `narrow-alpha-reuse`：CLI 与 Ruby 处置向量 **一致**
  - `marker_alpha`：CLI=executed，Ruby=executed
  - `marker_beta`：CLI=not_approved，Ruby=not_approved
- 阶段 `warm-both-unchanged`：CLI 与 Ruby 处置向量 **一致**
  - `marker_alpha`：CLI=approved_not_executed，Ruby=approved_not_executed
  - `marker_beta`：CLI=approved_not_executed，Ruby=approved_not_executed

## 结论

- 窄批准阶段（仅 `marker_alpha`）两端一致：`marker_alpha` 为 已执行(`executed`)，`marker_beta` 为 未批准(`not_approved`)。
- `marker_beta` 的 `MARK_BETA_*` 对象仍出现在复用的宽许可缓存中，但本次决定为未批准且迹线为空：索引标记是旧对象残留，不构成本次运行证据。
- `marker_alpha` 通过窄批准后，依靠缓存未收录的新输入 `alpha_narrow.mkalpha` 产生本次调用与新对象；其原始 `alpha.mkalpha` 因校验和命中被跳过，对应的 `MARK_ALPHA_ALPHA_MKALPHA` 作为旧对象保留。
- 暖缓存阶段（两个扩展均批准、输入不变）中，两端的两个扩展均为 `approved_not_executed`（未执行）：批准与安装事实存在，但校验和短路使解析器零调用，所有标记对象均为缓存旧对象。这证明“索引里有标记”不能证明“批准的扩展这次运行过”。
- 核对结论：命令行与 Ruby 入口在全部阶段给出一致处置，三类状态（未批准/未执行/已执行）均有独立证据支撑。

## 复现方式

```sh
sh .feedback/ruby-env.sh ruby examples/parser_audit/run_offline_checks.rb
```

原始证据位于 `examples/parser_audit/_audit_work/<entry>/<phase>/evidence/`。