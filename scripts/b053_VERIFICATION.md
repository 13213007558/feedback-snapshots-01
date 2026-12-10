# B053 — 页面内容流截断导致操作串页：修复与验证

任务：`feedback-20261210-system-storage-400-B053`（HexaPDF @ `83856790`）。

## 根因与修复

合成档的一页由多段 `/Contents` 流组成，其中一段在半条绘制命令处截断（末尾只剩操作数、
没有操作符）。旧的 `Content::Parser` 用 `raise_on_eos: true` + `loop` 吞掉 `StopIteration`
来结束解析，于是：

1. 末尾未完成命令积累的操作数被静默丢弃，损坏页仍“成功”列出，没有可定位错误；
2. 被截断的关键字（如 `cm` 切成 `c`、`re` 切成 `r`）会被当成完整操作符分派，`c` 甚至被
   误判为曲线命令；
3. 跨页复用同一个 `Processor` 时，上一页未闭合的图形状态（线宽/颜色/状态栈）会带到后一页；
   共享 `/Resources` 的页面之间缺少页边界隔离。

修复（均在工作树中，未提交）：

- `lib/hexapdf/content/parser.rb`
  - 不再依赖 `StopIteration` 结束；显式处理 `NO_MORE_TOKENS`：若仍有未归属操作符的操作数，
    抛出带字节位置的 `HexaPDF::MalformedPDFError`（“Content stream ends in the middle of a
    drawing command”）。未闭合数组/字符串等结构错误同样会正常抛出。
  - 新增 `strict:` 关键字（默认 `false`，保持宽松兼容）：严格模式下未知操作符名（截断关键字）
    也报可定位错误。类方法 `Parser.parse(..., strict: true)` 同步支持。
  - 新增 `operator_position`，记录最近分派操作符在内容串中的起始字节偏移。
- `lib/hexapdf/content/processor.rb`：新增 `reset_graphics_state!`，把图形状态与当前图形对象
  恢复为默认值。
- `lib/hexapdf/type/page.rb`
  - `Page#process_contents` 在解析每页前调用 `processor.reset_graphics_state!`（若支持），
    保证复用同一 Processor 跨页时不继承上一页参数；同一页内多段流仍按一条逻辑流处理，段间
    状态正常延续。
  - 新增 `Page#audit_contents(**options)`，返回 `Content::PageAudit`。
- `lib/hexapdf/content/auditor.rb`（新）：`HexaPDF::Content::Auditor` / `DrawingRecord` /
  `PageAudit` / `ParseError` / `SegmentInfo`。
  - `Auditor.audit_page(page)` 返回结构化结果：按顺序的 `DrawingRecord`（原始 PDF 操作符名、
    操作数副本、页索引/对象号、段索引/对象号、逻辑与段内偏移、操作后图形状态快照、是否已知
    操作符）；损坏时 `status=:error` 且 `error` 为带页/段定位的 `Content::ParseError`，
    已确认的前缀记录全部保留。
  - `Auditor.audit_document(doc)` 逐页独立审计，坏页只影响自己的结果。
  - `Auditor.each_record(page) { |record| ... }` 流式 API（默认不带状态快照，适合大文档），
    损坏时抛出带定位的 `ParseError`。
  - 每页使用全新 `Processor`，只读共享资源字典，从根本上杜绝跨页状态污染；不递归 Form
    XObject，`Do` 记录仍保留 XObject 名。
- `lib/hexapdf/cli/audit.rb`（新）并在 `lib/hexapdf/cli.rb` 注册 `hexapdf audit`：
  文本模式流式输出每条记录与状态，坏页打印定位错误并在全部页处理完后以退出码 1 结束；
  `--pages`、`--format json`、`--no-state`、`--password` 支持。
- `man/man1/hexapdf.1.md`：补充 `audit` 命令文档。
- 测试：`test/hexapdf/content/test_auditor.rb`（新，17 例）与
  `test/hexapdf/content/test_parser.rb`（新增 7 例截断/严格/定位用例）。

## 验收对应

- 单页 / 跳页 / 全文：`Auditor.audit_page(doc.pages[i])`、`doc.pages[跳页]`、
  `Auditor.audit_document(doc)` 的健康页记录（操作符顺序、操作数、段归属、偏移）完全一致；
  证据探针显式断言随机访问顺序不变。
- 合法无绘制结果命令：`q/Q/w/J/j/M/d/ri/gs/CS/cs/颜色/n/W/W*/BMC/...` 均作为记录保留，
  且带操作后的明确图形状态；完整空流、`q Q`、单独 `n` 均判定 complete。
- 坏命令定位与隔离：损坏页返回/抛出 `Content::ParseError`，含页索引与对象号、段索引与流
  对象号、逻辑/段内偏移；前缀记录保留；其它页（含共享同一 Resources 对象的页）记录与状态
  不受影响；标准 `Page#process_contents` 对坏页抛 `MalformedPDFError`、对相邻健康页正常。
- 终端：`bin/hexapdf audit FILE` 全量（坏档退出 1、stderr 无异常堆栈、报告含定位）、
  `--pages 3`（健康页退出 0）、`--format json`（可解析、含段定位）；既有
  `hexapdf inspect FILE psd <坏页>` 现在也以退出 1 和 `Problem encountered: ...` 报告截断。

## 运行方式

```sh
# 单元测试（使用题目准备的 .venv）
.venv/bin/ruby -Ilib -Itest test/hexapdf/content/test_parser.rb
.venv/bin/ruby -Ilib -Itest test/hexapdf/content/test_auditor.rb
.venv/bin/ruby -Ilib -Itest test/hexapdf/type/test_page.rb

# 38 项端到端验收探针（PASS/FAIL，失败时退出 1；可从任意 cwd 运行）
.venv/bin/ruby -Ilib scripts/b053_content_audit_probe.rb

# 性能/内存：P95 对比（git HEAD 纯净基线 vs 工作树）与 50 MiB 健康图稿 RSS
python3 scripts/run_b053_perf.py --mib 50 --p95-reps 3
```

## 实测数据（本机 macOS arm64 / Ruby 3.3.12，沙箱内）

- 功能探针：38/38 PASS，退出 0；两个新/改测试文件与 content、type/page、task/pdfa 等相关
  套件全部 0 failure / 0 error（环境中缺 `webrick`/`brotli`/`harfbuzz` 等可选 gem 的
  无关套件在基线同样报错）。
- P95（30 个递增健康图稿 fixture、每 fixture 180 个样本，3 轮中位数）：
  纯净基线解析路径 63.63 ms；修复后标准 `Parser`/`Page#process_contents` 路径 70.25 ms
  （+10.4%，含本机并发噪声；预算 +20%）。
- 50 MiB 样本（52,430,046 字节 PDF，解码内容 52,428,901 字节，8 段，7,487,144 条操作）：
  同一轮 wait4 峰值 RSS 基线标准路径 219.94 MiB、修复后标准路径 220.17 MiB
  （增量 +0.23 MiB，预算 16 MiB）。背靠背重复测量中审计流式路径相对基线的配对差值为
  −8.4 / −10.3 MiB（GC/堆高水位噪声内，无系统性增长）；CLI 文本流式路径同样为负增量。
