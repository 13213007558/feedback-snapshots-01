# B051 验证记录：对象流尾部截断导致独立索引串号

## 问题

内部图稿归档的某个 `ObjStm` 在解码内容末尾丢失了最后几字节，流头部的
`N` 组 `oid offset` 仍然完整，因此同流中位于损坏条目之前的两个（或多个）对象
仍可独立展开。旧实现中 `HexaPDF::Type::ObjectStream::Data` 用一个共享
`Tokenizer` 在整段解码数据上按绝对偏移跳转解析，条目没有自己的可读边界；
压缩对象加载失败后 `Parser#load_object` 的兜底会进入全文件交叉引用重建，
而重建只扫描裸 `N G obj`，看不到对象流条目。配合 `Revision` 按返回对象的
oid 缓存，访问顺序（先第一页再末页 vs 直接打开末页/随机访问）会改变清单与
编号归属，出现把同流健康对象编号借给缺尾对象、同号假对象或页树
`NoMethodError` 崩溃。

## 根因与修复

- `lib/hexapdf/type/object_stream.rb`
  - `ObjectStream::Data` 保留 `@oids/@offsets/@tokenizer`（`hexapdf usage`
    仍依赖这些内部项），新增 `#entry(index)` 描述条目的权威 oid 与半开字节
    范围 `[offset, next_offset)`（末条到解码数据末尾）。
  - `#object_by_index` 改为在**每个条目自己的字节切片**上使用**独立
    Tokenizer** 解析，彻底消除共享扫描器/分片状态与访问顺序的相互影响；
    越界或残缺抛出 `HexaPDF::MalformedPDFError`，消息自带
    `entry INDEX (object number OID, generation 0)` 与
    `byte range [start, end)`，`pos` 为相对整段解码流的绝对位置。
  - `#parse_oids_and_offsets` 严格校验头部 `N` 对整数；头部残缺时抛出
    可定位错误，不再把 `NO_MORE_TOKENS` 哨兵写进 oid/offset 表。
- `lib/hexapdf/parser.rb`
  - `#load_compressed_object` 对单条目解析失败做局部兜底，返回与 xref
    条目同号的空值元组 `[nil, xref_entry.oid, 0, nil]`；
    `Parser#load_object` 随后以该 oid 包装 PDF Null 并由 `Revision` 按正确
    编号缓存。容器不是对象流等结构性错误仍按原路径抛出（既有测试
    “fails if another object is found instead of an object stream”保持通过），
    不再因单条尾损触发全文件重建的状态扰动。
- `lib/hexapdf/type/page_tree_node.rb`
  - `#page`/`#each_page` 遇到无法解析的 Kids 条目时抛出带页树节点 oid、
    Kids 槽位与被引用对象号的 `HexaPDF::MalformedPDFError`，替代
    `NoMethodError: undefined method 'type' for nil`。
- 新增 `lib/hexapdf/object_audit.rb`
  - `HexaPDF::ObjectAuditor.audit_document(doc)` 产出按 oid 排序、与访问
    顺序无关的完整清单报告 `Report`（每条目 `kind/status/byte_range/
    header_oid/consistent/summary/digest/error` 与 `inventory_digest`）。
    压缩条目交叉核对 xref oid 与对象流头部 oid；坏项只标记自己的范围，
    健康兄弟照常给出摘要与 SHA-256。
- 新增 `lib/hexapdf/cli/object_audit.rb` 并在 `lib/hexapdf/cli.rb` 注册
  `hexapdf object-audit FILE [--format text|json] [-p PWD]`；发现损坏/不一致
  时退出码 1。手册见 `man/man1/hexapdf.1.md` 的 `object-audit` 节。

## 测试与证据

- 新增/扩展仓库测试：
  - `test/hexapdf/type/test_object_stream.rb`：Data 层多顺序可读性、坏条
    目范围化错误与兄弟不受影响、数组尺寸校验（16 runs/84 assertions）。
  - `test/hexapdf/type/test_object_stream_truncation.rb`：7 个端到端用例
    （顺序/随机签名一致、无同号假对象、不触发重建、审计归属、重开一致、
    首页可读而末页给出定位错误、完好文件全绿；7 runs/48 assertions）。
- 全量 `test/**/test_*.rb`（192 个文件）：除 6 个因环境缺少可选依赖
  （`webrick`/`brotli`/`harfbuzz-ruby`）或 `geom2d 0.4.1` 的
  `float_compare` API 不匹配而报错的文件外，全部通过；这 6 个文件在
  未改动的纯净基线 `83856790` 上以相同错误失败，与本次修改无关。

## 复现命令（仓库根目录）

```sh
# 单元/端到端回归
NO_SIMPLECOV=1 GEM_HOME="$PWD/.venv/gems" \
  .venv/bin/ruby -Ilib -Itest test/hexapdf/type/test_object_stream.rb
NO_SIMPLECOV=1 GEM_HOME="$PWD/.venv/gems" \
  .venv/bin/ruby -Ilib -Itest test/hexapdf/type/test_object_stream_truncation.rb

# 500 份小图稿：正确性矩阵 + 顺序/随机清单比对 + 6 秒预算（实测 ~0.64s）
.venv/bin/ruby -Ilib scripts/b051_object_stream_audit_probe.rb

# 500 份健康稿：耗时与额外 RSS（Python wait4 配对测 ru_maxrss）
python3 scripts/run_b051_perf.py

# 终端审计单个坏档（退出码 1，诊断落在 ObjStm/索引/字节范围）
.venv/bin/ruby -Ilib bin/hexapdf object-audit /path/to/truncated.pdf
.venv/bin/ruby -Ilib bin/hexapdf object-audit --format json /path/to/truncated.pdf
```

本机实测（Apple Silicon，沙箱内、与其他并行任务共享机器）：

- 验收探针：`ALL B051 ACCEPTANCE CHECKS PASSED`，500 份混合截断/编码样本
  两种打开策略 0 问题，双顺序核查总耗时约 **0.64 s**（预算 6 s）。
- 性能脚本：500 份健康稿生成 0.044 s；打开+审计+加载 5000 对象
  **0.251 s**；wait4 配对峰值 RSS：空闲约 19.7–20.0 MiB、负载约
  21.6–21.8 MiB，**额外 RSS ≈ 1.8–2.2 MiB**（预算 20 MiB）。
