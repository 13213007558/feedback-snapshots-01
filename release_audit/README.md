# yard-provenance · YARD 落盘索引的跨文件出处核验

面向发布工具的一层**出处索引**：在 YARD 原生 Registry / `.yardoc` 落盘索引之上，
为每个 API 对象记录稳定身份、最终展示的定义位置、说明文字的真实来源，以及引用
尚未解析时缺失的证据。

本目录是任务 `FB-20261205-WORK-57211` 的可复现交付，全部场景由
`run_acceptance.rb` 以黑盒 CLI 方式驱动，**51 条断言全部通过、20 次 CLI 调用
全部退出码 0**（见 `ACCEPTANCE_REPORT.md` 与 `runs/acceptance-report.json`）。

## 场景夹具（两个 Ruby 文件，一个小类）

- `fixture/extension_registration.rb`（文件 1，扩展/登记侧）
  - `ReleaseAudit::InvoiceClient` 先在本文件出现；
  - `# @!method charge(request)` 在第 20 行**登记** `InvoiceClient#charge` 槽位，
    附带初步说明、`@see ReleaseAudit::ChargeTarget#call` 与未完成的标签；
  - 文件头与指令块中的 6 处引用指向的目标当时都还不存在。
- `fixture/target_definitions.rb`（文件 2，目标/补全侧）
  - 第 15 行定义引用目标 `ReleaseAudit::ChargeTarget#call`，并声明
    `ChargeRequest` / `ChargeReceipt`；
  - 第 38 行用真正的 `def charge(request)` 重开 `InvoiceClient`，第 29–37 行是
    最终展示的注释与完整标签（`@param` / `@return` / `@see ChargeTarget#call`）。

关键矛盾：先读文件 1 时，YARD 的 `Proxy` 还没有目标；交换加载顺序后 YARD 原生
合并视图的主文件/主行/胜出 docstring 会变化（`parity.json` 的
`native_yard_view_divergence` 如实记录），但**规范出处投影必须与顺序无关**。

## 一键复跑

```sh
sh release_audit/run_acceptance.sh
```

脚本优先使用任务锁定的 Ruby 3.3（`/opt/homebrew/opt/ruby@3.3/bin/ruby`），
找不到时回退 `ruby`（已在 Ruby 4.0.7 冒烟通过）。它会清空并重建 `runs/`，
依次执行 6 个阶段，任一断言失败则退出码为 1：

| 阶段 | 做什么 | 关键证据产物 |
| --- | --- | --- |
| `00_registration_only` | 只解析文件 1：登记成立、5 类跨文件引用全部 `pending` 且带结构化缺失证据；原生 `.yardoc` 可重开登记对象 | `runs/00_registration_only/index.json`、`pending-query.txt` |
| `01_order_a` | 完整输入，顺序 A：`extension_registration.rb -> target_definitions.rb` | `runs/01_order_a/index.json`、`index.yardoc/` |
| `02_order_b` | 同一完整输入，顺序 B：`target_definitions.rb -> extension_registration.rb` | `runs/02_order_b/index.json`、`index.yardoc/` |
| `03_parity` | 两种顺序的规范投影逐字段比对 | `runs/03_parity/parity.json` |
| `04_incremental` | 只改文件 2 的一行注释（第 29 行摘要），`--reuse` 上一份 JSON 索引与 `--reuse-yardoc` 原生索引；重开核对更新/沿用 | `runs/04_incremental/index-v2.json`、`reopen-report.txt`、`change.diff` |
| `05_missing_target` | 删掉目标文件 2，仅以文件 1 重建并复用上一份完整索引 | `runs/05_missing_target/index-missing.json`、`pending-query.txt`、`pending-refs.json` |

完整命令交换与输出见 `runs/transcript.txt`。

## 发布工具使用的 CLI

入口 `bin/yard-provenance`（内部加载仓库自身的 `lib/yard`，无需安装 gem）：

```sh
RUBY=/opt/homebrew/opt/ruby@3.3/bin/ruby   # 或直接 ruby

# 构建出处索引 + 同时落盘 YARD 原生 .yardoc
$RUBY release_audit/bin/yard-provenance build \
  --project <项目目录> \
  --order extension_registration.rb,target_definitions.rb \
  --out index.json --yardoc index.yardoc --label my-build

# 增量：复用上一份 JSON 血缘与原生 yardoc；--changed 缺省时按 sha256 自动找出改动文件
$RUBY release_audit/bin/yard-provenance build \
  --project <项目目录> --order a.rb,b.rb \
  --out index-v2.json --yardoc yardoc-v2.yardoc \
  --reuse index-v1.json --reuse-yardoc yardoc-v1.yardoc

# 重开索引：文本报告（本次更新了哪处说明 / 哪些来源沿用已验证 / 待确认引用）
$RUBY release_audit/bin/yard-provenance reopen --index index-v2.json
$RUBY release_audit/bin/yard-provenance reopen --index index-v2.json --json --out-report reopen.json

# 发布核对查询：对象（按路径/ID/摘要子串）
$RUBY release_audit/bin/yard-provenance query --index index.json --object InvoiceClient#charge --json

# 发布核对查询：引用，按状态过滤 pending/resolved/external
$RUBY release_audit/bin/yard-provenance query --index index.json --refs --status pending --json

# 两种加载顺序的规范一致性比对
$RUBY release_audit/bin/yard-provenance parity --a order-a.json --b order-b.json --out-report parity.json

# 直接重开 YARD 原生 .yardoc，核对 Registry/Proxy 的真实落盘状态
$RUBY release_audit/bin/yard-provenance yardoc-reopen --yardoc-dir index.yardoc --path ReleaseAudit::InvoiceClient#charge
```

## 索引 JSON 怎么读

`index.json` 的 schema 为 `yard-provenance-index/1`，顶层含 `input`（顺序与每个
文件的 `sha256`/行数）、`yard`（原生 Registry 路径、复用元信息）、`objects`、
`references`，增量构建另含 `change_report`。

每个对象记录：

- `identity.id`：确定性身份，形如 `ypi:method:ReleaseAudit::InvoiceClient#charge`
  （`ypi:<type>:<YARD path>`），与加载顺序、进程无关；
- `display.definition_source`：**最终展示的定义处**。选择规则是
  优先真实 `ruby_def`（文件 2 第 38 行），否则回退 `@!method` 登记点
  （文件 1 第 20 行，角色 `directive_registration`）；
- `display.displayed_doc_source`：**提供最终说明的注释段**
  （文件 2 第 29–37 行的 `definition_comment`），带 `sha256`、起止行与标签；
- `evidence.definition_sites`：全部定义证据（登记点 + 真实 def + 重开的
  class/module 站点），不丢失“先登记、后补全”的来历；
- `evidence.doc_contributions`：全部注释贡献，包括扩展文件的
  `registration_lead` 与 `directive_doc_body`，分别带指纹；
- `evidence.yard_native_view`：YARD 原生对象的主文件/主行/`files`/doc 摘要，
  顺序敏感的部分原样保留，供发布工具对照原生行为；
- `evidence.selection_rule`：本次采用的选择规则。

每条引用记录：

- `ref_id` 由 `[from_object, file, line, kind, raw]` 哈希得到，跨顺序/跨次构建稳定；
- `source` 给出引用在注释中的精确文件与行号、所属注释段；
- `target.status` 为 `resolved` / `pending` / `external`；
- 已解析时给 `resolved_path` 与 `declared_at`（从独立 Ripper 扫描中选出的真实
  定义站点，不受 YARD `files` 顺序影响）；
- 未解析时 `target.missing_evidence` 是固定五项证据：`target_identity`
  （期望的 owner/member/kind）、`yard_registry_at`、`yard_proxy_resolution`
  （Proxy 路径与报错）、`source_definition_site`（现有输入里 owner/member 站点
  是否观测到、缺哪个文件）、`release_verification_gap`（放行条件）。

增量 `change_report`：

- `updated_objects`：指纹变化的对象，`changes` 给出字段级 `before -> after`
  与出处（本场景恰好只有 `#charge` 的摘要从旧句变为带 release-audit 措辞的新句，
  出处 `target_definitions.rb:29`）；
- `reused_objects`：指纹不变、沿用已验证来源的 6 个对象及其指纹；
- `removed_objects`：输入中消失的对象（删掉文件 2 后为 4 个目标对象）；
- `reference_transitions`：引用状态变迁（文件 2 移除后，第 24 行 `@see`
  从 `resolved` 变为 `pending`，并带 `status_history`）；
- 每条当前引用还带 `reuse.state`，对象带 `verification.first_verified_at`
  （首次验证时间沿用上一份索引）。

## 实现构成

- `lib/yard_provenance/scanner.rb`：Ripper 独立扫描定义点、注释块、
  `@!method` 指令与全部引用 token，不经过 YARD 合并逻辑；
- `lib/yard_provenance/indexer.rb`：驱动 YARD 解析 / `.yardoc` 重开，
  组装规范记录、解析引用并生成缺失证据；
- `lib/yard_provenance/merger.rb`：指纹、更新/沿用分类、字段 diff、
  引用状态变迁与移除对象；
- `lib/yard_provenance/report.rb`：中文重开报告、顺序 parity 深比较、查询渲染；
- `lib/yard_provenance/cli.rb`：`build / reopen / query / parity / yardoc-reopen`；
- `run_acceptance.rb`：端到端断言（黑盒调用 CLI，不加载工具库自身）。

本交付只新增 `release_audit/` 目录，不修改 YARD 仓库任何既有文件。
