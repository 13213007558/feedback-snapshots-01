# YARD 公开文档的发布范围配置示例：附件与页面引用同步收口

本目录是一个**可重跑的两次生成示例**，解决同一个问题：

> 公开 YARD 文档时，`--no-private` 已经让 `@private` 内部对象不上页面，
> 但复用同一个输出目录做增量发布时，上一次（内部范围）复制进去的内部附件
> 仍留在目录里；而且仍会生成的公开页面也可能带着指向内部附件的链接。
> 需要一种发布配置，让“可外发附件”和“它们的页面引用”按同一范围生效，
> 并可靠处置更新范围后残留的受限副本；普通样式与公开图片不受影响。

示例不修改 YARD 源码，只通过 YARD 的公开 CLI（`bin/yardoc`）+ 一层
配置驱动的发布/核对脚本完成。运行只需要 Ruby 3.x 标准库（已在
Ruby 3.3.12 + 仓库内 YARD 0.9.46 验证），不需要联网或安装 gem。

---

## 1. 为什么 YARD 本身不会收口

YARD 里“页面引用”和“附件复制”是两条分离的路径，且复制是只增不删的：

- **页面引用**：文档注释 / README 里的 `[文字](路径)`、`![alt](路径)`、
  `{文字}[路径]` 等标记经模板引擎渲染成 HTML 的 `href` / `src`
  （`lib/yard/templates/engine.rb` 与模板 helper）。YARD 不会按发布范围
  改写这些 URL，也不会校验目标文件是否存在。
- **附件复制**：`yardoc --asset FROM[:TO]`（或 `.yardopts` 里的
  `--asset`）在页面生成结束后调用
  `YARD::CLI::Yardoc#copy_assets`（`lib/yard/cli/yardoc.rb:389`），
  用 `FileUtils.cp_r` 把源追加复制到输出目录；**没有任何删除/对账逻辑**。
- **对象隐藏**：`--no-private` 只是给 verifier 加一条表达式，过滤带
  `@private` 标签的对象页（`lib/yard/cli/yardoc.rb` 的 `--no-private`
  选项）。它既不删除输出目录里上一代的旧 HTML，也不触碰附件。

仓库根目录的 `.yardopts` 本身就是 `--no-private` +
`--asset docs/images:images` 的同款组合：页面引用与资产复制分别发生，
所以“第二次收紧范围后旧副本仍在”是这套机制的固有缺口。

## 2. 方案：一份 `publish.yml`，驱动两次生成

`publish.yml` 把发布范围声明为**附件分组白名单 + 引用策略**：

- `scopes.internal.groups = [public, shared, internal]`，
  `hide_private_objects: false`（保留 `Acme::InternalAudit` 页面），
  `strip_out_of_scope_references: false`；
- `scopes.public.groups = [public, shared]`，
  `hide_private_objects: true`（YARD 追加 `--no-private`），
  `strip_out_of_scope_references: true`（移除指向 `internal` 分组
  附件的 `<a>` / `<img>`，并清理清空后的空段落与空标题）；
- `asset_groups` 给出每个附件的**规范源** `source` 与输出内目标
  `dest`（统一落在受管命名空间 `attachments/` 下）；
- `verify` 声明最终公开目录的必须存在 / 必须缺失路径、HTML 禁词、
  预期引用数与逐页引用。

`publish.rb --scope <scope>` 每个范围执行五个阶段：

1. **干净暂存生成**：删除并重建 `build/<scope>/`，调用仓库
   `bin/yardoc`（带 `--no-save`、`--readme`、源码 glob、
   `--output-dir build/<scope>`，public 再加 `--no-private`）。
   这一代页面只包含当前范围的对象，避免旧对象页混入。
2. **按白名单同步附件**：把当前范围分组的规范源复制到
   `build/<scope>/attachments/...`。
3. **页面引用治理**：扫描暂存树全部 HTML：
   - 按页面相对暂存根的深度，把 `attachments/...`、
     `../attachments/...`、`/attachments/...` 等写法归一化为
     正确的相对前缀（根页面 `attachments/...`，嵌套类页面
     `../attachments/...`），保证引用真的能解析到文件；
   - public 范围移除所有指向范围外附件的锚点/图片元素，
     并清理因此变空的 `<p>` / `<li>` / 标题。
4. **清单镜像到共享输出目录 `site/`**：把暂存树全部文件复制到
   两次生成共用的 `site/`；然后双重清理不属于当前范围的文件：
   - 依据 `state/release-manifest.json` 中上一次发布清单删除
     已失效路径；
   - 再全量扫描 `site/`，删除任何不在当前期望集合里的文件
     （兜底清单丢失或旧流程/手工复制的副本），并删除空目录；
   - 清单以临时文件 + `rename` 原子更新，记录每个文件 sha256。
   被删路径会逐条打印 `[removed]` 并写入 `evidence/run*-*.log`。
5. （由 `verify.rb`）独立断言核对，退出码可直接用于 CI。

`run_demo.sh` 把“第 1 次 internal → 更新范围 → 第 2 次 public →
核对”串成一条可反复执行的命令，并把目录清单与引用 grep 全部落盘到
`evidence/`。脚本开头只重置演示自己的 `site/build/state`；
**两次生成之间不手工删 `site/`**，因此第 2 次必须靠上述镜像清理
处置第 1 次写出的受限副本——这正是要验证的行为。

## 3. 目录结构

```
examples/publish-scope/
├── README.md                 # 本文档（运行手册 + 机理 + 共享副本说明）
├── publish.yml               # 发布范围配置（scopes / 附件分组 / verify 期望）
├── publish.rb                # 发布驱动：YARD 生成 + 附件同步 + 引用治理 + 镜像清理
├── verify.rb                 # 独立核对器（清单/校验和/HTML 禁词/引用可解析）
├── run_demo.sh               # 一键可重跑：两次生成 + 证据落盘 + 核对
├── sample/                   # 被文档化的示例项目（“客户项目”）
│   ├── README.rdoc          # 首页：同时引用公开、共用、内部三类附件
│   ├── lib/acme_publish_demo.rb  # Acme::PublicCatalog（公开）+ Acme::InternalAudit（@private）
│   └── assets/               # 附件规范源（唯一可信来源）
│       ├── images/{public-diagram,shared-banner,internal-console}.png
│       ├── docs/{public-deploy,shared-notes,internal-runbook}.txt
│       └── styles/extra.css
├── evidence/                 # 最近一次 run_demo.sh 的核对证据（随运行刷新）
├── site/                     # 两次生成共用的对外输出目录（最终为 public 结果）
├── build/<scope>/            # 每个范围的干净暂存树（运行产物）
└── state/release-manifest.json  # 发布清单与 sha256（运行产物）
```

## 4. 如何重跑

一键（自动选用 `/opt/homebrew/opt/ruby@3.3/bin/ruby`，与仓库
`.feedback/ruby-env.sh` 锁定的 Ruby 3.3 一致；也可用
`RUBY=ruby ./run_demo.sh` 覆盖）：

```sh
cd examples/publish-scope
./run_demo.sh
```

只做分步复现（等价于脚本里的两次生成）：

```sh
cd examples/publish-scope

# 第 1 次：内部全量发布（复用同一 site/，写出 internal 附件与 @private 页面）
/opt/homebrew/opt/ruby@3.3/bin/ruby publish.rb --scope internal
find site -type f | sort                 # 清单：能看到 internal 附件与 Acme/InternalAudit.html
grep -RInE 'internal-runbook|internal-console' site --include='*.html'   # 页面引用：有命中

# 发布范围更新为 public（配置中 public 范围的 groups / 引用策略），第 2 次生成：
/opt/homebrew/opt/ruby@3.3/bin/ruby publish.rb --scope public
find site -type f | sort                 # 清单：internal 附件与 InternalAudit 页消失
grep -RInE 'internal-runbook|internal-console|InternalAudit' site --include='*.html'  # 无输出

# 断言式核对（33 项）
/opt/homebrew/opt/ruby@3.3/bin/ruby verify.rb
```

也可以用任务基线自带的反馈环境运行核对器（仓库根目录）：

```sh
sh .feedback/ruby-env.sh ruby examples/publish-scope/verify.rb
```

`run_demo.sh` 可任意重复执行；每次都会重建 `site/build/state` 并
重新生成 `evidence/`，结果确定性一致（已连续多次运行验证）。

## 5. 核对结果（最近一次运行的证据）

完整原始输出见 `evidence/`；关键对比：

**目录清单（`evidence/01-run1-site-files.txt` →
`evidence/05-run2-site-files.txt`，24 个文件 → 21 个）**

第 1 次 internal 后包含受限产物：

```
site/Acme/InternalAudit.html
site/attachments/docs/internal-runbook.txt
site/attachments/images/internal-console.png
# 以及 public/shared 全部附件、YARD 的 css/ 与 js/
```

第 2 次 public 后这些受限副本被镜像清理删除（`evidence/run2-public.log`）：

```
[publish:public] 引用治理：相对路径归一化 3 处；移除范围外引用元素 5 个（strip=true）
[publish:public] 镜像发布：当前范围文件 21 个，其中复制/更新 7 个到 site/
[publish:public] 镜像清理：删除 3 个不属于当前范围的旧副本：
[publish:public]   [removed] Acme/InternalAudit.html
[publish:public]   [removed] attachments/docs/internal-runbook.txt
[publish:public]   [removed] attachments/images/internal-console.png
```

最终附件清单（`evidence/06-run2-attachments.txt`）只剩可外发的 5 份：

```
site/attachments/docs/public-deploy.txt
site/attachments/docs/shared-notes.txt
site/attachments/images/public-diagram.png
site/attachments/images/shared-banner.png
site/attachments/styles/extra.css
```

**页面引用对比**

第 1 次后（`evidence/03-run1-restricted-references.txt`）在
`index.html`、`file.README.html`、`Acme/PublicCatalog.html`、
`Acme/InternalAudit.html` 中都能命中受限引用，例如：

```
site/index.html:79:<p><a href="attachments/docs/internal-runbook.txt">内部应急运行手册</a></p>
site/index.html:80:<p><img src="attachments/images/internal-console.png" ... /></p>
site/Acme/InternalAudit.html:112:<p>完整运行手册：<a href="../attachments/docs/internal-runbook.txt">...</a></p>
```

第 2 次后（`evidence/07-run2-restricted-references.txt`）对
`internal-runbook` / `internal-console` / `InternalAudit` 的 grep
**零命中**；保留下来的引用已按页面深度归一化
（`evidence/08-run2-attachment-refs.txt`）：

```
href="attachments/docs/public-deploy.txt"                 # 根页面 index/file.README
src="attachments/images/public-diagram.png"
href="../attachments/docs/public-deploy.txt"              # 嵌套页 Acme/PublicCatalog
src="../attachments/images/public-diagram.png"
src="../attachments/images/shared-banner.png"
```

**独立核对（`evidence/09-verify.txt`）：`VERIFY RESULT: PASS（33 项全部通过）`**，
覆盖：必须存在/缺失路径、5 份公开+共用附件与规范源 sha256 完全一致、
internal 附件目录级不存在、10 个 HTML 中受限标记零出现、13 处受管引用
全部相对所在页面解析到真实文件、引用总数与逐页引用符合配置预期、
YARD 自带 `css/style.css` 被 5 个页面引用、公开图片保留 3 处 `<img>`。

普通样式与公开图片的“照常可用”由两项共同保证：镜像清理只删除当前
期望集合之外的文件，YARD 生成的 `css/`、`js/` 始终在期望集合内；
公开图片既在清单中、引用又能解析到文件。

## 6. 同一文件被内部与公开构建同时使用时，公开步骤处理哪一份副本？

示例里 `shared` 分组的两份文件（`shared-banner.png`、
`shared-notes.txt`）就是这种情况：它们只有一个规范源
`sample/assets/...`，同时列在 `internal` 与 `public` 两个范围的
白名单中。答案分三层：

1. **源是同一份可信规范文件**。两次生成各自从
   `publish.yml` 声明的 `source`（即 `sample/assets/shared-*`）
   复制到自己的暂存树：`build/internal/attachments/shared/...` 与
   `build/public/attachments/shared/...`，内容都来自同一规范源
   （`verify.rb` 对最终 `site/` 副本与规范源做 sha256 比对，
   5 份公开/共用附件全部 `MATCH`）。
2. **公开发布步骤处理的是“公开清单中该条目的副本”**，也就是
   `build/public` 这一代由公开范围白名单物化、并经过引用治理的那一份；
   镜像阶段把它复制到共享输出目录 `site/attachments/shared/...`，
   **不会把第 1 次 internal 遗留在 `site/` 里的旧副本当作来源**。
   目标相对路径相同，复制时按 sha256 不同即覆盖（幂等重写），
   所以即便旧副本内容过时或被改动，公开步骤后 `site/` 中的副本
   一定等于规范源。
3. **清理按“当前公开期望集合”计算**：`shared` 目标在公开期望集合内，
   清单对账与全量扫描都不会删除它；被删除的只是公开范围之外的
   `internal` 分组文件（以及 `@private` 旧页面）。换言之，
   “共用文件”靠白名单保留并以规范源重新物化，“受限文件”靠期望集合
   差集被可靠移除——两者不会混淆。

如果真实项目中同一输出路径在两个范围里映射到**不同**源文件（例如
内部版与公开版logo同名），规则也一样：公开步骤以 `public` 范围
配置解析出的 `source` 为准覆盖目标路径，internal 版源/副本不参与
公开发布；建议用不同 `dest` 或在配置中显式标注，避免同名歧义。

## 7. 移植到真实项目

- 把 `publish.yml` 里的 `yard.source_globs`、`readme`、`title`
  换成你的项目；把 `asset_groups` 的 `source/dest` 换成你的附件
  （设计上建议所有需治理的附件都放在统一 `managed_prefix` 命名空间下）。
- 把 `run_demo.sh` 的两次调用放进 CI / 发布脚本：先
  `publish.rb --scope internal`（如需内部站点），发布公开前执行
  `publish.rb --scope public`，并以 `verify.rb` 的退出码作为门禁。
- 若团队沿用 `.yardopts` 里的 `--asset`，可以继续用 YARD 原生复制
  样式/脚本等“非治理资产”；受范围管控的附件改由 `publish.yml`
  统一同步与对账，避免 `--asset` 只增不删造成残留。也可以让
  `publish.rb` 调用的 `yardoc` 参数完全由配置生成（`yard.bin`
  可指定其他 YARD 入口）。
- 引用治理目前针对受管命名空间下的 `href/src` 做受控标签级改写
  （不依赖 Nokogiri 等第三方库）；若附件路径包含特殊字符或页面
  模板有额外引用形态（`srcset`、内联 CSS `url()` 等），在
  `publish.rb#govern_references` 的同一处扩展规则即可，
  `verify.rb` 的引用可解析检查会立刻暴露遗漏。

## 8. 复现实验的产物索引

- 两次发布的完整驱动日志：`evidence/run1-internal.log`、
  `evidence/run2-public.log`
- 目录清单：`evidence/01-run1-site-files.txt`、
  `evidence/02-run1-attachments.txt`、
  `evidence/05-run2-site-files.txt`、`evidence/06-run2-attachments.txt`
- 页面引用核对：`evidence/03-run1-restricted-references.txt`、
  `evidence/04-run1-attachment-refs.txt`、
  `evidence/07-run2-restricted-references.txt`、
  `evidence/08-run2-attachment-refs.txt`
- 断言结果：`evidence/09-verify.txt`
- 最终公开目录可直接用浏览器打开 `site/index.html` 检查
  （其中 `Acme/PublicCatalog.html` 的嵌套页引用已归一化为
  `../attachments/...`，用 `file://` 打开也能解析到图片）。
