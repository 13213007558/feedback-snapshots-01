# 邮件服务 Mako 片段缓存：用途隔离、按提供模板版本失效与迟到写回防护

本目录是一个可直接运行的端到端验收样例，对应场景：

> 同一封邮件有**公开**与**内部**两个站点版本；每个站点各有一个定义在自己
> 子模板里的**直接片段**，以及一个来自**共享父模板**的**继承片段**。
> 一次缓存规则更新只改了公开子模板；重渲染公开版本时，其直接片段按新规则
> 恢复，而共享父模板片段与内部站点的全部片段仍命中复用。随后模拟旧生产者的
> 迟到写回，验证失效栅栏不会让旧内容复活。

方案**不修改 Mako 核心**，全部建立在 Mako 公开的片段缓存扩展点上：
`cached="True"` + `cache_key="${...}"` 声明式用法、自定义 `mako.cache.CacheImpl`
插件、`TemplateCache.invalidate_def` 失效 API。Mako 默认缓存用法（默认
`beaker` 后端、默认 `render_<def>` 键）保持不变，并有专门测试覆盖。

## 运行

```sh
# 在仓库根目录（使用仓库自带 .venv，Mako 为可编辑安装）
.venv/bin/python examples/email_fragment_service/run_scenario.py
```

可选参数：`--workdir DIR`（运行时模板副本与状态目录，默认 `$TMPDIR` 下的
临时目录）、`--report-dir DIR`（报告输出目录，默认为本目录）、
`--no-artifacts`（只打印不落盘）。脚本以退出码 0/1 表示 14 项验收断言是否
全部通过，并生成：

- `acceptance-report.md`：人读验收报告（含最终正文与台账表）；
- `acceptance-report.json`：机读完整台账（每个事件、每条失效记录、隔离载荷）。

运行测试：

```sh
.venv/bin/python -m pytest -q -o addopts= \
  examples/email_fragment_service/test_email_fragment_cache.py
```

## 关键设计

### 1. 明确的“用途”维度：请求只读本用途片段

每个缓存键由四个坐标构成（`email_fragment/keys.py`）：

```
email-fragment|purpose=mail.public|fragment=direct_banner|provider=public_email.mako|rev=sha256:<源文件哈希前16位>
```

- `purpose` 来自渲染上下文 `mail_purpose`（`mail.public` / `mail.internal`），
  而不是模板 URI——因为共享父模板被两个站点继承调用，同一个父片段必须按用途
  各存一份，互不串读。
- 模板里只需一行（两个子模板与父模板一致）：

  ```mako
  <%def name="shared_footer()" cached="True"
         cache_key="${email_fragment_key(context, 'shared_footer')}">
  ```

  辅助函数从 `context.get('local').cache.template` 取到**当前实际执行该缓存
  包装器的模板**。父模板中定义的继承片段，即使由子模板的继承链触发，解析到的
  仍是父模板的 `Cache` 与父模板 URI。
- 后端在每次读取时校验事件用途与请求用途上下文（`step_scope(step, purpose)`
  中的 `ContextVar`），跨用途读取直接抛 `PermissionError`
  （`test_purpose_guard_rejects_cross_purpose_read` 覆盖）。

### 2. 版本失效跟随“实际提供内容的模板”

`ProviderVersionIndex` 以**提供方模板源文件的 sha256** 作为 `rev`。规则更新
只改写运行时副本 `public_email.mako` 中的规则戳
`PUBLIC_DIRECT_CACHE_RULE = "public-direct-rule-v1" → "v2"`（并强制 lookup
重新加载该子模板），于是：

- 公开子模板直接片段 `direct_banner` 的 `rev` 变化 → 新键缺失 → 重算恢复；
- 共享父模板 `email_base.mako` 未改 → `shared_footer` 的 `rev` 不变 →
  公开重渲染与内部重渲染都继续命中；
- 内部子模板 `internal_email.mako` 未改 → 其直接片段版本不变。

业务失效入口 `email_fragment/rules.py:apply_child_cache_rule_update()` 在
改模板后调用 `store.invalidate_selector(purpose, fragment, provider, reason,
location)`：按三元组选择器**局部失效**该片段的所有旧代条目，把失效位置
（`rules.py:line in apply_child_cache_rule_update`）、原因、被删键、单调
栅栏纪元写入只增台账。选择器之外的条目（父片段、另一站点）一律不动。

### 3. 支持失效记录的内存后端与迟到写回栅栏

`email_fragment/backend.py` 的 `RecordingMemoryStore` /
`RecordingMemoryCacheImpl`（插件名 `email-fragment-recording`，通过
`cache_args={"recording_store": <共享 store>}` 让父/子三个 Template 的
Impl 共用同一台账）记录：

- `cache_miss_recover`：未命中并调用 Mako 生成的片段函数重算，附带恢复位置
  （模板 `<%def>` 所在文件与行号，由 `FragmentCatalog` 扫描得到）；
- `cache_hit`：命中序号与所属步骤；
- `cache_write_create` / `cache_write_set`：写入；
- `invalidation`：精确键或选择器失效，含**失效位置**与删除键；
- `late_write_rejected_stale`：旧生产者迟到写回。

旧生产者在规则更新前持有旧键、旧内容与栅栏纪元 `fence_epoch=0`；规则失效把
选择器栅栏推进到 `1`。迟到写回 `store.write_back(...)` 发现
`fence_epoch < current_epoch`（且旧键已进入 `retired_keys`），将旧载荷放入
`quarantine` 并记录 `late_write_rejected_stale`，**绝不装入活条目**。
版本化键是第二道防线：旧生产者写的是旧 `rev` 键，当前请求永远只计算新 `rev`
键。

## 本次演练的实际台账（摘要）

阶段顺序：交替预热 `P#1 I#1 P#2 I#2` → 子模板规则更新+失效 →
重渲染公开 `PR#1 PR#2` → 重渲染内部 `IR#1` → 旧生产者迟到写回 →
终验 `FP FI`。

- 5 次恢复（miss→重算）：首轮 4 个逻辑条目各一次
  （`public_email.mako:11 direct_banner`、`internal_email.mako:10
  direct_banner`、两处 `email_base.mako:36 shared_footer`），以及规则更新后
  公开直接片段新代 `public_email.mako:11`。
- 13 次命中，分布与断言完全一致：旧公开直接条目仅在 `warmup:public#2`
  命中 1 次后被 `rules.py:46` 失效；公开页脚命中 4 次（含
  `rerender:public#1`——变化版本仍复用继承片段）；内部直接 3 次；内部页脚
  3 次；新公开直接条目在 `rerender:public#2`、`final-verify:public` 命中 2 次。
- 唯一一条选择器失效：`mail.public/direct_banner/public_email.mako`，
  epoch 0→1，删除旧 `sha256:52ee4d90…` 键，位置 `rules.py:46`。
- 迟到写回 `old-producer:public:direct_banner@public-direct-rule-v1`
  被栅栏 `0→1` 拦截隔离（位置 `scenario.py` 编排处），终态活条目为 4 个
  （公开直接新代 + 两用途的父片段 + 内部直接）。
- 最终正文：公开版含 `public-direct-rule-v2` 且无 v1 戳，同时含未变的
  `shared-footer-rule-v1` / `parent-content-v1`；内部版保持
  `internal-direct-rule-v1` 且无任何公开规则泄漏；两个用途下的共享父片段
  缓存值逐字节相同（独立条目、同一内容）。

完整逐条证据见 `acceptance-report.md` / `acceptance-report.json`。

## 与 Mako 缓存机制的对应关系（不改核心）

- `mako/codegen.py` 的 `write_cache_decorator()` 把 `cache_key` 属性作为
  Python 表达式嵌入缓存包装器；使用 `cache_key="${email_fragment_key(context,
  'shared_footer')}"` 后，键在**当前 def 包装器的上下文**中实时计算，
  `context` 即该片段本次渲染的 Context。
- 缓存调用走 `context.get('local').cache._ctx_get_or_create(...)`
  （`mako/runtime.py` 的命名空间 `cache` 属性 → `Template.cache`）。
  在继承链中，父模板 def 执行时 `local` 指向父模板的
  `TemplateNamespace`（见 `mako/runtime.py::_inherit_from` 构造的
  `ih.inherits` 与 `lclcontext['local']`），因此辅助函数拿到的提供模板
  正是定义该 `<%def>` 的父模板；子模板直接片段则解析到子模板自身。
- 自定义后端是标准 `mako/cache.py::CacheImpl` 插件，通过
  `mako.cache.register_plugin("email-fragment-recording", ...)` 注册；
  `TemplateLookup(cache_impl=..., cache_args=...)` 会把共享 store 注入
  父/子所有 Template 的 `Cache`。
- 模板文件变更后的重编译沿用 `mako/lookup.py::TemplateLookup._check()`
  的 mtime 判定；场景在规则改写后额外弹出 lookup 集合中的旧子模板，保证
  确定性重载。
- 默认用法回归由 `test_email_fragment_cache.py` 中的
  `verify_default_cache_usage` 与 pytest 用例覆盖：不带 `cache_key` 的
  `cached="True"` def 仍使用默认 `render_<def>` 键，
  `Template.cache.invalidate_def()` 仍能失效并重算。

## 在真实业务中的接入方式

```python
from mako.lookup import TemplateLookup
from email_fragment.backend import RecordingMemoryStore
from email_fragment.rules import apply_child_cache_rule_update

store = RecordingMemoryStore()
lookup = TemplateLookup(
    directories=["/path/to/email_templates"],
    cache_impl="email-fragment-recording",          # 自定义内存后端插件
    cache_args={"recording_store": store},         # 全站/全站点共享一个台账
)

# 渲染时带用途；模板内 cache_key 辅助函数据此生成用途+提供模板版本键
html = lookup.get_template("public_email.mako").render(
    email_subject=subject, mail_purpose="mail.public"
)

# 子模板缓存规则发布时（业务支持的明确失效入口）：
outcome = apply_child_cache_rule_update(service, site="public")
# outcome.invalidation["location"] 即失效位置，已写入 store.invalidations
```

若业务已有 Redis/Beaker 等后端，只需把 `RecordingMemoryStore` 的键/栅栏语义
搬到新的 `CacheImpl`（键格式与选择器失效协议不变）；模板侧与用途/版本约定
无需改动。默认 Mako 用法（不显式传 `cache_key`、使用 `cache_impl="beaker"`、
`Template.cache.invalidate_def`）继续按 Mako 原生语义工作。
