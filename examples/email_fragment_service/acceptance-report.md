# 邮件片段缓存验收报告

- 运行目录：`/tmp/claude-501/email-fragment-service-3098bq9b`
- 模板目录：`/tmp/claude-501/email-fragment-service-3098bq9b/templates`
- 缓存插件：`email-fragment-recording (mako.cache.CacheImpl)`
- 总体结果：**全部通过**

## 验收断言

| 结果 | 断言 | 证据 |
| --- | --- | --- |
| ✅ PASS | 两站点交替生成（公开→内部→公开→内部） | 实际顺序：[('public', 'warmup:public#1'), ('internal', 'warmup:internal#1'), ('public', 'warmup:public#2'), ('internal', 'warmup:internal#2')] |
| ✅ PASS | 首轮各建立 4 个用途隔离条目（每站点直接+继承片段） | warmup 创建坐标：["('mail.internal', 'direct_banner', 'internal_email.mako')", "('mail.internal', 'shared_footer', 'email_base.mako')", "('mail.public', 'direct_banner', 'public_email.mako')", "('mail.public', 'shared_footer', 'email_base.mako')"] |
| ✅ PASS | 请求只读取本用途片段（事件用途与站点步骤一致） | 全部事件用途匹配 |
| ✅ PASS | 继承片段按实际提供模板归属共享父模板（恢复位置指向父模板 def 行） | footer providers=['email_base.mako', 'email_base.mako']；恢复位置=['email_base.mako:36 (<%def name="shared_footer">)', 'email_base.mako:36 (<%def name="shared_footer">)'] |
| ✅ PASS | 子模板规则更新只失效公开直接片段旧代条目，失效位置记录在 rules.py | location=rules.py:46 in apply_child_cache_rule_update；removed=['email-fragment\|purpose=mail.public\|fragment=direct_banner\|provider=public_email.mako\|rev=sha256:52ee4d90bb6a3873']；reason=缓存规则更新仅作用于子模板 public_email.mako：PUBLIC_DIRECT_CACHE_RULE public-direct-rule-v1 -> public-direct-rule-v2；按实际提供内 |
| ✅ PASS | 版本变更跟随实际提供模板：仅公开子模板修订号变化，父模板/内部子模板不变 | pub-direct rev sha256:52ee4d90bb6a387 -> sha256:a01032000634f6c；parent rev=sha256:b94c95dda288398；internal-direct rev=sha256:42a6fafa05f3f66 |
| ✅ PASS | 先重渲染规则变化的公开版本：直接片段命中恢复(重算)，继承片段仍命中 | miss=[('direct_banner', 'public_email.mako:11 (<%def name="direct_banner">)')]；hits=[('shared_footer', 'email_base.mako')] |
| ✅ PASS | 另一站点(内部)重渲染：直接+继承两个未变片段全部命中复用 | hits=[('mail.internal', 'shared_footer', 'email_base.mako'), ('mail.internal', 'direct_banner', 'internal_email.mako')] |
| ✅ PASS | 每个缓存条目的实际命中步骤与台账一致 | 13 次命中分布符合预期（旧代 1 / 内部直接 3 / 公开页脚 4 / 内部页脚 3 / 新公开直接 2） |
| ✅ PASS | 旧生产者迟到写回被失效栅栏拦截并隔离，旧代条目不会复活 | disposition=stale_fence_rejected；quarantine=1；write_location=scenario.py:771 in run_full_scenario |
| ✅ PASS | 最终公开正文反映子模板新规则 v2，且仍含未变共享父片段 v1 | 包含 public-direct-rule-v2 / shared-footer-rule-v1 / parent-content-v1；无 v1 规则戳 |
| ✅ PASS | 最终内部正文保持未变的内部规则与共享父片段，无公开规则泄漏 | 包含 internal-direct-rule-v1 / shared-footer-rule-v1；无 public-direct-* |
| ✅ PASS | 共享父片段在两个用途下各有独立条目，但实际内容一致（未变片段复用） | 存活 footer 条目数=2；内容逐字节一致=True |
| ✅ PASS | 保留 Mako 默认缓存用法（默认 render_<def> 键 + invalidate_def） | default-usage-content-2 |

## 缓存条目台账（命中 / 恢复 / 失效位置）

| 用途 | 片段 | 提供模板 | 版本 | 恢复步骤/位置 | 命中步骤 | 终态 |
| --- | --- | --- | --- | --- | --- | --- |
| `mail.public` | `shared_footer` | `email_base.mako` | `b94c95dda2883984` | warmup:public#1<br>`email_base.mako:36 (<%def name="shared_footer">)` | warmup:public#2, rerender:public#1, rerender:public#2, final-verify:public | 存活 |
| `mail.public` | `direct_banner` | `public_email.mako` | `52ee4d90bb6a3873` | warmup:public#1<br>`public_email.mako:11 (<%def name="direct_banner">)` | warmup:public#2 | 已失效<br>`rules.py:46 in apply_child_cache_rule_update` |
| `mail.internal` | `shared_footer` | `email_base.mako` | `b94c95dda2883984` | warmup:internal#1<br>`email_base.mako:36 (<%def name="shared_footer">)` | warmup:internal#2, rerender:internal#1, final-verify:internal | 存活 |
| `mail.internal` | `direct_banner` | `internal_email.mako` | `42a6fafa05f3f662` | warmup:internal#1<br>`internal_email.mako:10 (<%def name="direct_banner">)` | warmup:internal#2, rerender:internal#1, final-verify:internal | 存活 |
| `mail.public` | `direct_banner` | `public_email.mako` | `a01032000634f6cc` | rerender:public#1<br>`public_email.mako:11 (<%def name="direct_banner">)` | rerender:public#2, final-verify:public | 存活 |

## 失效记录

### 失效事件 #13

- 位置：`rules.py:46 in apply_child_cache_rule_update`
- 步骤：`rule-update:public-child-v2`；栅栏纪元：1
- 选择器：`mail.public` / `direct_banner` / `public_email.mako`
- 原因：缓存规则更新仅作用于子模板 public_email.mako：PUBLIC_DIRECT_CACHE_RULE public-direct-rule-v1 -> public-direct-rule-v2；按实际提供内容的模板 public_email.mako 对用途 mail.public 的片段 direct_banner 做版本失效（父模板继承片段与另一站点不受影响）
- 移除键：`['email-fragment|purpose=mail.public|fragment=direct_banner|provider=public_email.mako|rev=sha256:52ee4d90bb6a3873']`

## 旧生产者迟到写回

- `#21` **late_write_rejected_stale** producer=`old-producer:public:direct_banner@public-direct-rule-v1` fence 0→1；位置 `scenario.py:771 in run_full_scenario`；处置 `quarantined_not_installed`

## 最终正文（公开站）

```html

<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8"/>
  <title>季度账单 2026-Q4（公开）</title>
</head>
<body>
  <div class="email-shell" data-provider="email_base.mako">
    <header class="email-header">
      <span class="email-subject">邮件主题：季度账单 2026-Q4（公开）</span>
    </header>

    
  <section class="fragment shared-footer"
           data-fragment="shared_footer"
           data-provider="email_base.mako"
           data-cache-rule="shared-footer-rule-v1">
    <p class="fragment-title">【继承片段】共享父模板 · 合规页脚</p>
    <p class="fragment-body">
      本片段由共享父模板 <code>email_base.mako</code> 实际提供，公开版与内部版通过继承复用；
      内容标记 <strong>parent-content-v1</strong>，缓存规则
      <strong>shared-footer-rule-v1</strong>。
    </p>
  </section>


    <main class="email-body">
      




<h1 class="mail-title">公开版邮件：季度账单 2026-Q4（公开）</h1>
<p class="mail-intro">这是面向外部订阅者的公开邮件正文，可自由转发。</p>

  <section class="fragment direct-banner public"
           data-fragment="direct_banner"
           data-provider="public_email.mako"
           data-purpose="mail.public"
           data-cache-rule="public-direct-rule-v2">
    <p class="fragment-title">【直接片段】公开站点 · 营销横幅</p>
    <p class="fragment-body">
      面向外部订阅者的公开横幅，由子模板 <code>public_email.mako</code> 直接提供；
      内容标记 <strong>public-banner-content</strong>，当前缓存规则版本
      <strong>public-direct-rule-v2</strong>。
    </p>
  </section>

<p class="mail-outro">感谢订阅公开通讯，祝好。</p>

    </main>

    <footer class="email-page-footer">
      <span>邮件服务 · Mako 片段缓存演示（共享父模板骨架）</span>
    </footer>
  </div>
</body>
</html>



```

## 最终正文（内部站）

```html

<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8"/>
  <title>季度账单 2026-Q4（内部）</title>
</head>
<body>
  <div class="email-shell" data-provider="email_base.mako">
    <header class="email-header">
      <span class="email-subject">邮件主题：季度账单 2026-Q4（内部）</span>
    </header>

    
  <section class="fragment shared-footer"
           data-fragment="shared_footer"
           data-provider="email_base.mako"
           data-cache-rule="shared-footer-rule-v1">
    <p class="fragment-title">【继承片段】共享父模板 · 合规页脚</p>
    <p class="fragment-body">
      本片段由共享父模板 <code>email_base.mako</code> 实际提供，公开版与内部版通过继承复用；
      内容标记 <strong>parent-content-v1</strong>，缓存规则
      <strong>shared-footer-rule-v1</strong>。
    </p>
  </section>


    <main class="email-body">
      




<h1 class="mail-title">内部版邮件：季度账单 2026-Q4（内部）</h1>
<p class="mail-intro">这是仅限内部员工的邮件正文，请勿外发。</p>

  <section class="fragment direct-banner internal"
           data-fragment="direct_banner"
           data-provider="internal_email.mako"
           data-purpose="mail.internal"
           data-cache-rule="internal-direct-rule-v1">
    <p class="fragment-title">【直接片段】内部站点 · 运营通知横幅</p>
    <p class="fragment-body">
      面向内部员工的运营通知，由子模板 <code>internal_email.mako</code> 直接提供；
      内容标记 <strong>internal-banner-content</strong>，当前缓存规则版本
      <strong>internal-direct-rule-v1</strong>。
    </p>
  </section>

<p class="mail-outro">请按内部流程处理，谢谢。</p>

    </main>

    <footer class="email-page-footer">
      <span>邮件服务 · Mako 片段缓存演示（共享父模板骨架）</span>
    </footer>
  </div>
</body>
</html>



```
