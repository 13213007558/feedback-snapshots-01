<%!
    from email_fragment.keys import fragment_key as email_fragment_key

    # 共享父模板：公开站点与内部站点的邮件都通过 <%inherit> 使用本骨架。
    # shared_footer 片段定义在本父模板中，因此它的内容提供方（provider）是
    # email_base.mako；其缓存版本跟随本文件的实际内容修订。
    SHARED_FOOTER_CACHE_RULE = "shared-footer-rule-v1"
%>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8"/>
  <title>${email_subject}</title>
</head>
<body>
  <div class="email-shell" data-provider="email_base.mako">
    <header class="email-header">
      <span class="email-subject">邮件主题：${email_subject}</span>
    </header>

    ## 来自共享父模板的继承片段：两个站点各按自己的用途(purpose)缓存一份
    ${self.shared_footer()}

    <main class="email-body">
      ## 子模板自身的正文（含它的直接片段调用）经 next.body() 注入
      ${next.body()}
    </main>

    <footer class="email-page-footer">
      <span>邮件服务 · Mako 片段缓存演示（共享父模板骨架）</span>
    </footer>
  </div>
</body>
</html>

<%def name="shared_footer()" cached="True"
       cache_key="${email_fragment_key(context, 'shared_footer')}">
  <section class="fragment shared-footer"
           data-fragment="shared_footer"
           data-provider="email_base.mako"
           data-cache-rule="${SHARED_FOOTER_CACHE_RULE}">
    <p class="fragment-title">【继承片段】共享父模板 · 合规页脚</p>
    <p class="fragment-body">
      本片段由共享父模板 <code>email_base.mako</code> 实际提供，公开版与内部版通过继承复用；
      内容标记 <strong>parent-content-v1</strong>，缓存规则
      <strong>${SHARED_FOOTER_CACHE_RULE}</strong>。
    </p>
  </section>
</%def>
