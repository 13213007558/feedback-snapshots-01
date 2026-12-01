<%inherit file="email_base.mako"/>
<%!
    from email_fragment.keys import fragment_key as email_fragment_key

    # 内部站点子模板：direct_banner 是本模板直接定义的片段。
    # 本次缓存规则更新不涉及本模板，规则戳保持 v1。
    INTERNAL_DIRECT_CACHE_RULE = "internal-direct-rule-v1"
%>

<%def name="direct_banner()" cached="True"
       cache_key="${email_fragment_key(context, 'direct_banner')}">
  <section class="fragment direct-banner internal"
           data-fragment="direct_banner"
           data-provider="internal_email.mako"
           data-purpose="mail.internal"
           data-cache-rule="${INTERNAL_DIRECT_CACHE_RULE}">
    <p class="fragment-title">【直接片段】内部站点 · 运营通知横幅</p>
    <p class="fragment-body">
      面向内部员工的运营通知，由子模板 <code>internal_email.mako</code> 直接提供；
      内容标记 <strong>internal-banner-content</strong>，当前缓存规则版本
      <strong>${INTERNAL_DIRECT_CACHE_RULE}</strong>。
    </p>
  </section>
</%def>

<h1 class="mail-title">内部版邮件：${email_subject}</h1>
<p class="mail-intro">这是仅限内部员工的邮件正文，请勿外发。</p>
${self.direct_banner()}
<p class="mail-outro">请按内部流程处理，谢谢。</p>
