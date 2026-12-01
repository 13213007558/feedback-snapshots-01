<%inherit file="email_base.mako"/>
<%!
    from email_fragment.keys import fragment_key as email_fragment_key

    # 公开站点子模板：direct_banner 是本模板直接定义的片段。
    # 本次“缓存规则更新”只修改本（子）模板中的这个规则戳 v1 -> v2；
    # 共享父模板与内部子模板均不改动。
    PUBLIC_DIRECT_CACHE_RULE = "public-direct-rule-v1"
%>

<%def name="direct_banner()" cached="True"
       cache_key="${email_fragment_key(context, 'direct_banner')}">
  <section class="fragment direct-banner public"
           data-fragment="direct_banner"
           data-provider="public_email.mako"
           data-purpose="mail.public"
           data-cache-rule="${PUBLIC_DIRECT_CACHE_RULE}">
    <p class="fragment-title">【直接片段】公开站点 · 营销横幅</p>
    <p class="fragment-body">
      面向外部订阅者的公开横幅，由子模板 <code>public_email.mako</code> 直接提供；
      内容标记 <strong>public-banner-content</strong>，当前缓存规则版本
      <strong>${PUBLIC_DIRECT_CACHE_RULE}</strong>。
    </p>
  </section>
</%def>

<h1 class="mail-title">公开版邮件：${email_subject}</h1>
<p class="mail-intro">这是面向外部订阅者的公开邮件正文，可自由转发。</p>
${self.direct_banner()}
<p class="mail-outro">感谢订阅公开通讯，祝好。</p>
