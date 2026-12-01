<%inherit file="shell.mako"/>
<%block name="content">
<section class="preview">
  <h2>编辑预览主模板 preview.mako（v1 已预热编译）</h2>
  <%include file="panel.mako"/>
  % if trigger_runtime:
  <% raise RuntimeError("OLD-COMPILED-VERSION-BOOM") %>
  % endif
  <p class="preview-ok">preview v1 正常渲染路径</p>
</section>
</%block>
