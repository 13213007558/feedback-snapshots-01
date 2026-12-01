<%inherit file="shell.mako"/>
<%block name="content">
<section class="preview">
  <h2>编辑预览主模板 preview.mako（v2 同名替换，行位已移动）</h2>
  <p class="replaced-line-a">替换后新增行 A</p>
  <p class="replaced-line-b">替换后新增行 B</p>
  <p class="replaced-line-c">替换后新增行 C</p>
  <%include file="panel.mako"/>
  % if trigger_runtime:
  <% raise RuntimeError("NEW-FILE-VERSION-BOOM") %>
  % endif
  <p class="preview-ok">preview v2 正常渲染路径</p>
</section>
</%block>
