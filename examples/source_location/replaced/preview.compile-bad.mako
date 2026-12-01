<%inherit file="shell.mako"/>
<%block name="content">
<section class="preview">
  <h2>编辑预览主模板 preview.mako（v2 替换后含编译错误）</h2>
  % if trigger_runtime +* 1:
  <p>这一行控制语句是非法 Python 片段</p>
  % endif
</section>
</%block>
