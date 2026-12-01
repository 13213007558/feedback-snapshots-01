<%page args="tback=None, error=None"/>
<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>应用自定义错误页</title>
  <style>
    body { font-family: monospace; margin: 24px; }
    .source-location { background: #ffe; border: 1px solid #cc9; padding: 12px; }
    .source-line { background: #fdd; padding: 8px; white-space: pre; }
    .frame { margin: 8px 0; }
  </style>
</head>
<body class="app-custom-error-page">
  <h1>编辑预览出错 —— 应用自定义错误页</h1>
  % if tback is not None and tback.primary_location is not None:
  <% primary = tback.primary_location %>
  <section class="source-location"
           data-template-id="${primary.template_id}"
           data-template-uri="${primary.template_uri or ''}"
           data-line="${primary.lineno}"
           data-digest="${primary.source_digest or ''}">
    <p class="location-head">
      模板标识 <code class="template-id">${primary.identifier}</code>
      ｜ 行号 <code class="template-line">${primary.lineno}</code>
      % if primary.source_digest:
      ｜ 版本指纹 <code class="digest">${primary.source_digest[:12]}</code>
      % endif
    </p>
    % if primary.source_line:
    <pre class="source-line">${primary.source_line | h}</pre>
    % endif
  </section>
  % endif
  % if tback is not None and tback.locations:
  <section class="frame-locations">
    <h2>框架栈帧对应的模板版本</h2>
    <ul>
    % for frame in tback.locations:
      <li class="frame"
          data-template-id="${frame.template_id}"
          data-line="${frame.lineno}"
          data-digest="${frame.source_digest or ''}">
        <code>${frame.identifier}</code>:<code class="frame-line">${frame.lineno}</code>
        in ${frame.function or '?'}
        % if frame.source_line:
        <pre class="frame-source">${frame.source_line | h}</pre>
        % endif
      </li>
    % endfor
    </ul>
  </section>
  % endif
  % if tback is not None:
  <p class="error-summary">${tback.errorname}: ${tback.message | h}</p>
  % endif
</body>
</html>
