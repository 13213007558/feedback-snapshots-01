# 字段对照（由 replay/build_comparison.rb 生成，请勿手改）

复算时间基准：2026-12-05T00:00:00+08:00

## 主对照：A=CGI 普通挂载路径 vs B=WEBrick OPTIONS *

| 字段 | A App 实收 | A 来源 | B App 实收 | B 来源 | 同值 |
|---|---|---|---|---|---|
| `REQUEST_METHOD` | "GET" | request-line + upstream-cgi-var | "OPTIONS" | request-line + webrick-metavar |  |
| `SCRIPT_NAME` | "/ops" | upstream-cgi-var（挂载前缀） | absent | webrick-metavar（星号下为 nil，随后被删除） |  |
| `PATH_INFO` | "/incidents/2026-1205" | upstream-cgi-var（网关按挂载前缀切分） | "*" | adapter-default（星号字面量 "*"） |  |
| `REQUEST_PATH` | "/" | adapter-default（CGI 适配器兜底为 "/"） | "*" | adapter-default（星号字面量 "*"） |  |
| `REQUEST_URI` | "/ops/incidents/2026-1205?view=summary" | upstream-cgi-var（Apache 风格非标准 CGI 变量） | "" | webrick-metavar（星号下为空串） |  |
| `QUERY_STRING` | "view=summary" | upstream-cgi-var | "" | webrick-metavar + adapter-default |  |
| `SERVER_NAME` | "relay.example.test" | upstream-cgi-var（网关生成；canonical 或 Host 取决于部署配置） | "relay.example.test" | adapter-default（星号分支从服务器配置回填）★同值异源 | **是（异源）** |
| `HTTP_HOST` | "relay.example.test" | request-header -> upstream-cgi-var（HTTP_ 前缀映射） | "relay.example.test" | request-header -> webrick-metavar | **是（异源）** |
| `SERVER_PORT` | "443" | upstream-cgi-var（前置监听端口） | "18080" | adapter-default（星号分支从服务器配置回填） |  |
| `SERVER_PROTOCOL` | "HTTP/1.1" | upstream-cgi-var | "HTTP/1.1" | webrick-metavar（服务器配置 HTTPVersion） | **是（异源）** |
| `HTTPS` | "on" | upstream-cgi-var（网关 TLS 断言） | absent | absent（WEBrick 普通解析不产出 HTTPS） |  |
| `rack.url_scheme` | "https" | adapter-derived（CGI 适配器真值表） | "http" | adapter-derived（WEBrick 适配器同一真值表） |  |
| `Rack::Request#scheme` | "https" | rack-derived（Rack 库优先级重算） | "http" | rack-derived |  |
| `Rack::Request#path` | "/ops/incidents/2026-1205" | rack-derived（SCRIPT_NAME + PATH_INFO） | "*" | rack-derived |  |
| `rack.input` | "IO" | adapter-supplied（$stdin 透传） | "Rackup::Handler::WEBrick::Input" | adapter-supplied（Fiber 分块读取 req.body） |  |
| `rack.hijack?` | absent | not-set-by-adapter | true | adapter-default（固定 true） |  |
| `REMOTE_ADDR` | "203.0.113.10" | upstream-cgi-var（网关看到的对端） | absent | webrick-metavar（无 socket 重放中为 nil 被删除） |  |

## 同值异源记录

- `SERVER_NAME` 最终值均为 `"relay.example.test"`：A 来源＝upstream-cgi-var（网关生成；canonical 或 Host 取决于部署配置）；B 来源＝adapter-default（星号分支从服务器配置回填）★同值异源。
- `HTTP_HOST` 最终值均为 `"relay.example.test"`：A 来源＝request-header -> upstream-cgi-var（HTTP_ 前缀映射）；B 来源＝request-header -> webrick-metavar。
- `SERVER_PROTOCOL` 最终值均为 `"HTTP/1.1"`：A 来源＝upstream-cgi-var；B 来源＝webrick-metavar（服务器配置 HTTPVersion）。

## 协议字段矩阵（results/scheme_probe.json）

| 用例 | 适配器 | rack.url_scheme（适配器写） | Rack::Request#scheme（Rack 重算） | ssl? |
|---|---|---|---|---|
| `cgi_plain` | rackup-cgi | "http" | "http" | false |
| `cgi_https_on` | rackup-cgi | "https" | "https" | true |
| `cgi_https_yes` | rackup-cgi | "https" | "https" | true |
| `cgi_https_off` | rackup-cgi | "http" | "http" | false |
| `cgi_xfp_only` | rackup-cgi | "http" | "https" | true |
| `cgi_xfpssl_on` | rackup-cgi | "http" | "https" | true |
| `webrick_star_plain` | rackup-webrick | "http" | "http" | false |
| `webrick_star_xfp` | rackup-webrick | "http" | "https" | true |
| `webrick_normal_plain` | rackup-webrick | "http" | "http" | false |
| `webrick_normal_xfp` | rackup-webrick | "http" | "https" | true |
