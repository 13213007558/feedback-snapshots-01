# Rack 双机房请求字段取证对照报告

**工单主题**：同一个 Rack 应用，机房 A 经 CGI 运行、机房 B 经 WEBrick 运行；
证明应用实际收到的**请求路径、协议字段、服务器名**来自哪里，区分
「上游给予的字段」「适配器补的值」「本地无法验证的部署事实」。

**取证方式**：全部结论由本目录脚本离线实跑产生（非静态推测），可一键复算；
工单不附原始环境，App 只输出白名单安全摘要。

**复算时间基准**：`2026-12-05T00:00:00+08:00`（固定，保证产物可逐字节复现）。

---

## 0. 结论速览

1. 两条路径都真实执行了被测适配器代码：A 在独立 Ruby 子进程中走
   `Rackup::Handler::CGI`（`results/cgi_mount.raw` 是其真实 CGI wire 输出
   `Status: 200`）；B 用真实 WEBrick 1.9.1 解析器解析原始
   `OPTIONS * HTTP/1.1` 字节，并执行真实 `Rackup::Handler::WEBrick#service`，
   同时留存适配器之前的 `req.meta_vars`（`results/webrick_star.json`）。
2. **至少一处最终值相同但来源不同已坐实**：两边 App 实收
   `SERVER_NAME="relay.example.test"`。A 中它是上游 CGI 环境变量
   （`fixtures/cgi_mount.json` → 子进程 `ENV` → `ENV.to_hash`，
   `lib/rackup/handler/cgi.rb:17`）；B 中 WEBrick 对星号请求给出的
   `meta_vars["SERVER_NAME"]` 是 `nil`，由 rackup 适配器星号分支从服务器
   配置 `ServerName` 回填（`lib/rackup/handler/webrick.rb:126`）。请求里的
   `Host` 头在 B 中只变成 `HTTP_HOST`，并未参与该 `SERVER_NAME` 的回填。
3. 路径字段存在多个不等价表示：A 的路由路径
   `Rack::Request#path="/ops/incidents/2026-1205"` 来自上游切分的
   `SCRIPT_NAME=/ops` + `PATH_INFO=/incidents/2026-1205`，但原始
   `REQUEST_PATH` 被 CGI 适配器兜底成 `"/"`（`lib/rackup/handler/cgi.rb:29`）；
   B 的 `PATH_INFO`/`REQUEST_PATH="*"` 是适配器为星号目标写入的字面量
   （`lib/rackup/handler/webrick.rb:120`），WEBrick 自身给的是空串。
4. **若 App 只知道“收到 https”，不能据此判断客户端实际传输加密。**
   `rack.url_scheme` 是适配器按 `HTTPS` 变量写的断言；`Rack::Request#scheme`
   还会按优先级采信 `X-Forwarded-Proto` 等头。矩阵实测：CGI 重放进程全程
   没有任何 TLS，仅因夹具 `HTTPS=on` 就得到 `rack.url_scheme=https`；
   仅加 `X-Forwarded-Proto: https`（无 `HTTPS`）时适配器仍写 `http`，
   而 `Rack::Request#scheme` 已变成 `https`（`results/scheme_probe.json`）。
5. 两个机房的真实部署配置、TLS 终止、网关变量生成策略、真实 TCP 星号请求
   收发证据、版本一致性等，均超出本地离线复算边界，第 6 节给出核查清单与
   所缺证明。

---

## 1. 取证对象、运行时与复算环境

被测适配器是工作区 `rackup` 仓库（任务指定代码基线），HEAD：

- 仓库：`/Users/apple/Documents/用户反馈项目/run-control/launch-20261206-0000/jobs/57271/workspace`
- Git 修订：`51da8b946eb3956ff02152e927548a81364604c7`（`51da8b9 Document and lock local development baseline`，2026-11-30）
- 关键上游提交：`8e538be Update the webrick handler to support OPTIONS * requests. (#40)`（2025-12-05）、
  `583c7dc Fix WEBrick SERVER_PORT handling.`（2025-12-05）。

实际执行运行时（完整快照见 `results/environment.json`）：

| 组件 | 版本 | 加载来源 |
|---|---|---|
| Ruby | 4.0.7（2026-09-15）arm64-darwin25 | `/opt/homebrew/Cellar/ruby/4.0.7/bin/ruby` |
| Rack | 3.2.8 | `forensics/vendor/rack-3.2.8/lib/rack/version.rb`（复制自本机 gem，无运行时依赖） |
| WEBrick | 1.9.1 | `forensics/vendor/webrick-1.9.1/webrick/version.rb`（复制自 macOS 系统 Ruby 框架自带树 `/System/Library/Frameworks/Ruby.framework/Versions/2.6/usr/lib/ruby/2.6.0/webrick`） |
| rackup 适配器 | 工作区 HEAD | `lib/rackup/handler/cgi.rb`、`lib/rackup/handler/webrick.rb`（快照存 `forensics/source/`） |

沙箱限制（影响取证形态，已如实记录）：

- 本地 TCP `bind(2)` 被 Seatbelt 拒绝（`Errno::EPERM`），实测栈保存在
  `results/webrick_live.json`；因此 WEBrick 场景用 `DoNotListen: true` 构造
  真实 `Rackup::Handler::WEBrick::Server`，以 `StringIO` 喂入原始字节驱动
  真实解析器与适配器 `service`。环境映射代码与真实 socket 路径相同，
  缺少的只是 accept/TLS 连接层（可选补证脚本 `replay/webrick_live.rb`）。
- 过滤代理拦截 gem 联网（`rubygems.org` CONNECT 403、`index.rubygems.org`
  denied），故 Rack/WEBrick 源码均本地化 vendored 并纳入 `MANIFEST.sha256`。

分类口径（`replay/provenance.rb` 为单一事实表）：

- **上游给予**：请求行/请求头经服务器解析，或前置 CGI 网关写入的 CGI 环境变量；
  离线重放中由 `fixtures/` 代表“上游会给什么”。
- **适配器补值**：`Rackup::Handler::CGI` / `Rackup::Handler::WEBrick`
  从上游值计算或兜底/回填的字段。
- **Rack 再推导**：`Rack::Request` 基于 Rack env 二次计算的值。
- **部署不可验证**：真实机房的配置、拓扑、TLS、日志与版本事实，本地无法证明。

---

## 2. 场景执行记录

### 2.1 场景 A：机房 A — CGI + 普通挂载路径

**叙事输入（合成夹具，代表 CGI 网关在一次普通挂载请求中给予的环境）**：
`GET /ops/incidents/2026-1205?view=summary HTTP/1.1`，`Host: relay.example.test`；
挂载前缀 `/ops`（对应网关脚本别名/挂载点），前缀之后为
`/incidents/2026-1205`。夹具全文见 `fixtures/cgi_mount.json`，等价原始请求见
`fixtures/cgi_mount.raw`。关键字段：

```json
{
  "REQUEST_METHOD": "GET",
  "REQUEST_URI": "/ops/incidents/2026-1205?view=summary",
  "SCRIPT_NAME": "/ops",
  "PATH_INFO": "/incidents/2026-1205",
  "QUERY_STRING": "view=summary",
  "SERVER_NAME": "relay.example.test",
  "SERVER_PORT": "443",
  "SERVER_PROTOCOL": "HTTP/1.1",
  "HTTPS": "on",
  "HTTP_HOST": "relay.example.test",
  "HTTP_X_FORWARDED_PROTO": "https",
  "REMOTE_ADDR": "203.0.113.10"
}
```

**执行链**：`replay/run_cgi_mount.rb` → `Open3` 启动独立子进程
`replay/cgi_entry.rb`（引导环境只含 `FORENSIC_FIXTURE_PATH` 与固定时间钉
`FORENSIC_REPLAY_AT`）→ 入口先记下时间钉，再 `ENV.clear` 后原样导入夹具
（还原“CGI 脚本只拿到网关环境”的边界），随后把时间钉写回 `ENV`
（用于收据时间戳固定；它也会被 CGI 适配器的 `ENV.to_hash` 一并带入 App
env，见第 3 节键数说明）→
`require 'rackup/handler'` + `require 'rackup/handler/cgi'` →
`Rackup::Handler::CGI.run(ForensicApp)` → `CGI.serve`
（`lib/rackup/handler/cgi.rb:16`）执行 `env = ENV.to_hash`（`cgi.rb:17`）、
`SCRIPT_NAME` 仅在等于 `/` 时改写为 `""`（`cgi.rb:20`）、写入
`rack.input=$stdin`/`rack.errors=$stderr`（`cgi.rb:22-26`）、
`rack.url_scheme` 真值表（`cgi.rb:25`）、`QUERY_STRING` 缺省 `""`
（`cgi.rb:28`）、`REQUEST_PATH` 缺省 `"/"`（`cgi.rb:29`）→ App 返回收据
JSON → CGI 处理器按 `Status:`/头/体写回 stdout（`cgi.rb:40-56`）。

**真实 wire 输出首行**：`Status: 200`，`content-type: application/json; charset=utf-8`
（完整输出 `results/cgi_mount.raw`，子进程 stderr 为空，退出码 0）。

### 2.2 场景 B：机房 B — WEBrick 合法星号请求

**原始请求字节**（`fixtures/webrick_star.raw`，CRLF）：

```http
OPTIONS * HTTP/1.1
Host: relay.example.test
Connection: close

```

星号形式（asterisk-form，RFC 9110 §3.2.4）的请求目标是 `*`，语义为
“整个服务器”而非某个资源；这正是 rackup 提交 `8e538be` 专门支持的输入，
仓库自带活网测试 `test/spec_webrick.rb:223-261` 也发送同一字节。

**执行链**：`replay/run_webrick.rb` → `ForensicWEBrick.run_raw`
（`replay/webrick_harness.rb`）→ 以 `DoNotListen: true`、
`BindAddress=127.0.0.1`、`Port=18080`、`ServerName=relay.example.test`
构造真实 `Rackup::Handler::WEBrick::Server`（`lib/rackup/handler/webrick.rb:21-30`
的同一个类）→ `WEBrick::HTTPRequest.new(config)` + `req.parse(StringIO.new(raw))`
（真实解析器，`vendor/webrick-1.9.1/webrick/httprequest.rb:193`）→
单独留存 `req.meta_vars`（适配器前快照）→
`Rackup::Handler::WEBrick.new(server, app).service(req, res)`
（`lib/rackup/handler/webrick.rb:103`）→ App 收据从 `res.body` 解析。
执行结果：`response_status=200`，无 parse/service 错误。

**适配器前的 WEBrick `meta_vars` 关键快照**（完整 15 键见
`results/webrick_star.json → harness_result.meta_vars_raw`）：

| meta_vars 键 | 值 | 产生点 |
|---|---|---|
| `REQUEST_METHOD` | `"OPTIONS"` | 请求行解析（`httprequest.rb:463`） |
| `HTTP_HOST` | `"relay.example.test"` | Host 头 → `HTTP_` 映射（`httprequest.rb:438-446`） |
| `HTTP_CONNECTION` | `"close"` | 同上 |
| `PATH_INFO` | `""` | `@path_info` 为 nil 时兜底（`httprequest.rb:415`） |
| `QUERY_STRING` | `""` | `httprequest.rb:417` |
| `REQUEST_URI` | `""` | `@request_uri` 为 nil，`nil.to_s`（`httprequest.rb:423`） |
| `SCRIPT_NAME` | `nil` | 星号提前返回，未执行 URI 解析里的 `@script_name=""`（`httprequest.rb:214, 424`）；Ruby 4 下 `nil.dup` 返回 `nil`（已实测） |
| `SERVER_NAME` | **`nil`** | `meta["SERVER_NAME"] = @host`，星号路径未给 `@host` 赋值（`httprequest.rb:425`） |
| `SERVER_PORT` | **`""`** | `@port` 为 nil 时 `nil.to_s`（`httprequest.rb:426`） |
| `SERVER_PROTOCOL` | `"HTTP/1.1"` | 服务器配置 `HTTPVersion`（`httprequest.rb:435`） |
| `SERVER_SOFTWARE` | `"WEBrick/1.9.1 (Ruby/4.0.7/2026-09-15)"` | 配置默认（`config.rb:36`） |
| `REMOTE_ADDR/REMOTE_HOST` | `nil` | `StringIO` 无 `peeraddr`，`@peeraddr=[]`（`httprequest.rb:196-201, 429-430`） |

**适配器变换（`lib/rackup/handler/webrick.rb:104-143`）**：

1. `env = req.meta_vars` 后 `delete_if { |k,v| v.nil? }`（`webrick.rb:104-105`）：
   `SERVER_NAME=nil`、`SCRIPT_NAME=nil`、`REMOTE_ADDR=nil` 等键被删除；
   `SERVER_PORT=""` 是空串，保留。
2. 写入 `rack.input`（Fiber 体读取器，`webrick.rb:72-101,110`）、
   `rack.errors=$stderr`、`rack.url_scheme`（按 `env["HTTPS"]` 真值表，
   `webrick.rb:112`）、`rack.hijack?=true`（`webrick.rb:113`）；
   `QUERY_STRING ||= ""`（`webrick.rb:116`）。
3. 命中星号分支 `req.unparsed_uri == "*"`（`webrick.rb:119`）：
   - `env["PATH_INFO"]="*"`、`env["REQUEST_PATH"]="*"`（`webrick.rb:120-121`）；
   - `SERVER_NAME` 为 nil/空时回填
     `@server[:ServerName] || @server[:BindAddress] || "localhost"`
     （`webrick.rb:126-129`）→ 本重放配置 `ServerName="relay.example.test"`；
   - `SERVER_PORT` 为 nil/空时回填 `(@server[:Port] || 80).to_s`
     （`webrick.rb:132-135`）→ `"18080"`。

### 2.3 场景 C（分支对照）：WEBrick 普通路径

同一 harness 跑 `GET /ops/incidents/2026-1205?view=summary`（`fixtures/webrick_normal.raw`，
产物 `results/webrick_normal.json`）。该走适配器 else 分支
（`webrick.rb:136-143`）。WEBrick 的 `parse_uri` 会把源形式相对 URI 按
`Host` 头补成绝对 URI（`vendor/webrick-1.9.1/webrick/httprequest.rb:503-523`）：
因 `Host: relay.example.test` 不带端口，`meta_vars` 得到
`REQUEST_URI="http://relay.example.test/ops/incidents/2026-1205?view=summary"`、
`SERVER_NAME="relay.example.test"`、`SERVER_PORT="80"`（URI 默认端口，
**不是**服务器配置的 18080）；适配器以 `SCRIPT_NAME=""` 的长度 0 截取
`req.request_uri.path` 得 `PATH_INFO="/ops/incidents/2026-1205"`，
`REQUEST_PATH` 拼为 `/ops/incidents/2026-1205`。这与星号路径的回填机制
形成对照。

---

## 3. App 实收安全摘要（两场景并列）

以下均为 `ForensicApp` 实际从 `env` 读取并序列化的收据（完整 JSON：
`results/cgi_mount.json → output.app_receipt`、
`results/webrick_star.json → harness_result.app_receipt`）。
`absent` 表示键根本未到达 App。

| 字段 | A：CGI 普通挂载（App 实收） | B：WEBrick `OPTIONS *`（App 实收） |
|---|---|---|
| `REQUEST_METHOD` | `GET` | `OPTIONS` |
| `REQUEST_URI` | `/ops/incidents/2026-1205?view=summary` | `""` |
| `SCRIPT_NAME` | `/ops` | `absent`（meta 为 nil，被删除） |
| `PATH_INFO` | `/incidents/2026-1205` | `*` |
| `REQUEST_PATH` | `/`（适配器兜底） | `*`（适配器星号字面量） |
| `QUERY_STRING` | `view=summary` | `""` |
| `SERVER_NAME` | **`relay.example.test`** | **`relay.example.test`**（配置回填） |
| `SERVER_PORT` | `443` | `18080`（配置回填；注意 Rack 派生 port=80） |
| `SERVER_PROTOCOL` | `HTTP/1.1` | `HTTP/1.1` |
| `SERVER_SOFTWARE` | `cgi-gateway/1.0 (forensic-fixture)`（夹具自报） | `WEBrick/1.9.1 (Ruby/4.0.7/2026-09-15)` |
| `HTTPS` | `on` | `absent` |
| `HTTP_HOST` | `relay.example.test` | `relay.example.test` |
| `HTTP_X_FORWARDED_PROTO` | `https`（夹具携带） | `absent` |
| `REMOTE_ADDR` | `203.0.113.10` | `absent`（无 socket；live 脚本可补） |
| `rack.url_scheme`（适配器写） | `https` | `http` |
| `rack.hijack?` | `absent`（CGI 适配器不设置） | `true` |
| `rack.input` 类型 | `IO`（子进程 stdin，Open3 空输入） | `Rackup::Handler::WEBrick::Input`（Fiber 体读取器） |
| `rack.errors` 类型 | `IO`（`$stderr`） | `IO`（`$stderr`） |
| `Rack::Request#path` | `/ops/incidents/2026-1205` | `*` |
| `Rack::Request#fullpath` | `/ops/incidents/2026-1205?view=summary` | `*` |
| `Rack::Request#scheme` / `ssl?` | `https` / `true` | `http` / `false` |
| `Rack::Request#host` | `relay.example.test` | `relay.example.test` |
| `Rack::Request#port` | `443`（见下注） | `80`（Host 无端口 → scheme 默认 80，优先于 `SERVER_PORT`） |

注：`Rack::Request#port`（rack-3.2.8 `lib/rack/request.rb:352` 起）依次取
Authority(Host) 端口、`X-Forwarded-Port`、scheme 默认端口、`SERVER_PORT`；
B 中 Host 不带端口且 scheme=http，故得 80，即使原始 `SERVER_PORT=18080`。
这说明 App 内不同 API 看到的“端口”也可能来源不同，取证时必须记录具体 API。

App 环境键数（收据 `adapter_runtime.env_keys` 实测）：A 共 **21** 个＝
16 个夹具 CGI 键 ＋ 1 个重放时间钉 `FORENSIC_REPLAY_AT`（harness 注入，
非上游请求字段；CGI 适配器透传全部 ENV，所以它出现在 App env 中）＋
适配器补的 `REQUEST_PATH="/"` ＋ `rack.input`/`rack.errors`/
`rack.url_scheme` 三个 rack 键（`QUERY_STRING`、`SERVER_NAME` 等已由夹具
提供，不触发缺省）；B 共 **16** 个键（见上节 `env_keys`，
`SCRIPT_NAME/HTTPS/REMOTE_ADDR` 因 nil 被删除或本就不存在）。
收据刻意只含白名单安全键，不含请求体、Cookie、Authorization 或全部请求头，
符合“工单不附原始环境”。
---

## 4. 每项来源依据（分层归因）

自动生成的完整 17 行对照表在 `results/comparison.md` 与
`results/comparison.json`（含每行的代码依据）。按来源层归并如下。

### 4.1 上游给予的字段（重放中由夹具/真实解析代表）

- **请求行层**：`REQUEST_METHOD`（A=`GET` 来自 CGI 网关按请求行写入的
  `REQUEST_METHOD`；B=`OPTIONS` 由 WEBrick `read_request_line` 解析，
  `vendor/webrick-1.9.1/webrick/httprequest.rb:453-467`）。星号目标
  `*` 由 `req.unparsed_uri` 原样保留（`httprequest.rb:465`）。
- **请求头层**：`HTTP_HOST` 两边都是 `relay.example.test`，分别经 CGI
  网关的 `HTTP_` 前缀映射（A 的夹具键）和 WEBrick 头映射循环
  （`httprequest.rb:438-446`）到达 App；`HTTP_CONNECTION=close`、
  A 的 `HTTP_X_REQUEST_ID` 同理。
- **CGI 环境变量层（机房 A 独有）**：`SCRIPT_NAME=/ops`、
  `PATH_INFO=/incidents/2026-1205`、`QUERY_STRING=view=summary`、
  `SERVER_NAME=relay.example.test`、`SERVER_PORT=443`、
  `SERVER_PROTOCOL=HTTP/1.1`、`HTTPS=on`、`REQUEST_URI=...`、
  `REMOTE_ADDR=203.0.113.10`。CGI 适配器对这些键**只做透传**
  （`lib/rackup/handler/cgi.rb:17` 的 `ENV.to_hash`），唯一改写是
  `SCRIPT_NAME="/"` → `""`（`cgi.rb:20`，本场景未触发）。
  这些值在真实机房由前置 Web 服务器/CGI 运行器按 RFC 3875 与自身配置生成；
  本包用合成夹具固定它们，**机制可复算，真实取值需部署核查**。
- **WEBrick 元变量层（机房 B 的“服务器给予”）**：`SERVER_PROTOCOL`、
  `SERVER_SOFTWARE`、`GATEWAY_INTERFACE=CGI/1.1`、头映射的 `HTTP_*`，
  以及普通路径下从 Host/URI 推导出的 `SERVER_NAME/SERVER_PORT/REQUEST_URI`
  （`httprequest.rb:407-447` 与 `parse_uri` `httprequest.rb:503-523`）。

### 4.2 适配器补的值（rackup 两个 handler 的变换）

- CGI 适配器：`rack.input=$stdin`、`rack.errors=$stderr`、
  `rack.url_scheme` 真值表（`cgi.rb:22-26`）；`QUERY_STRING` 缺省 `""`
  （`cgi.rb:28`）；**`REQUEST_PATH` 缺省 `"/"`（`cgi.rb:29`）**。
- WEBrick 适配器：`rack.input` 换成 Fiber 分块器（`webrick.rb:72-101,110`）、
  `rack.errors=$stderr`、`rack.url_scheme` 同一真值表（`webrick.rb:112`）、
  `rack.hijack?=true`（`webrick.rb:113`）、`QUERY_STRING` 缺省 `""`
  （`webrick.rb:116`）；星号分支写入 `PATH_INFO/REQUEST_PATH="*"` 并回填
  `SERVER_NAME/SERVER_PORT`（`webrick.rb:119-135`）；普通分支按
  `SCRIPT_NAME` 长度截取 `PATH_INFO` 并拼 `REQUEST_PATH`（`webrick.rb:137-142`）。
- Rack 库再推导：`Rack::Request#path = SCRIPT_NAME + PATH_INFO`
  （rack-3.2.8 `lib/rack/request.rb:606`）、`#scheme` 优先级
  （`request.rb:253-263`）、`#host/#port` 以 Authority 为先
  （`request.rb:340-360`）。App 收据同时保留原始 env 与这些派生值，
  避免把库的二次计算误记为上游事实。

### 4.3 ★ 同值异源：`SERVER_NAME=relay.example.test`

这是工单要求的“最终值相同但来源有差异”的核心证据，两条链都有实跑产物：

- **A 链（上游给予）**：`fixtures/cgi_mount.json` 的
  `SERVER_NAME` → `cgi_entry.rb` 中 `ENV.clear` 后导入 → 子进程
  `ENV["SERVER_NAME"]` → `Rackup::Handler::CGI.serve` 的
  `env = ENV.to_hash`（`lib/rackup/handler/cgi.rb:17`）→ App 收据
  `observed_env.SERVER_NAME`。适配器全程未触碰该键。
  在真实机房 A，这个变量由 CGI 网关生成：可能取自请求 `Host` 头
  （Apache `UseCanonicalName Off` 一类行为），也可能取自配置的
  canonical `ServerName`（`UseCanonicalName On`）——**二选一本地无法判定**。
- **B 链（适配器补值）**：原始星号请求虽带 `Host: relay.example.test`，
  但 WEBrick 对 `unparsed_uri=="*"` 在解析 URI 前提前返回
  （`vendor/webrick-1.9.1/webrick/httprequest.rb:214`），
  `@host` 保持 `nil`，于是 `meta_vars["SERVER_NAME"]=nil`
  （`httprequest.rb:425`，实测见 `results/webrick_star.json`）；
  适配器 `delete_if` 删掉 nil 后，星号分支用
  `@server[:ServerName]`（重放配置显式设为 `relay.example.test`）回填
  （`lib/rackup/handler/webrick.rb:126-129`）→ App 实收同值。
  同一请求的 Host 头另走 `HTTP_HOST`（`httprequest.rb:438-446`），
  Rack 的 `Request#host` 也从该头推出 `relay.example.test`；
  但 CGI 语义键 `SERVER_NAME` 的直接来源是**服务器配置回填**，不是 Host。

取证含义：交接/排查时不能看到两边 `SERVER_NAME` 相同就认定二者都来自
客户端 Host 或都来自同一配置；在 WEBrick 星号路径上它甚至是适配器
兜底产物。附带的同值巧合还有 `HTTP_HOST`（两边都源自请求头映射，
只是服务器实现不同）与 `SERVER_PROTOCOL="HTTP/1.1"`
（A 来自上游变量，B 来自 WEBrick 默认配置），已在 `results/comparison.json`
标记，但来源层级差异最清晰的是 `SERVER_NAME`。

### 4.4 路径字段来源专题（容易误判的三个点）

1. **A 的 `REQUEST_PATH="/"` 不是请求路径**。标准 CGI/1.1 不定义
   `REQUEST_PATH`，夹具按真实 CGI 网关惯例只给 `SCRIPT_NAME/PATH_INFO`
   （外加 Apache 风格 `REQUEST_URI`）；rackup CGI 适配器对缺失的
   `REQUEST_PATH` 一律兜底 `"/"`（`cgi.rb:29`）。真正用于路由的
   `Rack::Request#path` 由 `SCRIPT_NAME+PATH_INFO` 得到正确的
   `/ops/incidents/2026-1205`。若 App 或中间件直接读 `env["REQUEST_PATH"]`，
   在该适配器下会得到错误的 `/`——这是适配器补值造成的取证陷阱。
2. **B 的 `PATH_INFO="*"` 是适配器实现的星号语义**，不是 WEBrick 原生
   CGI 元变量（原生给 `""`，`REQUEST_URI` 给 `""`）。该字面量由
   `8e538be` 引入并在当前 HEAD 保留；Rack 生态对 `OPTIONS *` 的路由
   处理依赖这个值，App 据此返回 `Allow` 头的模式与仓库测试一致
   （`test/spec_webrick.rb:223-261`）。
3. **C 对照显示普通 WEBrick 路径的 `SERVER_NAME/PORT` 来自 Host/URI**：
   `parse_uri` 用 `Host` 头补全相对 URI（`httprequest.rb:510-522`），
   无端口时端口取协议默认 80；只有星号这类不解析 URI 的目标才走
   适配器配置回填。

---

## 5. 协议字段与「只知道 https 能否判断实际传输」

### 5.1 实测矩阵（`results/scheme_probe.json`，10 行全部真实执行）

| 用例 | 适配器 | 注入信号 | 适配器写 `rack.url_scheme` | `Rack::Request#scheme` | `ssl?` |
|---|---|---|---|---|---|
| `cgi_plain` | CGI 子进程 | 无 HTTPS/转发头 | `http` | `http` | false |
| `cgi_https_on` | CGI 子进程 | `HTTPS=on` | `https` | `https` | true |
| `cgi_https_yes` | CGI 子进程 | `HTTPS=yes` | `https`（适配器真值表含 yes） | `https`（经 `rack.url_scheme` 回退） | true |
| `cgi_https_off` | CGI 子进程 | `HTTPS=off` | `http`（不在 yes/on/1） | `http` | false |
| `cgi_xfp_only` | CGI 子进程 | 仅 `X-Forwarded-Proto: https` | **`http`** | **`https`** | true |
| `cgi_xfpssl_on` | CGI 子进程 | 仅 `X-Forwarded-Ssl: on` | `http` | `https` | true |
| `webrick_star_plain` | WEBrick | 星号、无转发头 | `http` | `http` | false |
| `webrick_star_xfp` | WEBrick | 星号 + `X-Forwarded-Proto: https` | **`http`** | **`https`** | true |
| `webrick_normal_plain` | WEBrick | 普通路径 | `http` | `http` | false |
| `webrick_normal_xfp` | WEBrick | 普通路径 + XFP | **`http`** | **`https`** | true |

### 5.2 直接回答：不能

**仅凭 App 收到 `https`（无论该值是 `env["rack.url_scheme"]` 还是
`Rack::Request#scheme`）不能判断客户端到机房的实际传输是否加密。** 依据：

1. **`rack.url_scheme` 是适配器写出的断言，不是套接字观测。** 两个 rackup
   适配器都只做字符串真值表
   `["yes","on","1"].include?(env["HTTPS"]) ? "https" : "http"`
   （`lib/rackup/handler/cgi.rb:25`、`lib/rackup/handler/webrick.rb:112`）。
   场景 A 的重放是一个带管道 stdin/stdout 的普通 Ruby 子进程，**全程没有
   TLS**，仅因为夹具携带 `HTTPS=on`，App 就收到 `rack.url_scheme=https`。
   在真实 CGI 拓扑里 App 进程根本不持有客户端连接，`HTTPS` 由前置网关按
   其监听/配置写入——它可能来自真实 TLS 终止，也可能是配置强制
   （如 `SetEnv HTTPS on`）或变量透传错误。
2. **`Rack::Request#scheme` 还会采信请求头**，优先级为
   `HTTPS=="on"` → `HTTP_X_FORWARDED_SSL=="on"` →
   `Forwarded`/`X-Forwarded-Proto`/`X-Forwarded-Scheme` →
   `rack.url_scheme`（rack-3.2.8 `lib/rack/request.rb:253-263`）。
   矩阵中 `cgi_xfp_only` 与 `webrick_star_xfp` 证明：没有任何 TLS 信号、
   适配器层仍是 `http` 时，一个 `X-Forwarded-Proto: https` 头就能让
   `Rack::Request#scheme` 返回 `https`。且 Rack 3.2.8 的
   `forwarded_scheme`（`request.rb:749-766`）只校验 scheme 取值白名单，
   **不按 `REMOTE_ADDR` 过滤转发头来源**（代理信任过滤用于 `ip`/`host`
   推导，见 `request.rb:622-624` 与 `64-58` 的默认可信网段）。若边缘代理
   不覆盖/清洗这些头，客户端可影响 App 对 scheme 的判断。
3. **WEBrick 侧的 `HTTPS` 同样是配置/补丁产物**：WEBrick 核心
   `meta_vars` 不设置 `HTTPS`；只有 `require 'webrick/https'` 的 TLS
   请求补丁在请求持有服务器证书上下文时才写入 `meta["HTTPS"]="on"`
   （`vendor/webrick-1.9.1/webrick/https.rb:67-71`）。本次明文星号重放
   该键缺失。也就是说，即便在 WEBrick 部署中看到 `https`，也需要证明
   服务器确实以 `SSLEnable` + 证书启动并完成了握手，而不是配置与链路不符。
4. **分段问题**：即使 `HTTPS=on` 来自真实 TLS 终止网关，也只证明
   客户端↔边缘这一段；边缘↔CGI（通常是管道或本地 socket，明文）或
   边缘↔WEBrick（可能明文回环）是否加密是另一段，字段里没有信息。

`https` 在应用里的正当用途是安全 Cookie 标志、HTTPS 重定向、HSTS 等
**策略输入**；把它当作传输加密的取证结论则证据不足。要下传输结论，必须
取得第 6 节的部署侧证明（TLS 监听/证书/握手日志/抓包、代理头清洗与
拓扑），并区分“App 声称的 scheme”与“链路上观测到的协议”。

---

## 6. 部署核查所缺的证明（本地无法验证清单）

本包能证明“代码如何把输入变成 App env”，但以下部署事实只能由机房侧
材料补齐；工单按要求未附原始环境，故在此列明需要核查的证明项。

### 6.1 机房 A（CGI）

- [ ] **CGI 运行器与配置**：前置服务器类型/版本（Apache httpd +
  `mod_cgi`/`mod_cgid`，或 nginx + CGI 网关/其他）、CGI 脚本别名或
  `ScriptAlias`/location 配置、实际执行 `cgi_entry.rb`（或
  `rackup -s cgi` 启动的应用）的命令行、运行账户与脚本路径。
- [ ] **`SERVER_NAME` 生成策略**：`UseCanonicalName`、`ServerName`/
  `VirtualHost` 配置；用同一请求的访问日志（Host 字段）与 CGI 环境
  `SERVER_NAME` 对照，证明 `relay.example.test` 是 canonical 名还是
  Host 透传（本报告中的同名值是夹具设定，不代表真实资产）。
- [ ] **TLS 终止证据**：443 监听/vhost 配置、证书与完整链、TLS 版本与
  密码套件、HSTS；`HTTPS=on` 是 TLS 连接自动设置还是配置强制；
  建议补 `openssl s_client` 实测、边缘 TLS 日志或抓包。
- [ ] **挂载前缀 `/ops`**：网关前缀与 Rack 应用路由/`config.ru`
  挂载是否一致；是否存在前缀重写（影响 `SCRIPT_NAME/PATH_INFO` 切分）。
- [ ] **转发头治理**：链路中是否有反向代理；`X-Forwarded-Proto/Host/For`
  由谁写入、是否对客户端入站头做覆盖或清洗（对照第 5 节 Rack 的采信行为）。
- [ ] **通道与暴露面**：CGI 经 stdin/stdout 管道通信，确认 CGI 脚本
  未被当作独立网络服务暴露；网关到应用的通道是否有额外加密/隔离。
- [ ] **请求关联与时间线**：真实请求日志/审计记录（替换合成的
  `fixture-req-0001` 与文档地址 `203.0.113.10`），含时间戳、来源、
  状态码，可与工单事件对齐。
- [ ] **版本与完整性**：机房实际 Ruby/Rack/rackup/CGI 网关版本及
  lockfile、gem 校验和、应用 Git SHA；与本包基线
  `rackup@51da8b9`、`rack 3.2.8`、`ruby 4.0.7` 的差异需登记
  （版本漂移可能改变字段行为，例如 Ruby 4 下 `nil.dup` 返回 nil）。

### 6.2 机房 B（WEBrick）

- [ ] **启动配置证据**：WEBrick 启动方式（`rackup -s webrick` 或
  程序化 `Rackup::Handler::WEBrick.run`/`Server.new`）、
  `BindAddress/Port/ServerName/SSLEnable`、Logger/AccessLog 去向、
  Ruby/Rack/rackup/WEBrick 版本与校验和。
- [ ] **真实星号请求的网络证据**：本沙箱 bind 被拒（
  `results/webrick_live.json` 保存 EPERM 栈），需在允许 loopback 绑定的
  环境运行 `ruby forensics/replay/webrick_live.rb`，或运行仓库自带
  `ruby -Ilib test/spec_webrick.rb` 中 `handle OPTIONS * requests...`
  用例（`test/spec_webrick.rb:223`），留存真实 TCP 收发字节、
  WEBrick 访问日志或抓包，确认星号请求确实到达适配器并返回 App 的
  `Allow` 响应。
- [ ] **星号语义与中间链路**：`OPTIONS *` 是否经过前置代理/负载均衡；
  中间设备是否转发、拒绝或规范化星号目标（RFC 9110 中星号目标表示
  服务器整体，部分代理不支持）。
- [ ] **Host 与监听面**：`Host` 头校验/虚拟主机配置、绑定地址
  （回环 vs 0.0.0.0）、WEBrick 官方“不建议生产”警告对应的风险接受与
  访问控制。
- [ ] **TLS 或前置代理二选一的证据**：若声称 HTTPS，需 WEBrick
  `SSLEnable` + 证书与握手证据；若由前置 TLS 代理终止，需代理配置与
  协议头策略——注意 rackup WEBrick 适配器只认 `HTTPS` 变量而不解析
  `X-Forwarded-Proto`（`webrick.rb:112`），前置 TLS 时 App 的
  `rack.url_scheme` 可能仍是 `http`，需在交接中明确这一差异。

### 6.3 跨机房一致性

- [ ] 两个机房部署的**同一应用代码修订**（Git SHA）与依赖 lock 是否一致；
  本包只有一个本地 `forensics/app/forensic_app.rb`，证明的是“同一 App
  在两个适配器下的行为”，不是两机房线上版本的同一性。
- [ ] 合成标识替换为真实资产映射（域名、IP、请求 ID、机房命名），
  但按工单要求原始环境不附入本包；核查材料由部署 owner 另行归档。
- [ ] 时钟同步与日志时区（本包固定基准时间仅为复算确定性）。
- [ ] 网络路径与 TLS 实测（两端到客户端的分段协议、证书链、MTU/代理）。

---

## 7. 离线复算与完整性校验

```sh
cd forensics
./replay.sh
shasum -a 256 -c MANIFEST.sha256
```

- `replay.sh` 依次生成 `results/environment.json`、`cgi_mount.json/.raw/.stderr`、
  `webrick_star.json`、`webrick_normal.json`、`scheme_probe.json`、
  `comparison.json/.md`，最后生成 `MANIFEST.sha256`（本次交付为 126 个条目，
  含 `vendor/` 源码、`source/` 适配器快照、`../lib/rackup/handler/`
  下三个被测源文件）。
- 产物中的时间戳取自固定 `FORENSIC_REPLAY_AT`；在同一机器/同一 vendored
  依赖下重复运行结果稳定。校验命令应全部输出 `OK`。
- 关键证据入口：
  - App 收据：`results/cgi_mount.json`（`output.app_receipt`）、
    `results/webrick_star.json`（`harness_result.app_receipt`）。
  - 适配器前原始元变量：`results/webrick_star.json`（`harness_result.meta_vars_raw`）。
  - CGI 真实 wire：`results/cgi_mount.raw`。
  - https 矩阵：`results/scheme_probe.json` 与 `results/comparison.md`。
  - 来源分类事实表：`replay/provenance.rb`。
  - 沙箱限制证据：`results/webrick_live.json`（EPERM 栈）、
    `results/environment.json`（`replay_constraints`）。

## 8. 边界与免责

- 本包是**机制级取证对照**：用受控合成输入执行真实适配器与真实 App，
  证明字段映射、默认值与来源分层；它不替代两个机房的真实日志与配置核查
  （第 6 节）。夹具值（`relay.example.test`、`203.0.113.10` 等）为
  保留/文档用虚构标识。
- WEBrick 场景在沙箱内为进程内重放（无 TCP/TLS），已用
  `DoNotListen` 真实 Server + 真实解析/适配器代码最大化保真；
  真实 socket 补证脚本随包提供，需在允许绑定的环境由部署方运行。
- WEBrick 版本为机器上 macOS 系统 Ruby 框架自带的 1.9.1（已复制入包）；
  仓库 `gems.rb` 测试组声明 `webrick ~> 1.8`（允许 1.9.x）。若机房使用
  其他 WEBrick 版本，星号路径的 `meta_vars` 空值行为可能不同
  （rackup 代码注释引用 ruby/webrick PR #182 作为上游修复方向，
  `lib/rackup/handler/webrick.rb:125`），应按第 6.2 节登记版本并复跑。
