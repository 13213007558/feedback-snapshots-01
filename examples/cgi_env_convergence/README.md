# CGI 环境变量的路由声明与子进程收敛

一个可离线复跑的内网 WEBrick 场景：服务保留两条 CGI 路由，二者启动
**同一个本地回显脚本** `echo_env.cgi`，但每条路由携带一个**可选的环境
变量声明**（`WEBrick::HTTPServlet::CGIEnvDeclaration`），按各自用途批准
脚本可以接收的变量集合。

## 边界与机制

WEBrick 的 CGI 启动链是：

1. `HTTPRequest#meta_vars` 从原请求派生 CGI 元变量（`REQUEST_METHOD`、
   `QUERY_STRING`、`HTTP_*` 等）——原 `HTTPRequest` 对象始终保留，访问
   日志照常使用它；
2. `CGIHandler` 在启动边界调用 `CGIEnv.derive`，叠加框架项
   （`SCRIPT_FILENAME`、`:CGIPathEnv` → `PATH`、删除 `HTTP_PROXY`）与
   服务配置 `:CGIEnv` 派生的变量；
3. 若路由挂载了声明，`CGIEnvDeclaration#filter` 在序列化前把环境收敛到
   该路由批准的名字（`SCRIPT_FILENAME` 作为启动管线必需键始终保留）；
4. 收敛后的哈希经 `cgi_runner.rb` 写入子进程：runner 先清空自身 `ENV`，
   再只设置该哈希并 `exec` 脚本——因此**子进程实际收到的集合恰好等于
   过滤后的集合**，无法继承服务进程的其余环境。

`CGIEnvDeclaration#reconcile` 把回显脚本实际报告的变量名与声明核对，
形成“声明 → 派生/过滤 → 真实子进程回显 → 对账”的闭环。

## 两条路由的不同批准

| 变量（普通名称） | 来源 | `/routes/ops`（运维诊断） | `/routes/report`（报表） |
| --- | --- | --- | --- |
| `PATH` `LANG` `LC_ALL` `TZ` `TERM` | 服务配置/框架 | 批准 | 批准 |
| `APP_ENV` `SERVICE_NAME` | 服务配置 | 批准 | 批准 |
| `REQUEST_METHOD` `REQUEST_URI` `SCRIPT_NAME` `PATH_INFO` `QUERY_STRING` | 请求派生 | 批准 | 批准 |
| `SERVER_NAME` `SERVER_PORT` `SERVER_PROTOCOL` `REMOTE_ADDR` | 框架派生 | 批准 | 批准 |
| `HTTP_X_REQUEST_ID` | 请求头 | 批准 | 批准 |
| `HOME` `USER` `LOGNAME` | 服务配置（进程环境） | **批准** | **不批准** |
| `HTTP_X_ROLE` | 请求头 `X-Role` | **批准** | **不批准** |

同一个变量在两条路由上得到不同批准；验收向两条路由发送相同形态的请求
（同样的 `X-Role: ops-auditor` 与查询串），差异只来自路由声明。

## 运行验收

在仓库根目录执行（推荐使用仓库自带的 Ruby 环境封装）：

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby examples/cgi_env_convergence/acceptance.rb
```

也可以直接用系统 Ruby（脚本会自动把本仓库 `lib` 加入 `$LOAD_PATH`，
CGI 子进程也显式使用同一套 `lib`）：

```sh
ruby examples/cgi_env_convergence/acceptance.rb
```

验收脚本会：

- 在 `127.0.0.1` 上以线程方式启动真实 WEBrick 服务（端口由 OS 分配），
  发起真实 HTTP 请求并启动真实 CGI 子进程；
- 打印每条路由**子进程实际收到的环境集合**与普通变量回显；
- 用 `reconcile` 按实际启动脚本核对允许项，并严格比对实际集合与声明集合；
- 输出两条路由对 `HOME`/`USER`/`LOGNAME`/`HTTP_X_ROLE` 的批准差异矩阵；
- 读取 WEBrick AccessLog，确认两条原请求行（含查询串）与
  `X-Request-Id` 头仍完整可用于服务日志；
- 全部通过时退出码为 `0`，否则为 `1`；结构化结果写入
  `$TMPDIR/cgi-env-convergence/acceptance-result.json`，访问日志写入
  同目录 `access.log`。

若运行环境禁止本地端口绑定（例如受限沙箱，`bind(2)` 返回 EPERM），
验收会自动切换到**离线直驱模式**：不监听 TCP，但仍直接经过
`CGIHandler#do_GET → cgi_runner.rb → echo_env.cgi` 的真实子进程边界，
并用 `WEBrick::AccessLog` 按原请求生成同一格式的日志行，核对与报告内容
不变。库级回归也可单独运行（同样不依赖端口）：

```sh
ruby -Ilib test/webrick/test_cgi_env_declaration.rb
```

> 说明：macOS 会在 Ruby/Python 等进程启动时于 WEBrick 边界之外注入
> `__CF_USER_TEXT_ENCODING`（即使清空环境变量）。回显脚本仍如实报告该
> 变量；验收把这类平台注入项单列，收敛核对针对 WEBrick 从请求与服务
> 配置派生并交给 CGI runner 的环境集合。

## 手工体验服务

```sh
ruby examples/cgi_env_convergence/server.rb          # 默认 127.0.0.1:18081
# 另一个终端：
curl -s -H 'X-Request-Id: demo-ops' -H 'X-Role: ops-auditor' \
  'http://127.0.0.1:18081/routes/ops?scan=ordinary-names&from=manual' | ruby -mjson\
  -e 'j=JSON.parse(STDIN.read); puts j["env_names"]'
curl -s -H 'X-Request-Id: demo-report' \
  'http://127.0.0.1:18081/routes/report?scan=ordinary-names&from=manual'
```

服务的访问日志同时输出到标准输出与
`$TMPDIR/cgi-env-convergence/access.log`。

## 在自己的路由上使用声明

```ruby
declaration = WEBrick::HTTPServlet::CGIEnvDeclaration.new(
  purpose: "billing-export",
  allow: %w[PATH LANG APP_ENV REQUEST_METHOD QUERY_STRING HTTP_X_REQUEST_ID]
)
server.mount("/cgi/billing", WEBrick::HTTPServlet::CGIHandler,
             "/srv/scripts/billing_echo.cgi", declaration)

# 也可以直接传名字数组或 Hash：
server.mount("/cgi/health", WEBrick::HTTPServlet::CGIHandler,
             "/srv/scripts/health.cgi", %w[PATH REQUEST_METHOD])
```

不传第三个参数（或传 `nil`）时行为与历史版本完全一致：派生环境全量
传给 CGI 脚本。
