# frozen_string_literal: true

# Source classification for every security-relevant field in the comparison.
# Classes:
#   request-line        : value parsed from the HTTP request line by the server
#   request-header      : value parsed from an HTTP request header
#   upstream-cgi-var    : CGI environment variable supplied by the upstream gateway
#   adapter-derived     : computed by the rackup adapter from upstream values
#   adapter-default     : default/literal back-filled by the rackup adapter
#   webrick-metavar     : WEBrick meta_vars produced from parsed request/config
#   rack-derived        : recomputed by Rack::Request from the Rack env
#   unverifiable        : deployment fact that cannot be proven from local replay

module ForensicsProvenance
  MATRIX = [
    {
      field: 'REQUEST_METHOD',
      key: 'REQUEST_METHOD',
      a_class: 'request-line + upstream-cgi-var',
      a_basis: 'CGI 网关把请求行方法写入 ENV[REQUEST_METHOD]；Rackup::Handler::CGI 直接 ENV.to_hash（lib/rackup/handler/cgi.rb:17）。夹具 fixtures/cgi_mount.json。',
      b_class: 'request-line + webrick-metavar',
      b_basis: 'WEBrick 解析请求行 OPTIONS * 得 @request_method；meta_vars["REQUEST_METHOD"]（vendor/webrick-1.9.1/webrick/httprequest.rb:432）；适配器原样保留（lib/rackup/handler/webrick.rb:104）。'
    },
    {
      field: 'SCRIPT_NAME',
      key: 'SCRIPT_NAME',
      a_class: 'upstream-cgi-var（挂载前缀）',
      a_basis: '上游网关按脚本别名/挂载点设置 SCRIPT_NAME=/ops；CGI 适配器仅把恰好为 "/" 的值改写为 ""（lib/rackup/handler/cgi.rb:20），/ops 原样到达 App。',
      b_class: 'webrick-metavar（星号下为 nil，随后被删除）',
      b_basis: '星号请求在 parse 中提前返回，不进入 URI 解析，@script_name 保持 nil（vendor .../httprequest.rb:213-228, 344）；meta_vars 产出 SCRIPT_NAME=nil（Ruby 4 下 nil.dup 返回 nil），适配器 delete_if 删除 nil（lib/rackup/handler/webrick.rb:105）；星号分支不补 SCRIPT_NAME。'
    },
    {
      field: 'PATH_INFO',
      key: 'PATH_INFO',
      a_class: 'upstream-cgi-var（网关按挂载前缀切分）',
      a_basis: '上游把前缀之后的路径写入 PATH_INFO=/incidents/2026-1205；CGI 适配器不做路径切分。',
      b_class: 'adapter-default（星号字面量 "*"）',
      b_basis: 'Rackup WEBrick 适配器检测 req.unparsed_uri == "*" 后显式 env[PATH_INFO]="*"（lib/rackup/handler/webrick.rb:119-121，提交 8e538be）；WEBrick 自身 meta_vars 给的是空串。'
    },
    {
      field: 'REQUEST_PATH',
      key: 'REQUEST_PATH',
      a_class: 'adapter-default（CGI 适配器兜底为 "/"）',
      a_basis: '标准 CGI 不提供 REQUEST_PATH；夹具未设置，CGI 适配器执行 env[REQUEST_PATH] ||= "/"（lib/rackup/handler/cgi.rb:29）。因此 App 收到的原始 REQUEST_PATH 是适配器补的 "/"，并非挂载路径；路由应使用 Rack::Request#path（=SCRIPT_NAME+PATH_INFO）。',
      b_class: 'adapter-default（星号字面量 "*"）',
      b_basis: '星号分支显式 env[REQUEST_PATH]="*"（lib/rackup/handler/webrick.rb:121）；普通请求分支则为 SCRIPT_NAME+PATH_INFO（webrick.rb:142）。'
    },
    {
      field: 'REQUEST_URI',
      key: 'REQUEST_URI',
      a_class: 'upstream-cgi-var（Apache 风格非标准 CGI 变量）',
      a_basis: '夹具由前置网关提供 REQUEST_URI=/ops/incidents/2026-1205?view=summary（含查询串）；RFC 3875 未定义该变量，属于具体网关行为，部署时需核查。',
      b_class: 'webrick-metavar（星号下为空串）',
      b_basis: 'meta_vars["REQUEST_URI"] = @request_uri.to_s；星号提前返回使 @request_uri=nil，NilClass#to_s 得 ""（vendor httprequest.rb:431；results/webrick_star.json harness_result.meta_vars_raw）。'
    },
    {
      field: 'QUERY_STRING',
      key: 'QUERY_STRING',
      a_class: 'upstream-cgi-var',
      a_basis: '上游提供 view=summary；CGI 适配器仅在缺失时补 ""（lib/rackup/handler/cgi.rb:28）。',
      b_class: 'webrick-metavar + adapter-default',
      b_basis: '星号无查询串，WEBrick meta_vars 给 ""（vendor httprequest.rb:427）；适配器 env[QUERY_STRING] ||= ""（webrick.rb:116）。'
    },
    {
      field: 'SERVER_NAME',
      key: 'SERVER_NAME',
      a_class: 'upstream-cgi-var（网关生成；canonical 或 Host 取决于部署配置）',
      a_basis: 'App 实收 relay.example.test 直接来自夹具 SERVER_NAME（CGI 进程环境）。真实机房中该值由前置服务器按 UseCanonicalName/ServerName 或 Host 头生成，本地无法判定。',
      b_class: 'adapter-default（星号分支从服务器配置回填）★同值异源',
      b_basis: 'WEBrick 1.9.1 对星号请求的 meta_vars["SERVER_NAME"]=nil（@host 未由 URI 解析赋值）；适配器在 nil/空时回填 @server[:ServerName] || @server[:BindAddress] || "localhost"（lib/rackup/handler/webrick.rb:126-129；提交 583c7dc 改为 nil/空判断）。重放配置 ServerName=relay.example.test，故最终与 A 相同，但来源是适配器配置回填而非上游 CGI 变量。'
    },
    {
      field: 'HTTP_HOST',
      key: 'HTTP_HOST',
      a_class: 'request-header -> upstream-cgi-var（HTTP_ 前缀映射）',
      a_basis: '请求 Host: relay.example.test 经 CGI 网关映射为 HTTP_HOST 环境变量；CGI 适配器原样透传 ENV。',
      b_class: 'request-header -> webrick-metavar',
      b_basis: 'WEBrick 将请求头 Host 映射为 HTTP_HOST（vendor httprequest.rb:438-446 的 HTTP_ 映射循环）；注意星号分支回填 SERVER_NAME 用的是服务器配置而非该头。'
    },
    {
      field: 'SERVER_PORT',
      key: 'SERVER_PORT',
      a_class: 'upstream-cgi-var（前置监听端口）',
      a_basis: '夹具 SERVER_PORT=443 代表 CGI 网关监听端口；CGI 适配器原样透传。',
      b_class: 'adapter-default（星号分支从服务器配置回填）',
      b_basis: 'WEBrick 星号 meta_vars["SERVER_PORT"]=@port.to_s，@port=nil 得 ""；适配器在 nil/空时回填 (@server[:Port] || 80).to_s（lib/rackup/handler/webrick.rb:132-135）；重放 Port=18080。'
    },
    {
      field: 'SERVER_PROTOCOL',
      key: 'SERVER_PROTOCOL',
      a_class: 'upstream-cgi-var',
      a_basis: '夹具 SERVER_PROTOCOL=HTTP/1.1 由网关按请求行 HTTP 版本提供。',
      b_class: 'webrick-metavar（服务器配置 HTTPVersion）',
      b_basis: 'meta_vars["SERVER_PROTOCOL"]="HTTP/"+@config[:HTTPVersion]（vendor httprequest.rb:435；config.rb 默认 HTTP/1.1）。'
    },
    {
      field: 'HTTPS',
      key: 'HTTPS',
      a_class: 'upstream-cgi-var（网关 TLS 断言）',
      a_basis: '夹具 HTTPS=on 由前置 TLS 网关写入；离线重放进程内没有任何 TLS 握手，证明该字段只是上游断言。',
      b_class: 'absent（WEBrick 普通解析不产出 HTTPS）',
      b_basis: 'WEBrick 核心 meta_vars 不设置 HTTPS；仅 require webrick/https 且请求持有服务器证书上下文时，补丁 meta_vars 才加 HTTPS=on（vendor/webrick-1.9.1/webrick/https.rb:67-71）。本次星号明文重放无此键。'
    },
    {
      field: 'rack.url_scheme',
      key: 'rack.url_scheme',
      a_class: 'adapter-derived（CGI 适配器真值表）',
      a_basis: 'env["rack.url_scheme"] = ["yes","on","1"].include?(ENV["HTTPS"]) ? "https" : "http"（lib/rackup/handler/cgi.rb:25）；HTTPS=on -> https。',
      b_class: 'adapter-derived（WEBrick 适配器同一真值表）',
      b_basis: 'lib/rackup/handler/webrick.rb:112 对 env[HTTPS] 应用同一真值表；HTTPS 缺失 -> http。',
    },
    {
      field: 'Rack::Request#scheme',
      key: 'rack_derived.scheme',
      a_class: 'rack-derived（Rack 库优先级重算）',
      a_basis: 'Rack 3.2.8 顺序：HTTPS=="on" -> HTTP_X_FORWARDED_SSL=="on" -> Forwarded/X-Forwarded-Proto -> env["rack.url_scheme"]（rack-3.2.8/lib/rack/request.rb:253-263）。场景 A 命中 HTTPS=on。scheme_probe 证明 XFP 单独也可使其返回 https。',
      b_class: 'rack-derived',
      b_basis: '场景 B 无 HTTPS/转发头，回退到适配器写入的 rack.url_scheme=http；webrick_star_xfp 行显示加入 X-Forwarded-Proto: https 后 Rack#scheme 变 https，而 rack.url_scheme 仍为 http。'
    },
    {
      field: 'Rack::Request#path',
      key: 'rack_derived.request_path',
      a_class: 'rack-derived（SCRIPT_NAME + PATH_INFO）',
      a_basis: 'Rack::Request#path = script_name + path_info（rack-3.2.8 request.rb:606-608），两端均 to_s，故 A 得 /ops/incidents/2026-1205，不受适配器 REQUEST_PATH="/" 兜底影响。',
      b_class: 'rack-derived',
      b_basis: 'B 得 "" + "*" = "*"。'
    },
    {
      field: 'rack.input',
      key: 'adapter_runtime.rack_input_class',
      a_class: 'adapter-supplied（$stdin 透传）',
      a_basis: 'CGI 适配器 env[rack.input]=$stdin 并 binmode（lib/rackup/handler/cgi.rb:12,23）；重放中为 Open3 管道/空 stdin 的 IO。',
      b_class: 'adapter-supplied（Fiber 分块读取 req.body）',
      b_basis: 'WEBrick 适配器用 Rackup::Handler::WEBrick::Input 包装 WEBrick 请求体（lib/rackup/handler/webrick.rb:72-101,110）。'
    },
    {
      field: 'rack.hijack?',
      key: 'rack.hijack?',
      a_class: 'not-set-by-adapter',
      a_basis: 'CGI 适配器不设置 rack.hijack?；App 实收为 absent。',
      b_class: 'adapter-default（固定 true）',
      b_basis: 'WEBrick 适配器 env[Rack::RACK_IS_HIJACK]=true（lib/rackup/handler/webrick.rb:113；常量值 "rack.hijack?"），支持升级/hijack（测试含 101 升级用例）。'
    },
    {
      field: 'REMOTE_ADDR',
      key: 'REMOTE_ADDR',
      a_class: 'upstream-cgi-var（网关看到的对端）',
      a_basis: '夹具 REMOTE_ADDR=203.0.113.10（RFC 5737 文档地址）代表网关侧 TCP 对端；真实值与是否为代理地址需部署核查。',
      b_class: 'webrick-metavar（无 socket 重放中为 nil 被删除）',
      b_basis: 'meta_vars["REMOTE_ADDR"]=@peeraddr[3]；StringIO 无 peeraddr -> @peeraddr=[] -> nil（vendor httprequest.rb:429；parse 顶部 196-201）。真实 TCP 运行时为连接对端地址（webrick_live.rb 可补证）。'
    }
  ].freeze
end
