#!/usr/bin/env ruby
# frozen_string_literal: true

# diagnostics/db_attribution_diagnostic.rb
#
# Redis Client 逻辑库号（db）归因 —— 可离线复跑的端到端诊断。
#
# 要回答的问题（排障记录中常把逻辑库号一律归因于连接 URL）：
#   1. 声明地址：调用方到底声明了什么（URL / 显式 host:port / Sentinel 列表 / 占位 URL）；
#   2. 实际拨号地址：库的连接层真正传给 Socket.tcp / UNIXSocket 的目标（驱动内插桩记录），
#      并由本地套接字替身的 accept 记录独立交叉确认；
#   3. 交给 Redis 的 SELECT：替身从线路上解析到的初始化命令（HELLO / SELECT / ROLE ...）；
#   4. 各自可确认的来源：配置合并轨迹（URLConfig 解析 + 显式 kwarg 优先级 + Sentinel 合并）、
#      驱动拨号事件、服务端 accept / wire 事件，全部带全局序号写入报告。
#
# 三个必跑场景（真实经过 RedisClient 的配置合并与连接初始化）：
#   S1 普通连接：URL 路径携带 /2，拨号地址与 URL 一致，线路出现 SELECT 2；
#   S2 显式覆盖：同一替身地址、同一 URL(/2)，但调用方显式 db: 7，合并后 SELECT 7
#      —— 制造“地址相同但库号不同”；
#   S3 Sentinel 重连：Sentinel 先返回合成主端点 A（URL 仅贡献 db=5，URL 主机是不拨号的
#      占位名），触发故障后 Sentinel 改返回合成端点 B，客户端经 reset/重新发现后重连，
#      A、B 两条连接都发送 SELECT 5 —— 制造“端点变化但库号未变”。
#
# 传输：
#   run        使用真实 TCPServer 本地环回替身（需要沙箱允许 bind；常规机器即可）。
#   rehearsal  强制 Socket.pair 传输彩排：配置合并、真实 RubyConnection 初始化、RESP3 编解码、
#               prelude、Sentinel 重新发现与重试逻辑全部走真实库代码，仅 L4 套接字换成
#              socketpair（本沙箱禁止 bind/listen 时用于离线验证，报告如实标注）。
#   trace      只跑真实配置合并与 expected prelude，不建任何连接。
#   selftest   RESP 编解码 / 回复可被库解析 / 脱敏 / 合并断言自检。
#   auto(默认) 先尝试 run；若 bind 被环境拒绝，则自动降级为 rehearsal 并把报告写到标准报告名，
#              报告内 transport 字段如实说明。
#
# 安全：示例不使用任何认证凭据；脚本不读取连接对象的 password 等机密字段；
#       所有进入报告的命令参数经过脱敏（AUTH / HELLO AUTH 的密码位置替换为 <redacted-secret>）。
#
# 用法（仓库根目录）：
#   ruby diagnostics/db_attribution_diagnostic.rb
#   ruby diagnostics/db_attribution_diagnostic.rb run
#   sh .feedback/ruby-env.sh ruby diagnostics/db_attribution_diagnostic.rb run

require "json"
require "socket"
require "time"
require "fileutils"
require "thread"

LIB_DIR = File.expand_path("../lib", __dir__)
$LOAD_PATH.unshift(LIB_DIR) unless $LOAD_PATH.include?(LIB_DIR)
require "redis_client"

OUT_DIR = ENV["DIAG_OUT_DIR"] || File.expand_path("out", __dir__)
DIAG_TIMEOUT = (ENV["DIAG_TIMEOUT"] || "2").to_f

# 合成拓扑使用的逻辑端口。TCP 模式下替身实际 bind 到端口 0，报告会记录真实端口；
# rehearsal(Socket.pair) 模式下这些端口只作为配置目标与路由键，不会发生内核拨号。
LOGICAL_PORTS = {
  "plain-node" => 16_379,
  "sentinel" => 26_379,
  "master-a" => 16_381,
  "master-b" => 16_382,
}.freeze
MONITOR_NAME = "diag-master"
DECLARED_MASTER_URL = "redis://diag-declared-master.invalid:6379/5"

module DiagRedact
  module_function

  # 只对“将要进报告”的命令做脱敏；替身分发逻辑始终使用原始命令。
  def command(cmd)
    arr = Array(cmd).map { |element| element.is_a?(Symbol) ? element.to_s : element.to_s }
    return arr if arr.empty?

    head = arr[0].to_s.upcase
    if head == "AUTH" && arr.length >= 2
      arr[-1] = "<redacted-secret>"
    elsif head == "HELLO"
      auth_index = arr.index { |part| part.to_s.upcase == "AUTH" }
      if auth_index && arr[auth_index + 2]
        arr[auth_index + 2] = "<redacted-secret>"
      end
    end
    arr
  end

  def url(url)
    url.to_s.sub(%r{\A([a-z][a-z0-9+.-]*://)(?:[^/@:\s]+)(?::[^@\s]*)?@}i,
                '\\1<redacted-credentials>@')
  end

  def json_safe(value)
    case value
    when Hash
      value.each_with_object({}) { |(key, val), hash| hash[key.to_s] = json_safe(val) }
    when Array
      value.map { |item| json_safe(item) }
    when Symbol
      value.to_s
    when nil, String, Integer, Float, TrueClass, FalseClass
      value
    else
      value.to_s
    end
  end
end

class Recorder
  def initialize
    @mutex = Mutex.new
    @events = []
    @seq = 0
    @start_mono = Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_millisecond)
  end

  def record(kind, **fields)
    @mutex.synchronize do
      @seq += 1
      event = {}
      fields.each do |key, value|
        event[key] = value
      end
      # 元数据最后写入，避免业务字段（例如端点类别）覆盖事件类型。
      event[:seq] = @seq
      event[:t_ms] = (Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_millisecond) - @start_mono).round(2)
      event[:kind] = kind.to_s
      @events << event
      event
    end
  end

  def events
    @mutex.synchronize { @events.dup }
  end

  def count(kind = nil)
    events.count { |event| kind.nil? || event[:kind] == kind.to_s }
  end
end

# 极小 RESP 解码器：替身只需要解析客户端发来的命令数组（redis-client 一律用
# *n + $len bulk string 编码命令参数，整数也走 bulk）。
class RespStream
  CRLF = "\r\n".b

  def initialize(io)
    @io = io
    @buf = "".b
    @pos = 0
  end

  def next_command
    type = read_byte
    return nil if type.nil?

    if type == 42 # '*' array
      count = read_line.to_i
      count.times.map { read_bulk }
    else
      # 防御性：非数组命令不应出现；读到什么就尽量返回。
      [read_value(type)]
    end
  end

  private

  def read_byte
    if @pos >= @buf.bytesize
      @buf.clear
      @pos = 0
      @buf << @io.readpartial(4096)
    end
    byte = @buf.getbyte(@pos)
    @pos += 1
    byte
  rescue EOFError, Errno::ECONNRESET, IOError
    nil
  end

  def read_line
    line = String.new(encoding: Encoding::BINARY)
    loop do
      byte = read_byte or raise EOFError
      if byte == 13 # '\r'
        read_byte # 吃掉 '\n'
        break
      end
      line << byte.chr(Encoding::BINARY)
    end
    line
  end

  def read_exact(length)
    output = String.new(encoding: Encoding::BINARY)
    while output.bytesize < length
      if @pos < @buf.bytesize
        take = [length - output.bytesize, @buf.bytesize - @pos].min
        output << @buf.byteslice(@pos, take)
        @pos += take
      else
        @buf.clear
        @pos = 0
        @buf << @io.readpartial(4096)
      end
    end
    output
  end

  def read_bulk
    type = read_byte or raise EOFError
    raise "expected RESP bulk '$', got #{type.inspect}" unless type == 36
    length = read_line.to_i
    return nil if length.negative?

    data = read_exact(length)
    read_byte # '\r'
    read_byte # '\n'
    data
  end

  def read_value(type)
    case type
    when 43 then read_line # '+' simple string
    when 36 then read_bulk  # '$' bulk
    when 58 then read_line.to_i # ':' integer
    when 42 then read_line.to_i.times.map { read_bulk } # '*' array
    else read_line
    end
  end
end

# 替身回复编码器（RESP2 兼容形态，库的 RESP3.load 同样可解析）。
module RespReply
  module_function

  def simple(value)
    "+#{value}\r\n".b
  end

  def error(message)
    "-ERR #{message}\r\n".b
  end

  def bulk(value)
    payload = value.to_s.b
    "$#{payload.bytesize}\r\n#{payload}\r\n".b
  end

  def array(parts)
    encoded = ["*#{parts.size}\r\n".b]
    parts.each { |part| encoded << (part.is_a?(String) ? part.b : array(part)) }
    encoded.join
  end

  def simple_array(values)
    array(values.map { |value| simple(value) })
  end

  def bulk_array(values)
    array(values.map { |value| bulk(value) })
  end
end

class LocalBindUnavailable < StandardError; end

# 统一把 Addrinfo（local_address）或 Socket#peeraddr 返回的
# ["AF_INET", port, host] 数组归一化为 [host, port]。
module DiagAddr
  module_function

  def pair(address)
    return nil if address.nil?

    if address.respond_to?(:ip_address) && address.respond_to?(:ip_port)
      [address.ip_address, address.ip_port]
    elsif address.is_a?(Array)
      _family, port, host = address
      [host, port]
    else
      address.to_s
    end
  rescue StandardError
    nil
  end
end

class ConnectionContext
  attr_accessor :conn_id, :current_db, :close_reason

  def initialize(conn_id)
    @conn_id = conn_id
    @current_db = nil
    @close_reason = nil
  end
end

# 本地套接字替身：一个逻辑端点（普通 Redis 节点 / Sentinel / 主 A / 主 B）。
# TCP 模式监听 127.0.0.1 随机端口；pair 模式不监听，由 DiagnosticConnection 的
# pair_router 为每条新连接索取一对 Socket.pair 的服务端末端。
class DoubleEndpoint
  attr_reader :id, :kind, :host, :port, :recorder, :kill_on_diag
  attr_accessor :responder

  def initialize(id:, kind:, recorder:, responder:, logical_port:, kill_on_diag: false)
    @id = id
    @kind = kind
    @recorder = recorder
    @responder = responder
    @logical_port = logical_port
    @host = "127.0.0.1"
    @port = logical_port
    @kill_on_diag = kill_on_diag
    @mutex = Mutex.new
    @server_ios = []
    @conn_seq = 0
    @threads = []
    @closing = false
    @server = nil
  end

  def start_tcp
    @server = TCPServer.new(@host, 0)
    @host = @server.local_address.ip_address
    @port = @server.local_address.ip_port
    @recorder.record(:endpoint_listen, endpoint: @id, endpoint_kind: @kind, transport: :tcp,
                     host: @host, port: @port, source: "TCPServer#local_address")
    accept_thread = Thread.new { accept_loop }
    @threads << accept_thread
    self
  rescue Errno::EPERM, Errno::EACCES, Errno::ENETDOWN => error
    raise LocalBindUnavailable, "#{@id} 无法 bind 本地端口: #{error.class}: #{error.message}"
  end

  # pair 彩排：返回交给客户端驱动的一端，服务端末端交给同一个连接处理循环。
  def serve_pair_client
    client_io, server_io = Socket.pair(:UNIX, :STREAM, 0)
    conn_id = next_conn_id
    track_io(server_io)
    thread = Thread.new do
      handle_connection(server_io, conn_id, transport: :socketpair,
                        local_addr: nil, peer_addr: nil)
    end
    @threads << thread
    client_io
  end

  def stop
    @closing = true
    begin
      @server&.close
    rescue IOError
      nil
    end
    @mutex.synchronize { @server_ios.dup }.each do |io|
      begin
        io.close unless io.closed?
      rescue IOError, Errno::EBADF
        nil
      end
    end
    @threads.each { |thread| thread.join(1) }
  end

  private

  def next_conn_id
    @mutex.synchronize { @conn_seq += 1 }
  end

  def track_io(io)
    @mutex.synchronize { @server_ios << io }
  end

  def accept_loop
    until @closing
      begin
        io = @server.accept
      rescue IOError, Errno::EBADF
        break
      end
      conn_id = next_conn_id
      local_addr = tcp_addr(io.local_address)
      peer_addr = tcp_addr(io.peeraddr)
      track_io(io)
      thread = Thread.new do
        handle_connection(io, conn_id, transport: :tcp,
                          local_addr: local_addr, peer_addr: peer_addr)
      end
      @threads << thread
    end
  end

  def tcp_addr(address)
    DiagAddr.pair(address)
  end

  def handle_connection(io, conn_id, transport:, local_addr:, peer_addr:)
    @recorder.record(:accept, endpoint: @id, endpoint_kind: @kind, conn: conn_id,
                     transport: transport, local_addr: local_addr, peer_addr: peer_addr,
                     source: "accepted socket local/peer address")
    context = ConnectionContext.new(conn_id)
    stream = RespStream.new(io)

    loop do
      command = stream.next_command
      break if command.nil?

      @recorder.record(:wire_command, endpoint: @id, endpoint_kind: @kind, conn: conn_id,
                       transport: transport, command: DiagRedact.command(command),
                       source: "RESP bytes parsed by socket double")

      begin
        reply = @responder.call(command, context)
      rescue StandardError => error
        @recorder.record(:double_error, endpoint: @id, conn: conn_id,
                         error: "#{error.class}: #{error.message}")
        reply = RespReply.error("double internal error")
      end

      if reply == :close
        @recorder.record(:server_close, endpoint: @id, conn: conn_id,
                         reason: context.close_reason || "responder requested close")
        break
      end

      io.write(reply) unless reply.nil?
    end
  rescue EOFError, IOError, Errno::EPIPE, SystemCallError => error
    @recorder.record(:connection_eof, endpoint: @id, conn: conn_id,
                     error: "#{error.class}: #{error.message}") unless @closing
  ensure
    begin
      io.close unless io.closed?
    rescue IOError, Errno::EBADF
      nil
    end
    @recorder.record(:connection_closed, endpoint: @id, conn: conn_id)
  end
end

# 真实 RedisClient::RubyConnection 的薄插桩子类：
# - TCP 模式：先记录配置层拨号目标，再调用 super（真实 Socket.tcp + setsockopt +
#   BufferedIO + 真实 prelude 收发都在库代码里），连上后再记录套接字观察到的对端地址；
# - pair 模式：用 Socket.pair 末端替换 TCP 套接字，但仍走 RubyConnection 的
#   BufferedIO / RESP3 读写与上层 RedisClient#connect 初始化流程。
# 不读取、不记录任何连接对象的机密字段；只触碰 host/port/db/server_key 与套接字地址。
class DiagnosticConnection < RedisClient::RubyConnection
  class << self
    attr_accessor :dial_observer
    attr_accessor :pair_router
  end

  def connect
    @server_key = @config.server_key
    observer = self.class.dial_observer

    if (router = self.class.pair_router)
      socket = router.call(@config)
      observer&.call(
        kind: :dial,
        transport: :socketpair,
        config_class: @config.class.name,
        sentinel_config: @config.sentinel?,
        target_host: safe_host,
        target_port: safe_port,
        target_path: @config.path,
        config_db: @config.db,
        server_key: @config.server_key,
        source: "DiagnosticConnection#connect config target (pair transport)",
      )
      @io = RedisClient::RubyConnection::BufferedIO.new(
        socket, read_timeout: @read_timeout, write_timeout: @write_timeout
      )
      return
    end

    observer&.call(
      kind: :dial_decision,
      transport: :tcp,
      config_class: @config.class.name,
      sentinel_config: @config.sentinel?,
      target_host: safe_host,
      target_port: safe_port,
      target_path: @config.path,
      config_db: @config.db,
      server_key: @config.server_key,
      source: "DiagnosticConnection#connect -> Socket.tcp arguments",
    )

    super

    # RubyConnection#connect 把原始套接字包进 BufferedIO（其内部 @io 才是 TCPSocket）。
    raw_socket = @io.instance_variable_get(:@io)
    observer&.call(
      kind: :dial_established,
      transport: :tcp,
      config_class: @config.class.name,
      target_host: safe_host,
      target_port: safe_port,
      config_db: @config.db,
      client_local_addr: socket_addr(raw_socket.local_address),
      client_peer_addr: socket_addr(raw_socket.peeraddr),
      source: "connected socket observed addresses",
    )
  rescue SystemCallError => error
    observer&.call(kind: :dial_failed, transport: :tcp,
                   target_host: safe_host, target_port: safe_port,
                   error: "#{error.class}: #{error.message}")
    raise
  end

  private

  def safe_host
    @config.host
  rescue StandardError
    nil
  end

  def safe_port
    @config.port
  rescue StandardError
    nil
  end

  def socket_addr(address)
    DiagAddr.pair(address)
  end
end

class SentinelState
  attr_accessor :monitor_name, :master_host, :master_port, :generation

  def initialize(monitor_name:, master_host:, master_port:)
    @monitor_name = monitor_name
    @master_host = master_host
    @master_port = master_port
    @generation = 1
  end

  def switch_master!(host, port)
    @master_host = host
    @master_port = port
    @generation += 1
  end
end

def redis_responder(endpoint)
  ->(command, context) do
    head = command[0].to_s.upcase
    case head
    when "HELLO"
      RespReply.simple("OK") # 接受 HELLO 3 协商；客户端不校验 HELLO 内容
    when "CLIENT"
      RespReply.simple("OK") # CLIENT SETINFO / SETNAME
    when "SELECT"
      context.current_db = command[1].to_s
      RespReply.simple("OK")
    when "ROLE"
      RespReply.simple_array(["master"]) # SentinelConfig#check_role! 取 results.last.first
    when "PING"
      RespReply.simple("PONG")
    when "DIAG"
      if endpoint.kill_on_diag && command[1].to_s.upcase == "FAILOVER"
        context.close_reason = "合成故障：#{endpoint.id} 在收到 DIAG FAILOVER 后直接关闭连接（无回复）"
        endpoint.recorder.record(:failover_trigger, endpoint: endpoint.id, conn: context.conn_id)
        :close
      else
        RespReply.simple("OK")
      end
    else
      RespReply.simple("OK")
    end
  end
end

def sentinel_responder(state, recorder)
  ->(command, context) do
    head = command[0].to_s.upcase
    case head
    when "HELLO", "CLIENT"
      RespReply.simple("OK")
    when "SENTINEL"
      subcommand = command[1].to_s.upcase
      case subcommand
      when "GET-MASTER-ADDR-BY-NAME"
        monitor = command[2].to_s
        recorder.record(:sentinel_discovery, endpoint: "sentinel", conn: context.conn_id,
                        monitor_name: monitor, answer_host: state.master_host,
                        answer_port: state.master_port, generation: state.generation,
                        source: "SENTINEL get-master-addr-by-name wire reply")
        RespReply.bulk_array([state.master_host, state.master_port.to_s])
      when "SENTINELS"
        RespReply.array([]) # 不补充额外 Sentinel，refresh_sentinels 得到空列表
      else
        RespReply.simple("OK")
      end
    else
      RespReply.simple("OK")
    end
  end
end

# 镜像 RedisClient#connect 中 prelude 的组装（connection_prelude + SETNAME + sentinel ROLE），
# 用于 trace 模式与报告中“库本应发出的初始化命令”的静态核对。
def expected_init_commands(config, id: nil)
  prelude = config.connection_prelude.dup
  prelude << ["CLIENT", "SETNAME", id] if id
  prelude << ["ROLE"] if config.sentinel?
  prelude.map { |command| DiagRedact.command(command) }
end

def plain_merge_trace(url, explicit_db, config)
  url_config = RedisClient::URLConfig.new(url)
  db_source = if !explicit_db.nil?
                "caller_explicit_db_kwarg_wins"
              elsif url_config.db
                "url_db_path_or_query"
              else
                "default_db_0"
              end
  {
    trace_kind: "plain_config_merge",
    declared_inputs: {
      call: "RedisClient.config(url: ..., db: ...)",
      url: DiagRedact.url(url),
      explicit_db: explicit_db,
    },
    url_config_sources: {
      scheme: url_config.uri.scheme,
      ssl: url_config.ssl?,
      host: url_config.host,
      port: url_config.port,
      uri_path: url_config.uri.path,
      uri_query: url_config.uri.query,
      url_db: url_config.db,
      db_from: url_config.db ? (url_config.uri.path && !url_config.uri.path.delete_prefix("/").empty? ? "url_path_segment" : "url_query_db") : nil,
      username_present: !url_config.username.nil?,
      password_present: !url_config.password.nil?,
    },
    merge_decisions: [
      "Config#initialize 收到 url 后构造 URLConfig；关键字 db 默认 nil，执行 db ||= url_config.db",
      "调用方显式传入 db（非 nil）时，URL 解析出的 db 不会覆盖它",
      "Common#initialize 执行 @db = Integer(db || 0)；仅当 @db != 0 时 connection_prelude 追加 SELECT",
    ],
    merged_config: {
      db: config.db,
      host: config.host,
      port: config.port,
      server_key: config.server_key,
      server_url: config.server_url,
      protocol: config.protocol,
      sentinel: config.sentinel?,
    },
    db_decision_source: db_source,
    expected_init_commands: expected_init_commands(config),
  }
end

def sentinel_merge_trace(sentinel_url, declared_master_url, sentinel_config)
  url_config = RedisClient::URLConfig.new(declared_master_url)
  sentinel_url_config = RedisClient::URLConfig.new(sentinel_url)
  control_configs = sentinel_config.sentinels.map do |control|
    {
      url: DiagRedact.url(sentinel_url),
      host: control.host,
      port: control.port,
      db: control.db,
      server_key: control.server_key,
      prelude: expected_init_commands(control),
      note: "Sentinel 控制连接：SentinelConfig 用 @extra_config(db: nil) 覆盖合并后的 db，归一化为 0，不发送 SELECT",
    }
  end
  {
    trace_kind: "sentinel_config_merge",
    declared_inputs: {
      call: "RedisClient.sentinel(sentinels: [...], name: ..., url: ...)",
      sentinels: [DiagRedact.url(sentinel_url)],
      monitor_name: MONITOR_NAME,
      url: DiagRedact.url(declared_master_url),
      explicit_db: nil,
    },
    url_config_sources: {
      scheme: url_config.uri.scheme,
      host: url_config.host,
      port: url_config.port,
      uri_path: url_config.uri.path,
      url_db: url_config.db,
      ssl: url_config.ssl?,
      note: "SentinelConfig 只从 url 提取 username/password/db/ssl；url 的 host/port 不参与主节点拨号（name 已显式给出）",
    },
    sentinel_endpoint_url: {
      host: sentinel_url_config.host,
      port: sentinel_url_config.port,
    },
    merge_decisions: [
      "SentinelConfig#initialize: client_config = {url 派生的 username/password/db/ssl}.compact.merge(调用方 kwargs)，显式 db 优先",
      "本场景未传显式 db，合并结果 db = URL 路径段 5，并写入 @client_config",
      "super(**client_config) 使 SentinelConfig 自身 @db = 5；RedisClient#connect 用该 config 生成 HELLO/SELECT 5/ROLE",
      "每个 Sentinel 控制连接由 Config.new(**@sentinel_client_config, **@extra_config, url: sentinel) 构造，@extra_config 的 db: nil 覆盖 db=5 → 控制连接 db=0、无 SELECT",
      "resolve_master 用 SENTINEL get-master-addr-by-name 的回复构造 Config.new(host:, port:, **@client_config)，其 db 同为 5；实际拨号目标取该发现结果，而非声明 URL 的主机",
      "重连时 SentinelConfig#retry_connecting? 先 reset 清空 memoized 解析结果，再重新发现地址",
    ],
    merged_sentinel_config: {
      db: sentinel_config.db,
      name: sentinel_config.name,
      sentinel: sentinel_config.sentinel?,
      expected_init_commands_for_master_client: expected_init_commands(sentinel_config),
    },
    sentinel_control_connections: control_configs,
    db_decision_source: "url_path_segment_db_carried_through_sentinel_merge",
  }
end

class DiagnosticHarness
  def initialize(transport:, report_basename:, out_dir: OUT_DIR, timeout: DIAG_TIMEOUT)
    @transport = transport # :tcp or :pair
    @report_basename = report_basename
    @out_dir = out_dir
    @timeout = timeout
    @recorder = Recorder.new
    @endpoints = {}
    @clients = []
    @checks = []
    @scenarios = []
    @current_scenario = nil
    @pair_route = {}
    @sentinel_state = nil
    install_driver_hooks!
  end

  attr_reader :recorder, :checks, :scenarios

  def run
    FileUtils.mkdir_p(@out_dir)
    start_topology!
    run_s1_plain
    run_s2_explicit_override
    run_s3_sentinel_failover
    verify_evidence!
    report = build_report
    write_report_files!(report)
    report
  ensure
    shutdown_clients!
    stop_endpoints!
    reset_driver_hooks!
  end

  private

  def install_driver_hooks!
    DiagnosticConnection.dial_observer = lambda do |**event|
      kind = event.delete(:kind) || :dial
      @recorder.record(kind, scenario: @current_scenario, **event)
    end
  end

  def reset_driver_hooks!
    DiagnosticConnection.dial_observer = nil
    DiagnosticConnection.pair_router = nil
  end

  def start_topology!
    @sentinel_state = SentinelState.new(
      monitor_name: MONITOR_NAME,
      master_host: "127.0.0.1",
      master_port: LOGICAL_PORTS["master-a"]
    )

    specs = [
      { id: "plain-node", kind: :redis, logical_port: LOGICAL_PORTS["plain-node"], kill_on_diag: false },
      { id: "sentinel", kind: :sentinel, logical_port: LOGICAL_PORTS["sentinel"], kill_on_diag: false },
      { id: "master-a", kind: :redis, logical_port: LOGICAL_PORTS["master-a"], kill_on_diag: true },
      { id: "master-b", kind: :redis, logical_port: LOGICAL_PORTS["master-b"], kill_on_diag: false },
    ]

    specs.each do |spec|
      endpoint = DoubleEndpoint.new(
        id: spec[:id], kind: spec[:kind], recorder: @recorder, responder: nil,
        logical_port: spec[:logical_port], kill_on_diag: spec[:kill_on_diag]
      )
      endpoint.responder = if spec[:kind] == :sentinel
                             sentinel_responder(@sentinel_state, @recorder)
                           else
                             redis_responder(endpoint)
                           end
      @endpoints[spec[:id]] = endpoint
      endpoint.start_tcp if @transport == :tcp
    end

    if @transport == :tcp
      @sentinel_state.master_port = @endpoints["master-a"].port
    else
      DiagnosticConnection.pair_router = lambda do |config|
        key = [config.host, config.port]
        endpoint = @pair_route[key]
        raise "pair router: 没有合成端点匹配拨号目标 #{key.inspect} (#{config.class})" unless endpoint

        endpoint.serve_pair_client
      end
      @endpoints.each_value { |endpoint| @pair_route[[endpoint.host, endpoint.port]] = endpoint }
    end

    @recorder.record(:topology, transport: @transport,
                     endpoints: @endpoints.values.map do |endpoint|
                       { id: endpoint.id, kind: endpoint.kind, host: endpoint.host, port: endpoint.port }
                     end)
  end

  def mark_boundary(phase)
    @recorder.record(:scenario_boundary, scenario: @current_scenario, phase: phase)
  end

  def run_s1_plain
    @current_scenario = "S1_plain"
    mark_boundary(:start)
    node = @endpoints["plain-node"]
    url = "redis://#{node.host}:#{node.port}/2"
    config = RedisClient.config(url: url, driver: DiagnosticConnection, timeout: @timeout)
    merge = plain_merge_trace(url, nil, config)
    @recorder.record(:config_decision, scenario: @current_scenario, merge: merge)

    client = config.new_client
    @clients << client
    ping = client.call("PING")

    @scenarios << {
      id: "S1_plain",
      title: "普通连接：URL 路径段 /2 决定 SELECT 2",
      declared_url: DiagRedact.url(url),
      merge: merge,
      outcomes: { ping: ping },
    }
    mark_boundary(:end)
  end

  def run_s2_explicit_override
    @current_scenario = "S2_explicit_override"
    mark_boundary(:start)
    node = @endpoints["plain-node"]
    url = "redis://#{node.host}:#{node.port}/2" # 与 S1 完全相同的声明地址
    config = RedisClient.config(url: url, db: 7, driver: DiagnosticConnection, timeout: @timeout)
    merge = plain_merge_trace(url, 7, config)
    @recorder.record(:config_decision, scenario: @current_scenario, merge: merge)

    client = config.new_client
    @clients << client
    ping = client.call("PING")

    @scenarios << {
      id: "S2_explicit_override",
      title: "显式 db: 7 覆盖 URL /2：同地址、SELECT 7",
      declared_url: DiagRedact.url(url),
      explicit_db: 7,
      merge: merge,
      outcomes: { ping: ping },
    }
    mark_boundary(:end)
  end

  def run_s3_sentinel_failover
    @current_scenario = "S3_sentinel_failover"
    mark_boundary(:start)
    sentinel_ep = @endpoints["sentinel"]
    node_a = @endpoints["master-a"]
    node_b = @endpoints["master-b"]

    sentinel_url = "redis://#{sentinel_ep.host}:#{sentinel_ep.port}"
    sentinel_config = RedisClient.sentinel(
      sentinels: [sentinel_url],
      name: MONITOR_NAME,
      url: DECLARED_MASTER_URL,
      driver: DiagnosticConnection,
      timeout: @timeout
    )
    merge = sentinel_merge_trace(sentinel_url, DECLARED_MASTER_URL, sentinel_config)
    @recorder.record(:config_decision, scenario: @current_scenario, merge: merge)

    client = sentinel_config.new_client
    @clients << client

    ping_on_a = client.call("PING") # 首次发现 -> master-a，prelude HELLO/SELECT 5/ROLE

    @sentinel_state.switch_master!(node_b.host, node_b.port)
    @recorder.record(:topology_switch, scenario: @current_scenario,
                     answer: { host: node_b.host, port: node_b.port },
                     generation: @sentinel_state.generation,
                     reason: "Sentinel 改用另一个合成端点 master-b")

    trigger_reply = client.call("DIAG", "FAILOVER") # A 主动断连 -> 库重试 -> 重新发现 B -> 重放该命令
    ping_on_b = client.call("PING")
    client_db = client.db

    @scenarios << {
      id: "S3_sentinel_failover",
      title: "Sentinel 重新发现并切换合成端点 A -> B：端点变化、SELECT 5 不变",
      sentinel_url: DiagRedact.url(sentinel_url),
      declared_master_url: DECLARED_MASTER_URL,
      merge: merge,
      outcomes: {
        ping_on_master_a: ping_on_a,
        failover_trigger_reply_after_reconnect: trigger_reply,
        ping_on_master_b: ping_on_b,
        client_db: client_db,
      },
    }
    mark_boundary(:end)
  end

  def shutdown_clients!
    @clients.each do |client|
      client.close
    rescue StandardError
      nil
    end
    @clients.clear
    sleep 0.05 # 给替身 handler 线程一点时间读到 EOF 并记录 connection_closed
  end

  def stop_endpoints!
    @endpoints.each_value { |endpoint| endpoint.stop }
  end

  # ---------- 证据核对 / 断言 ----------

  def check(id, scenario, name, expected, actual, passed)
    @checks << { id: id, scenario: scenario, name: name,
                 expected: expected, actual: actual, passed: !!passed }
    passed
  end

  def all_events
    @recorder.events
  end

  def wire_groups(endpoint_id)
    groups = {}
    all_events.each do |event|
      next unless event[:kind] == "wire_command" && event[:endpoint] == endpoint_id

      group = groups[event[:conn]] ||= { conn: event[:conn], commands: [], seqs: [], transport: event[:transport] }
      group[:commands] << event[:command]
      group[:seqs] << event[:seq]
    end
    groups.values.sort_by { |group| group[:seqs].first }
  end

  def dial_events_for(scenario)
    all_events.select do |event|
      event[:scenario] == scenario && %w[dial dial_decision dial_established dial_failed].include?(event[:kind])
    end
  end

  def find_group_with_select(endpoint_id, db_value)
    wire_groups(endpoint_id).find do |group|
      group[:commands].any? { |command| command[0].to_s.upcase == "SELECT" && command[1].to_s == db_value.to_s }
    end
  end

  def command_includes?(commands, head, *args)
    commands.any? do |command|
      command[0].to_s.upcase == head.to_s.upcase &&
        args.each_with_index.all? { |arg, index| command[index + 1].to_s == arg.to_s }
    end
  end

  def verify_evidence!
    verify_s1
    verify_s2
    verify_s3
    verify_global_safety
  end

  def verify_s1
    scenario = @scenarios[0]
    merge = scenario[:merge]
    node = @endpoints["plain-node"]

    check("S1-merge-db", "S1_plain", "合并后 db 来自 URL 路径段 /2", 2, merge[:merged_config][:db],
         merge[:merged_config][:db] == 2 && merge[:db_decision_source] == "url_db_path_or_query")
    check("S1-prelude-select", "S1_plain", "expected init 包含 SELECT 2",
         ["HELLO", "3"], merge[:expected_init_commands].first(2),
         merge[:expected_init_commands].include?(["SELECT", "2"]))
    check("S1-ping", "S1_plain", "真实连接上 PING 返回 PONG", "PONG", scenario[:outcomes][:ping],
         scenario[:outcomes][:ping] == "PONG")

    group = find_group_with_select("plain-node", 2)
    check("S1-wire-select", "S1_plain", "替身线路解析到 SELECT 2", "plain-node 某连接",
         group ? "conn##{group[:conn]} #{group[:commands].inspect}" : nil, !group.nil?)
    if group
      prelude_prefix = group[:commands].first(2)
      check("S1-wire-order", "S1_plain", "初始化顺序为 HELLO 3 后 SELECT 2",
           [["HELLO", "3"], ["SELECT", "2"]], prelude_prefix,
           prelude_prefix[0]&.first&.upcase == "HELLO" &&
             prelude_prefix[1] == ["SELECT", "2"])
      check("S1-wire-ping", "S1_plain", "初始化后收到应用命令 PING", "PING",
           group[:commands].map(&:first), command_includes?(group[:commands], "PING"))
    end

    dials = dial_events_for("S1_plain")
    target = dial_targets(dials).last
    check("S1-dial-target", "S1_plain", "驱动实际拨号目标=声明的 URL host:port",
         [node.host, node.port], target, target && target[0] == node.host && target[1] == node.port)
    verify_address_crosscheck("S1_plain", "plain-node", node, dials)
  end

  def verify_s2
    scenario = @scenarios[1]
    merge = scenario[:merge]
    node = @endpoints["plain-node"]
    s1_node = @endpoints["plain-node"]

    check("S2-merge-db", "S2_explicit_override", "显式 db:7 覆盖 URL 的 /2",
         { url_db: 2, explicit_db: 7, final_db: 7 },
         { url_db: merge[:url_config_sources][:url_db], explicit_db: merge[:declared_inputs][:explicit_db],
           final_db: merge[:merged_config][:db] },
         merge[:url_config_sources][:url_db] == 2 &&
           merge[:declared_inputs][:explicit_db] == 7 &&
           merge[:merged_config][:db] == 7 &&
           merge[:db_decision_source] == "caller_explicit_db_kwarg_wins")
    check("S2-prelude-select", "S2_explicit_override", "expected init 包含 SELECT 7 而非 SELECT 2",
         "SELECT 7", merge[:expected_init_commands].map { |c| c.join(" ") },
         merge[:expected_init_commands].include?(["SELECT", "7"]) &&
           !merge[:expected_init_commands].include?(["SELECT", "2"]))
    check("S2-ping", "S2_explicit_override", "真实连接上 PING 返回 PONG", "PONG",
         scenario[:outcomes][:ping], scenario[:outcomes][:ping] == "PONG")

    group7 = find_group_with_select("plain-node", 7)
    group2 = find_group_with_select("plain-node", 2)
    check("S2-wire-select-7", "S2_explicit_override", "替身线路解析到 SELECT 7", "plain-node 新连接",
         group7 ? "conn##{group7[:conn]}" : nil, !group7.nil?)
    check("CONTRAST-same-address-diff-db", "S2_explicit_override",
         "同一替身地址上同时存在 SELECT 2(S1) 与 SELECT 7(S2)",
         { endpoint: "#{s1_node.host}:#{s1_node.port}", select_values: [2, 7] },
         { endpoint: "#{node.host}:#{node.port}",
           select_values: wire_groups("plain-node").map { |g| g[:commands] }
                         .flatten(1).select { |c| c[0].to_s.upcase == "SELECT" }.map { |c| c[1].to_i }.uniq.sort },
         !group2.nil? && !group7.nil? && node.port == s1_node.port)

    dials = dial_events_for("S2_explicit_override")
    target = dial_targets(dials).last
    check("S2-dial-same-address", "S2_explicit_override",
         "S2 拨号地址与 S1 完全相同（地址相同、库号不同）",
         [s1_node.host, s1_node.port], target,
         target && target[0] == s1_node.host && target[1] == s1_node.port)
    verify_address_crosscheck("S2_explicit_override", "plain-node", node, dials)
  end

  def verify_s3
    scenario = @scenarios[2]
    merge = scenario[:merge]
    sentinel = @endpoints["sentinel"]
    node_a = @endpoints["master-a"]
    node_b = @endpoints["master-b"]

    check("S3-merge-db", "S3_sentinel_failover", "Sentinel 合并后 db=5（来自声明 URL 路径 /5）", 5,
         merge[:merged_sentinel_config][:db], merge[:merged_sentinel_config][:db] == 5 &&
           merge[:url_config_sources][:url_db] == 5)
    check("S3-declared-host-not-dialed", "S3_sentinel_failover",
         "声明 URL 主机是占位名，仅贡献 db；所有拨号目标都是 127.0.0.1 合成端点",
         "diag-declared-master.invalid 不出现于拨号事件",
         dial_events_for("S3_sentinel_failover").map { |e| e[:target_host] }.uniq,
         dial_events_for("S3_sentinel_failover").all? { |e| e[:target_host].nil? || e[:target_host] == "127.0.0.1" })

    control_dbs = merge[:sentinel_control_connections].map { |c| c[:db] }
    control_preludes = merge[:sentinel_control_connections].map { |c| c[:prelude] }
    control_prelude_strings = control_preludes.map { |prelude| prelude.map { |command| command.join(" ") } }
    check("S3-sentinel-control-db0", "S3_sentinel_failover",
         "Sentinel 控制连接被 extra_config(db:nil) 归一化为 0 且无 SELECT",
         { dbs: [0], preludes: [["HELLO 3"]] },
         { dbs: control_dbs, preludes: control_prelude_strings },
         control_dbs == [0] && control_preludes.all? { |p| p.none? { |c| c[0].to_s.upcase == "SELECT" } })

    sentinel_groups = wire_groups("sentinel")
    discovery_commands = sentinel_groups.flat_map { |g| g[:commands] }.select do |c|
      c[0].to_s.upcase == "SENTINEL" && c[1].to_s.upcase == "GET-MASTER-ADDR-BY-NAME"
    end
    check("S3-sentinel-discovery-wire", "S3_sentinel_failover",
         "Sentinel 替身线路收到 get-master-addr-by-name diag-master",
         ">=2 次（首次发现 + 重连重新发现）", discovery_commands.size,
         discovery_commands.size >= 2 && discovery_commands.all? { |c| c[2] == MONITOR_NAME })

    discoveries = all_events.select { |e| e[:kind] == "sentinel_discovery" }
    answer_sequence = discoveries.map { |e| [e[:generation], e[:answer_host], e[:answer_port]] }
    check("S3-discovery-switch", "S3_sentinel_failover",
         "Sentinel 答复序列 generation1=A、generation2=B",
         [[1, node_a.host, node_a.port], [2, node_b.host, node_b.port]], answer_sequence,
         answer_sequence[0] == [1, node_a.host, node_a.port] &&
           answer_sequence[1] == [2, node_b.host, node_b.port])

    sentinel_selects = sentinel_groups.flat_map { |g| g[:commands] }.select { |c| c[0].to_s.upcase == "SELECT" }
    check("S3-sentinel-no-select-on-wire", "S3_sentinel_failover",
         "到 Sentinel 控制连接的线路上没有任何 SELECT", 0, sentinel_selects.size, sentinel_selects.empty?)

    group_a = find_group_with_select("master-a", 5)
    group_b = find_group_with_select("master-b", 5)
    check("S3-a-prelude", "S3_sentinel_failover", "master-a 连接初始化 HELLO/SELECT 5/ROLE 且 PING",
         "HELLO,3 / SELECT,5 / ROLE + PING", group_a ? "conn##{group_a[:conn]}" : nil,
         !group_a.nil? &&
           group_a[:commands].include?(["HELLO", "3"]) &&
           group_a[:commands].include?(["SELECT", "5"]) &&
           group_a[:commands].include?(["ROLE"]) &&
           command_includes?(group_a[:commands], "PING"))
    check("S3-b-prelude", "S3_sentinel_failover",
         "master-b 重连初始化同样 HELLO/SELECT 5/ROLE，并收到重放的 DIAG FAILOVER 与 PING",
         "HELLO,3 / SELECT,5 / ROLE + DIAG FAILOVER + PING", group_b ? "conn##{group_b[:conn]}" : nil,
         !group_b.nil? &&
           group_b[:commands].include?(["HELLO", "3"]) &&
           group_b[:commands].include?(["SELECT", "5"]) &&
           group_b[:commands].include?(["ROLE"]) &&
           command_includes?(group_b[:commands], "DIAG", "FAILOVER") &&
           command_includes?(group_b[:commands], "PING"))

    master_dials = dial_events_for("S3_sentinel_failover")
                   .select { |e| e[:config_class] == "RedisClient::SentinelConfig" && %w[dial_decision dial].include?(e[:kind]) }
                   .sort_by { |e| e[:seq] }
    master_targets = master_dials.map { |e| [e[:target_host], e[:target_port]] }
    check("CONTRAST-endpoint-changed-db-same", "S3_sentinel_failover",
         "主连接拨号序列 A -> B，而两条连接的 SELECT 都是 5",
         { dial_sequence: [[node_a.host, node_a.port], [node_b.host, node_b.port]], select_on_a: 5, select_on_b: 5 },
         { dial_sequence: master_targets,
           select_on_a: group_a ? 5 : nil, select_on_b: group_b ? 5 : nil },
         master_targets[0] == [node_a.host, node_a.port] &&
           master_targets[1] == [node_b.host, node_b.port] && !group_a.nil? && !group_b.nil?)

    trigger = all_events.find { |e| e[:kind] == "failover_trigger" && e[:endpoint] == "master-a" }
    close_event = all_events.find { |e| e[:kind] == "server_close" && e[:endpoint] == "master-a" }
    check("S3-failover-trigger", "S3_sentinel_failover",
         "master-a 替身收到 DIAG FAILOVER 后主动关闭，触发库的重连",
         "failover_trigger + server_close(master-a)",
         { trigger: trigger ? "seq##{trigger[:seq]}" : nil, close: close_event ? "seq##{close_event[:seq]}" : nil },
         !trigger.nil? && !close_event.nil?)

    outcomes = scenario[:outcomes]
    check("S3-outcomes", "S3_sentinel_failover",
         "A 上 PONG；故障命令在 B 上重放得到 OK；B 上 PONG；client.db=5",
         { ping_a: "PONG", trigger: "OK", ping_b: "PONG", client_db: 5 }, outcomes,
         outcomes[:ping_on_master_a] == "PONG" &&
           outcomes[:failover_trigger_reply_after_reconnect] == "OK" &&
           outcomes[:ping_on_master_b] == "PONG" &&
           outcomes[:client_db] == 5)

    verify_address_crosscheck("S3_sentinel_failover", "master-a", node_a, dials_for("S3_sentinel_failover", "master-a"))
    verify_address_crosscheck("S3_sentinel_failover", "master-b", node_b, dials_for("S3_sentinel_failover", "master-b"))
    check("S3-sentinel-endpoint-dialed", "S3_sentinel_failover",
         "Sentinel 控制连接确实拨号到 sentinel 替身端口",
         [sentinel.host, sentinel.port],
         dial_targets(dial_events_for("S3_sentinel_failover")).find { |h, p| p == sentinel.port },
         dial_events_for("S3_sentinel_failover").any? { |e| e[:target_port] == sentinel.port })
  end

  def verify_global_safety
    secret_like = []
    all_events.each do |event|
      next unless event[:kind] == "wire_command"

      command = event[:command]
      if command[0].to_s.upcase == "AUTH" && command.length >= 2 && command[-1] != "<redacted-secret>"
        secret_like << event[:seq]
      end
      if command[0].to_s.upcase == "HELLO" && command.any? { |part| part.to_s.upcase == "AUTH" }
        auth_index = command.index { |part| part.to_s.upcase == "AUTH" }
        secret_like << event[:seq] if command[auth_index + 2] != "<redacted-secret>"
      end
    end
    check("SAFETY-no-plaintext-secrets", "GLOBAL", "线路命令日志中没有未脱敏的认证机密",
         "0 条", secret_like, secret_like.empty?)

    forbidden_keys = []
    walk_forbidden_keys(DiagRedact.json_safe(report_model_stub), []) do |path, key|
      forbidden_keys << "#{path.join('.')}.#{key}" if key == "password" || key == "passwd" || key == "secret_value"
    end
    check("SAFETY-no-connection-secret-fields", "GLOBAL",
         "报告模型不包含连接对象的 password 等机密字段键", "无 password 键", forbidden_keys, forbidden_keys.empty?)
  end

  # 报告模型在 build_report 后才完整；安全检查先对事件/场景数据做键扫描。
  def report_model_stub
    { events: all_events, scenarios: @scenarios, checks: @checks,
      topology: @endpoints.values.map { |ep| { id: ep.id, host: ep.host, port: ep.port } } }
  end

  def walk_forbidden_keys(value, path, &block)
    case value
    when Hash
      value.each do |key, val|
        block.call(path, key.to_s)
        walk_forbidden_keys(val, path + [key.to_s], &block)
      end
    when Array
      value.each_with_index { |item, index| walk_forbidden_keys(item, path + [index], &block) }
    end
  end

  def dial_targets(dial_events)
    dial_events.map { |event| [event[:target_host], event[:target_port]] }.compact
  end

  def dials_for(scenario, endpoint_id)
    endpoint = @endpoints[endpoint_id]
    dial_events_for(scenario).select { |event| event[:target_port] == endpoint.port }
  end

  # TCP 模式下用“客户端套接字对端地址 == 替身 accept 的本地地址”做独立交叉确认；
  # pair 彩排没有内核地址，只核对路由键与 accept 传输类型。
  def verify_address_crosscheck(scenario_id, endpoint_id, endpoint, dials)
    if @transport == :tcp
      established = dials.select { |event| event[:kind] == "dial_established" }
      matched = established.any? do |event|
        peer = event[:client_peer_addr]
        accept = all_events.find do |e|
          e[:kind] == "accept" && e[:endpoint] == endpoint_id && e[:transport] == :tcp &&
            e[:local_addr] == peer
        end
        accept && event[:client_local_addr] == accept[:peer_addr]
      end
      check("ADDR-CROSSCHECK-#{endpoint_id}", scenario_id,
           "客户端套接字观察到的对端地址与替身 accept 记录的本地地址互证",
           "#{endpoint.host}:#{endpoint.port}", matched ? "4-tuple 互证一致" : "未匹配", matched)
    else
      routed = dials.any? { |event| event[:target_host] == endpoint.host && event[:target_port] == endpoint.port }
      accepted_pair = all_events.any? { |e| e[:kind] == "accept" && e[:endpoint] == endpoint_id && e[:transport] == :socketpair }
      check("ADDR-ROUTING-#{endpoint_id}", scenario_id,
           "pair 彩排：驱动配置目标与 pair 路由端点一致，且替身已 accept 该连接",
           "#{endpoint.host}:#{endpoint.port} (socketpair)",
           { routed: routed, accepted_pair: accepted_pair }, routed && accepted_pair)
    end
  end

  def build_evidence_index
    counts = Hash.new(0)
    all_events.each { |event| counts[event[:kind]] += 1 }
    {
      event_total: all_events.size,
      counts_by_kind: counts.sort.to_h,
      dial_events: all_events.select { |e| %w[dial dial_decision dial_established dial_failed].include?(e[:kind]) }
                             .map { |e| { seq: e[:seq], scenario: e[:scenario], kind: e[:kind],
                                          config_class: e[:config_class], target: [e[:target_host], e[:target_port]],
                                          config_db: e[:config_db], transport: e[:transport] } },
      wire_connections: wire_groups_summary,
    }
  end

  def wire_groups_summary
    @endpoints.keys.flat_map do |endpoint_id|
      wire_groups(endpoint_id).map do |group|
        { endpoint: endpoint_id, conn: group[:conn], transport: group[:transport],
          command_count: group[:commands].size,
          commands: group[:commands],
          first_seq: group[:seqs].first, last_seq: group[:seqs].last }
      end
    end
  end

  def build_conclusion
    s1 = @scenarios[0]&.[](:merge)
    s2 = @scenarios[1]&.[](:merge)
    s3 = @scenarios[2]&.[](:merge)
    [
      "S1：声明 URL redis://127.0.0.1:#{@endpoints["plain-node"].port}/2 的路径段 db=2 经 URLConfig#db 进入 Config 合并，最终 config.db=#{s1&.dig(:merged_config, :db)}；驱动拨号目标与 URL host:port 一致，替身线路实测 SELECT 2。",
      "S2：同一地址（#{@endpoints["plain-node"].host}:#{@endpoints["plain-node"].port}）、同一 URL(/2)，调用方显式 db: 7 在 Config#initialize 的 `db ||= url_config.db` 中优先，最终 config.db=#{s2&.dig(:merged_config, :db)}，线路实测 SELECT 7。库号差异来自显式 kwarg，而非 URL。",
      "S3：声明的主 URL 主机是不拨号的占位名（#{DECLARED_MASTER_URL}），其路径 /5 经 SentinelConfig 合并进入 @client_config 并使主客户端 prelude 发送 SELECT 5；真实拨号地址来自 SENTINEL get-master-addr-by-name：先 #{@endpoints["master-a"].host}:#{@endpoints["master-a"].port}（A），故障重连后为 #{@endpoints["master-b"].host}:#{@endpoints["master-b"].port}（B）；A、B 两条连接线路上都实测到 SELECT 5。",
      "Sentinel 控制连接的 db 被 @extra_config(db: nil) 强制归一化为 0，线路上没有 SELECT；因此“Sentinel 连接的库号”与“被发现主节点连接的库号”是两条不同的配置链。",
      "结论：逻辑库号不能一律归因于连接 URL。它是 URL 解析值、调用方显式 db、Sentinel 合并/透传与默认值按固定优先级合并的结果；实际拨号地址在普通模式取自合并后的 host/port，在 Sentinel 模式取自 Sentinel 发现回复并在重连时重新发现。本报告的每条结论都可由事件日志中的 seq 回溯到配置决策、驱动拨号记录或替身 wire 记录。",
    ]
  end

  def build_report
    {
      schema_version: 1,
      generated_at: Time.now.iso8601,
      diagnostic: "redis-client-db-attribution",
      mode: @transport == :tcp ? "live-tcp-loopback" : "socketpair-rehearsal",
      transport_description: @transport == :tcp ? "真实 TCPServer/TCPSocket 本地环回套接字替身" : "Socket.pair(AF_UNIX) 传输彩排（环境禁止 bind 时的等价执行；未发生内核 TCP 拨号）",
      live_tcp_bind: @transport == :tcp,
      offline: true,
      environment: {
        ruby: RUBY_VERSION,
        ruby_engine: RUBY_ENGINE,
        platform: RUBY_PLATFORM,
        redis_client_version: RedisClient::VERSION,
        library_file: $LOADED_FEATURES.find { |feature| feature.end_with?("redis_client.rb") },
        lib_dir: LIB_DIR,
        cwd: Dir.pwd,
      },
      security: {
        credentials_used: false,
        connection_objects_inspected: false,
        secret_fields_collected: [],
        redaction: "命令日志对 AUTH/HELLO AUTH 的密码位置脱敏；URL userinfo 脱敏",
        instrumentation_scope: "仅读取 config.host/port/db/server_key/sentinel? 与已连接套接字的本地/对端地址；未读取 config.password 或连接对象机密实例变量",
      },
      topology: @endpoints.values.map do |endpoint|
        { id: endpoint.id, kind: endpoint.kind, host: endpoint.host, port: endpoint.port,
          transport: @transport, kill_on_diag: endpoint.kill_on_diag }
      end,
      scenarios: @scenarios,
      checks: @checks,
      all_passed: @checks.empty? ? false : @checks.all? { |check| check[:passed] },
      evidence_index: build_evidence_index,
      conclusion: build_conclusion,
      event_log: all_events,
    }
  end

  def write_report_files!(report)
    FileUtils.mkdir_p(@out_dir)
    json_path = File.join(@out_dir, "#{@report_basename}.json")
    markdown_path = File.join(@out_dir, "#{@report_basename}.md")
    File.write(json_path, JSON.pretty_generate(DiagRedact.json_safe(report)))
    File.write(markdown_path, MarkdownReport.render(report))
    { json: json_path, markdown: markdown_path }
  end
end

module MarkdownReport
  module_function

  def render(report)
    out = []
    out << "# Redis Client 逻辑库号归因诊断报告"
    out << ""
    out << "- 生成时间：#{report[:generated_at]}"
    out << "- 运行模式：`#{report[:mode]}`（#{report[:transport_description]}）"
    out << "- 离线复跑：#{report[:offline] ? '是（仅 127.0.0.1 本地替身 / 进程内 pair）' : '否'}"
    env = report[:environment]
    out << "- 环境：Ruby #{env[:ruby]} (#{env[:ruby_engine]}) #{env[:platform]}；redis-client #{env[:redis_client_version]}"
    out << "- 加载库文件：`#{env[:library_file]}`"
    out << "- 断言：**#{report[:checks].count { |c| c[:passed] }}/#{report[:checks].size} 通过**；总体结果：#{report[:all_passed] ? '✅ PASS' : '❌ FAIL'}"
    out << ""
    out << "## 1. 结论（先看这里）"
    out << ""
    report[:conclusion].each { |line| out << "- #{line}" }
    out << ""
    out << "## 2. 四个被混为一谈的概念与各自来源"
    out << ""
    out << md_table(
      ["概念", "本诊断中的定义", "可确认来源（报告内证据）"],
      [
        ["声明地址", "调用方传入的原始配置：URL 字符串、显式 `host:/port:`、`sentinels:` 列表、Sentinel 的 `url:`",
         "场景记录 `declared_inputs`；`RedisClient::URLConfig` 对 URL 的逐字段解析（scheme/host/port/path/query/db）"],
        ["配置合并结果", "库按固定优先级合并后用于建连的 `Config`/`SentinelConfig`（db、host、port、server_key、prelude）",
         "`config_decision` 事件中的 `merge` 轨迹；`plain_merge_trace` / `sentinel_merge_trace`；直接读取合并后 config 的公开 reader"],
        ["实际拨号地址", "连接层真正传给 `Socket.tcp(host, port)`（或 pair 彩排的路由目标）的地址",
         "`DiagnosticConnection#connect` 插桩的 `dial_decision`/`dial` 事件（seq）；TCP 模式另有 `dial_established` 的客户端套接字四元组"],
        ["对端独立确认", "本地套接字替身 accept 到的连接本地/对端地址",
         "替身 `accept` 事件（`local_addr`/`peer_addr`，来源标注 accepted socket address），与客户端四元组互证（`ADDR-CROSSCHECK-*` 断言）"],
        ["交给 Redis 的 SELECT", "替身从 RESP 字节流解析到的初始化命令（含 SELECT 参数）",
         "`wire_command` 事件（按 endpoint+conn 分组，seq 有序）；与 `config.connection_prelude`/`expected_init_commands` 对照"],
      ]
    )
    out << ""
    out << "## 3. 复跑方式（离线）"
    out << ""
    out << <<~MD
      ```sh
      # 常规环境（允许进程 bind 本地端口）：真实 TCP 套接字替身，生成
      # diagnostics/out/db-attribution-report.{json,md}
      ruby diagnostics/db_attribution_diagnostic.rb run

      # 或使用任务锁定的 Ruby 3.3 + 离线 vendored gems 环境：
      sh .feedback/ruby-env.sh ruby -Ilib diagnostics/db_attribution_diagnostic.rb run

      # 本沙箱禁止 bind/listen 时的等价全流程彩排（Socket.pair，仍走真实库初始化）：
      ruby diagnostics/db_attribution_diagnostic.rb rehearsal

      # 只核对配置合并与初始化命令（不建连）：
      ruby diagnostics/db_attribution_diagnostic.rb trace

      # 编解码 / 脱敏 / 合并断言自检：
      ruby diagnostics/db_attribution_diagnostic.rb selftest
      ```

      不传参数等价于 `auto`：优先真实 TCP；若 bind 被 EPERM 拒绝（例如当前 Seatbelt 沙箱未开
      `sandbox.network.allowLocalBinding`），自动降级为 pair 彩排并写入标准报告名，报告 `mode` 字段如实标注。
      报告 JSON 是完整事件日志，Markdown 由同一模型渲染；脚本退出码非 0 表示断言失败。
    MD
    out << "## 4. 合成拓扑"
    out << ""
    rows = report[:topology].map do |ep|
      ["`#{ep[:id]}`", ep[:kind], "`#{ep[:host]}:#{ep[:port]}`",
       report[:live_tcp_bind] ? "TCP 实际 bind 端口" : "pair 逻辑路由键（未 bind）",
       ep[:kill_on_diag] ? "收到 DIAG FAILOVER 即断连（模拟主节点故障）" : "常规 RESP 替身"]
    end
    out << md_table(["端点", "角色", "地址", "端口来源", "行为"], rows)
    out << ""

    report[:scenarios].each_with_index do |scenario, index|
      out << scenario_section(scenario, report, index + 5)
    end

    out << "## #{report[:scenarios].size + 5}. 断言结果"
    out << ""
    rows = report[:checks].map do |check|
      ["`#{check[:id]}`", check[:scenario], check[:name], md_inline(check[:expected]), md_inline(check[:actual]),
       check[:passed] ? "✅" : "❌"]
    end
    out << md_table(["ID", "场景", "断言", "期望", "实际", "结果"], rows)
    out << ""
    out << "## #{report[:scenarios].size + 6}. 拨号与 wire 证据索引"
    out << ""
    out << "### 拨号事件（驱动插桩）"
    out << ""
    dial_rows = report[:evidence_index][:dial_events].map do |event|
      ["#{event[:seq]}", event[:scenario], event[:kind], event[:config_class]&.sub("RedisClient::", ""),
       "`#{event[:target] && event[:target].join(':')}`", event[:config_db].inspect, event[:transport]]
    end
    out << md_table(["seq", "场景", "事件", "配置类", "目标", "config.db", "传输"], dial_rows)
    out << ""
    out << "### 替身看到的连接与命令（wire 解析）"
    out << ""
    report[:evidence_index][:wire_connections].each do |connection|
      out << "- 端点 `#{connection[:endpoint]}` conn##{connection[:conn]}（#{connection[:transport]}，事件 seq #{connection[:first_seq]}–#{connection[:last_seq]}，#{connection[:command_count]} 条命令）："
      connection[:commands].each do |command|
        out << "    - `#{command.join(' ')}`"
      end
    end
    out << ""
    counts = report[:evidence_index][:counts_by_kind].map { |kind, count| "#{kind}=#{count}" }.join("，")
    out << "事件总数 #{report[:evidence_index][:event_total]}；分类计数：#{counts}。完整机器可读事件见同名 `.json` 的 `event_log`。"
    out << ""
    out << "## #{report[:scenarios].size + 7}. 安全与边界"
    out << ""
    security = report[:security]
    out << "- 示例不使用认证凭据（`credentials_used=#{security[:credentials_used]}`）。"
    out << "- `connection_objects_inspected=#{security[:connection_objects_inspected]}`：诊断不持有/遍历连接对象，不收集其机密字段。"
    out << "- 插桩范围：#{security[:instrumentation_scope]}"
    out << "- 脱敏：#{security[:redaction]}"
    out << "- 本报告所有内容均为配置值、命令名/参数（脱敏后）、地址与事件序号；JSON 模型只含 JSON 原生类型。"
    unless report[:live_tcp_bind]
      out << ""
      out << "> **传输说明**：本次报告由 `socketpair-rehearsal` 生成（环境禁止本地 bind）。配置合并、" \
             "`RedisClient` 连接初始化、prelude 流水线、RESP3 编解码、Sentinel 发现/重置/重试与重连均为真实库代码；" \
             "仅 TCP 内核拨号替换为 `Socket.pair`。地址列中的端口是拓扑逻辑端口/路由键；" \
             "在允许 `sandbox.network.allowLocalBinding` 的环境执行 `run` 可获得带客户端四元组与 accept 互证的纯 TCP 记录。"
    end
    out << ""
    out << "---"
    out << "_由 `diagnostics/db_attribution_diagnostic.rb` 离线生成；重新运行会覆盖本文件与 JSON。_"
    out << ""
    out.join("\n")
  end

  def scenario_section(scenario, report, section_number)
    out = []
    out << "## #{section_number}. 场景：#{scenario[:title]}"
    out << ""
    merge = scenario[:merge]

    if scenario[:id] == "S3_sentinel_failover"
      out << "**声明输入**：Sentinel 列表 `#{scenario[:sentinel_url]}`；主声明 URL `#{scenario[:declared_master_url]}`（占位主机，不拨号）；监控名 `#{MONITOR_NAME}`；未传显式 `db:`。"
    else
      out << "**声明输入**：`#{scenario[:declared_url]}`#{scenario[:explicit_db] ? "；显式关键字 `db: #{scenario[:explicit_db]}`" : "；无显式 db"}。"
    end
    out << ""

    out << "### #{section_number}.1 配置合并决策（来源：真实 Config/SentinelConfig 合并）"
    out << ""
    if merge[:trace_kind] == "plain_config_merge"
      sources = merge[:url_config_sources]
      rows = [
        ["URL scheme / ssl", "`#{sources[:scheme]}` / #{sources[:ssl]}", "`URLConfig#initialize`"],
        ["URL host:port", "`#{sources[:host]}:#{sources[:port]}`", "`URLConfig#host/port`（URI 解析）"],
        ["URL path / query", "`#{sources[:uri_path].inspect}` / `#{sources[:uri_query].inspect}`", "`URI#path/query`"],
        ["URL 解析 db", sources[:url_db].inspect, "`URLConfig#db`：TCP 先取 path 段，path 为空才取 query `db`（来源 #{sources[:db_from]}）"],
        ["调用方显式 db", merge[:declared_inputs][:explicit_db].inspect, "`Config#initialize(db:)` 关键字"],
        ["合并后 db", "**#{merge[:merged_config][:db]}**", "`db ||= url_config.db` → `Integer(db || 0)`"],
        ["合并后 host:port", "`#{merge[:merged_config][:host]}:#{merge[:merged_config][:port]}`", "`host ||= url_config.host` / `port ||= url_config.port`，缺省 localhost:6379"],
        ["db 最终来源判定", "`#{merge[:db_decision_source]}`", "合并轨迹结论"],
      ]
      out << md_table(["字段", "值", "可确认来源"], rows)
    else
      sources = merge[:url_config_sources]
      rows = [
        ["声明主 URL", "`#{merge[:declared_inputs][:url]}`", "调用方传入 `SentinelConfig(url:)`"],
        ["URL 解析 db", sources[:url_db].inspect, "`URLConfig#db`（path /5）"],
        ["URL host:port", "`#{sources[:host]}:#{sources[:port]}`（不用于主节点拨号）", "SentinelConfig 只提取 username/password/db/ssl"],
        ["Sentinel 端点", "`#{merge[:sentinel_endpoint_url][:host]}:#{merge[:sentinel_endpoint_url][:port]}`", "`sentinels:` 列表中的 `redis://` URL"],
        ["SentinelConfig 合并后 db", "**#{merge[:merged_sentinel_config][:db]}**", "url 派生 hash `.compact.merge(client_config)`；无显式 db，故取 URL 的 5"],
        ["主客户端初始化命令", "`#{merge[:merged_sentinel_config][:expected_init_commands_for_master_client].map { |c| c.join(' ') }.join(' | ')}`", "`SentinelConfig#connection_prelude` + `RedisClient#connect` 追加 ROLE"],
      ]
      out << md_table(["字段", "值", "可确认来源"], rows)
      out << ""
      out << "Sentinel 控制连接（向 Sentinel 发发现命令的连接）配置："
      out << ""
      control_rows = merge[:sentinel_control_connections].map do |control|
        ["`#{control[:host]}:#{control[:port]}`", control[:db].to_s,
         control[:prelude].map { |c| c.join(" ") }.join(" | "), control[:note]]
      end
      out << md_table(["控制连接目标", "config.db", "expected prelude", "决策说明"], control_rows)
    end
    out << ""
    out << "合并规则记录："
    merge[:merge_decisions].each { |decision| out << "- #{decision}" }
    out << ""

    out << "### #{section_number}.2 库将发送的初始化命令（`connection_prelude` 静态核对）"
    out << ""
    init_commands = if merge[:trace_kind] == "plain_config_merge"
                      merge[:expected_init_commands]
                    else
                      merge[:merged_sentinel_config][:expected_init_commands_for_master_client]
                    end
    out << code_block(init_commands.map { |command| command.join(" ") })
    out << ""

    scenario_checks = report[:checks].select { |check| check[:scenario] == scenario[:id] }
    if scenario_checks.any?
      out << "本场景断言："
      out << ""
      scenario_checks.each do |check|
        out << "- #{check[:passed] ? '✅' : '❌'} `#{check[:id]}` #{check[:name]}（实际：#{md_inline(check[:actual])}）"
      end
      out << ""
    end
    out.join("\n")
  end

  def md_table(headers, rows)
    lines = []
    lines << "| #{headers.map { |h| md_escape(h) }.join(' | ')} |"
    lines << "| #{headers.map { |_| '---' }.join(' | ')} |"
    rows.each do |row|
      lines << "| #{row.map { |cell| md_escape(md_inline(cell)) }.join(' | ')} |"
    end
    lines << ""
    lines.join("\n")
  end

  def md_inline(value)
    case value
    when nil then "—"
    when true then "true"
    when false then "false"
    when Array then JSON.generate(DiagRedact.json_safe(value))
    when Hash then value.map { |key, val| "#{key}=#{md_inline(val)}" }.join(", ")
    else value.to_s
    end
  end

  def md_escape(text)
    text.to_s.gsub("|", "\\|").gsub("\n", "<br>")
  end

  def code_block(lines)
    ["```text", *lines.map { |line| line.to_s }, "```", ""].join("\n")
  end
end

module TraceRunner
  module_function

  def run(out_dir: OUT_DIR)
    FileUtils.mkdir_p(out_dir)
    plain_port = LOGICAL_PORTS["plain-node"]
    sentinel_port = LOGICAL_PORTS["sentinel"]

    url1 = "redis://127.0.0.1:#{plain_port}/2"
    config1 = RedisClient.config(url: url1, driver: DiagnosticConnection, timeout: DIAG_TIMEOUT)
    trace1 = plain_merge_trace(url1, nil, config1)

    url2 = url1
    config2 = RedisClient.config(url: url2, db: 7, driver: DiagnosticConnection, timeout: DIAG_TIMEOUT)
    trace2 = plain_merge_trace(url2, 7, config2)

    sentinel_url = "redis://127.0.0.1:#{sentinel_port}"
    sentinel_config = RedisClient.sentinel(
      sentinels: [sentinel_url], name: MONITOR_NAME, url: DECLARED_MASTER_URL,
      driver: DiagnosticConnection, timeout: DIAG_TIMEOUT
    )
    trace3 = sentinel_merge_trace(sentinel_url, DECLARED_MASTER_URL, sentinel_config)

    checks = [
      ["T1", "S1 URL /2 -> db 2", trace1[:merged_config][:db] == 2],
      ["T2", "S1 prelude SELECT 2", trace1[:expected_init_commands].include?(["SELECT", "2"])],
      ["T3", "S2 显式 db 7 覆盖 URL db 2",
       trace2[:merged_config][:db] == 7 && trace2[:url_config_sources][:url_db] == 2],
      ["T4", "S2 prelude SELECT 7", trace2[:expected_init_commands].include?(["SELECT", "7"])],
      ["T5", "S3 Sentinel 合并 db 5", trace3[:merged_sentinel_config][:db] == 5],
      ["T6", "S3 主客户端 prelude 含 SELECT 5 与 ROLE",
       trace3[:merged_sentinel_config][:expected_init_commands_for_master_client].include?(["SELECT", "5"]) &&
         trace3[:merged_sentinel_config][:expected_init_commands_for_master_client].include?(["ROLE"])],
      ["T7", "S3 Sentinel 控制连接 db 0 且无 SELECT",
       trace3[:sentinel_control_connections].all? { |c| c[:db] == 0 && c[:prelude].none? { |cmd| cmd[0] == "SELECT" } }],
    ].map { |id, name, passed| { id: id, name: name, passed: !!passed } }

    report = {
      schema_version: 1,
      generated_at: Time.now.iso8601,
      mode: "trace-only",
      offline: true,
      environment: { ruby: RUBY_VERSION, redis_client_version: RedisClient::VERSION,
                     library_file: $LOADED_FEATURES.find { |f| f.end_with?("redis_client.rb") } },
      traces: [trace1, trace2, trace3],
      checks: checks,
      all_passed: checks.all? { |c| c[:passed] },
    }

    json_path = File.join(out_dir, "config-merge-trace.json")
    md_path = File.join(out_dir, "config-merge-trace.md")
    File.write(json_path, JSON.pretty_generate(DiagRedact.json_safe(report)))
    File.write(md_path, render_markdown(report))

    puts "[trace] 配置合并轨迹已写入："
    puts "  #{json_path}"
    puts "  #{md_path}"
    checks.each { |check| puts "  #{check[:passed] ? '✅' : '❌'} #{check[:id]} #{check[:name]}" }
    checks.all? { |check| check[:passed] }
  end

  def render_markdown(report)
    out = ["# 配置合并与初始化命令追踪（trace-only）", "",
           "- 生成时间：#{report[:generated_at]}",
           "- Ruby #{report[:environment][:ruby]}；redis-client #{report[:environment][:redis_client_version]}",
           "- 库文件：`#{report[:environment][:library_file]}`",
           "- 本追踪不建立任何网络连接，只调用真实的 `RedisClient::Config` / `SentinelConfig` 合并逻辑与 `connection_prelude`。", ""]
    report[:traces].each_with_index do |trace, index|
      out << "## 轨迹 #{index + 1}：#{trace[:trace_kind]}" << ""
      out << "```json"
      out << JSON.pretty_generate(DiagRedact.json_safe(trace))
      out << "```" << ""
      out << "**库将生成的初始化命令**："
      init = trace[:trace_kind] == "plain_config_merge" ? trace[:expected_init_commands] :
             trace[:merged_sentinel_config][:expected_init_commands_for_master_client]
      out << "```text"
      init.each { |command| out << command.join(" ") }
      out << "```" << ""
    end
    out << "## 断言" << ""
    report[:checks].each { |check| out << "- #{check[:passed] ? '✅' : '❌'} `#{check[:id]}` #{check[:name]}" }
    out << ""
    out.join("\n")
  end
end

module SelfTest
  module_function

  def run
    failures = []
    assert = lambda do |condition, name|
      if condition
        puts "  ✅ #{name}"
      else
        puts "  ❌ #{name}"
        failures << name
      end
    end

    puts "[selftest] 脱敏"
    redacted = DiagRedact.command(["HELLO", "3", "AUTH", "default", "supersecret"])
    assert.call(redacted.last == "<redacted-secret>" && !redacted.inspect.include?("supersecret"), "HELLO AUTH 密码脱敏")
    auth_redacted = DiagRedact.command(["AUTH", "supersecret"])
    assert.call(auth_redacted.last == "<redacted-secret>", "AUTH 单参数密码脱敏")
    assert.call(DiagRedact.url("redis://user:pw@127.0.0.1:6379/2").include?("<redacted-credentials>"), "URL userinfo 脱敏")

    puts "[selftest] RESP 解码（Socket.pair 真实套接字）"
    client_io, server_io = Socket.pair(:UNIX, :STREAM, 0)
    encoded = RedisClient::RESP3.dump(["HELLO", "3"])
    encoded = RedisClient::RESP3.dump(["SELECT", "2"], encoded)
    client_io.write(encoded)
    stream = RespStream.new(server_io)
    first = stream.next_command
    second = stream.next_command
    client_io.close
    third = stream.next_command
    assert.call(first == ["HELLO", "3"], "RespStream 解码第一条命令 #{first.inspect}")
    assert.call(second == ["SELECT", "2"], "RespStream 解码流水线第二条命令 #{second.inspect}")
    assert.call(third.nil?, "对端关闭后 next_command 返回 nil")
    server_io.close

    puts "[selftest] 替身回复可被库的 RESP3.load 解析"
    reply_client, reply_server = Socket.pair(:UNIX, :STREAM, 0)
    buffered = RedisClient::RubyConnection::BufferedIO.new(reply_server, read_timeout: 2, write_timeout: 2)
    replies = [
      RespReply.simple("PONG"),
      RespReply.bulk_array(["127.0.0.1", "16381"]),
      RespReply.simple_array(["master"]),
      RespReply.array([]),
    ]
    writer = Thread.new do
      replies.each { |reply| reply_client.write(reply) }
      reply_client.close
    end
    parsed = 4.times.map { RedisClient::RESP3.load(buffered) }
    writer.join(2)
    reply_server.close
    assert.call(parsed[0] == "PONG", "simple +PONG -> #{parsed[0].inspect}")
    assert.call(parsed[1] == ["127.0.0.1", "16381"], "bulk array -> #{parsed[1].inspect}")
    assert.call(parsed[2] == ["master"], "simple array ROLE -> #{parsed[2].inspect}")
    assert.call(parsed[3] == [], "empty array -> #{parsed[3].inspect}")

    puts "[selftest] 配置合并（真实库代码，不建连）"
    url = "redis://127.0.0.1:16379/2"
    cfg = RedisClient.config(url: url, driver: DiagnosticConnection, timeout: 1)
    assert.call(cfg.db == 2 && cfg.host == "127.0.0.1" && cfg.port == 16_379, "URL /2 合并 db=2 host/port")
    assert.call(cfg.connection_prelude.map(&:to_a).include?(["SELECT", "2"]), "prelude 含 SELECT 2")
    override = RedisClient.config(url: url, db: 7, driver: DiagnosticConnection, timeout: 1)
    assert.call(override.db == 7, "显式 db:7 覆盖 URL db=2")
    zero = RedisClient.config(url: "redis://127.0.0.1:16379", driver: DiagnosticConnection, timeout: 1)
    assert.call(zero.db == 0 && zero.connection_prelude.none? { |c| c[0] == "SELECT" }, "无 db 时不发 SELECT")
    sentinel = RedisClient.sentinel(sentinels: ["redis://127.0.0.1:26379"], name: MONITOR_NAME,
                                    url: DECLARED_MASTER_URL, driver: DiagnosticConnection, timeout: 1)
    assert.call(sentinel.db == 5, "Sentinel 从声明 URL /5 合并 db=5")
    control = sentinel.sentinels.first
    assert.call(control.db == 0 && control.connection_prelude.none? { |c| c[0] == "SELECT" },
                "Sentinel 控制连接 db 被强制为 0")

    puts ""
    if failures.empty?
      puts "[selftest] 全部通过"
      true
    else
      puts "[selftest] #{failures.size} 项失败：#{failures.join('; ')}"
      false
    end
  end
end

def print_console_summary(report, paths)
  puts ""
  puts "=" * 72
  puts "诊断完成：#{report[:mode]} | 断言 #{report[:checks].count { |c| c[:passed] }}/#{report[:checks].size} 通过 | #{report[:all_passed] ? 'PASS' : 'FAIL'}"
  puts "报告：#{paths[:markdown]}"
  puts "事件 JSON：#{paths[:json]}"
  report[:scenarios].each do |scenario|
    puts "  - #{scenario[:id]}: #{scenario[:title]}"
    scenario[:outcomes].each { |key, value| puts "      #{key} = #{value.inspect}" }
  end
  puts "=" * 72
end

def main
  mode = (ARGV[0] || "auto").to_s
  case mode
  when "trace"
    ok = TraceRunner.run
    exit(ok ? 0 : 1)
  when "selftest"
    exit(SelfTest.run ? 0 : 1)
  when "rehearsal"
    harness = DiagnosticHarness.new(transport: :pair, report_basename: "db-attribution-rehearsal-report")
    report = harness.run
    paths = { markdown: File.join(OUT_DIR, "db-attribution-rehearsal-report.md"),
             json: File.join(OUT_DIR, "db-attribution-rehearsal-report.json") }
    print_console_summary(report, paths)
    exit(report[:all_passed] ? 0 : 1)
  when "run"
    begin
      harness = DiagnosticHarness.new(transport: :tcp, report_basename: "db-attribution-report")
      report = harness.run
    rescue LocalBindUnavailable => error
      warn "[diagnostic] 真实 TCP 替身启动失败：#{error.message}"
      warn "[diagnostic] 本地 bind 被当前沙箱/系统拒绝。可在设置中允许 `sandbox.network.allowLocalBinding: true` 后重跑 `run`，"
      warn "[diagnostic] 或运行 `ruby diagnostics/db_attribution_diagnostic.rb rehearsal` 使用 Socket.pair 等价彩排。"
      exit(3)
    end
    paths = { markdown: File.join(OUT_DIR, "db-attribution-report.md"),
             json: File.join(OUT_DIR, "db-attribution-report.json") }
    print_console_summary(report, paths)
    exit(report[:all_passed] ? 0 : 1)
  when "auto"
    begin
      harness = DiagnosticHarness.new(transport: :tcp, report_basename: "db-attribution-report")
      report = harness.run
    rescue LocalBindUnavailable => error
      warn "[diagnostic] TCP 本地绑定不可用（#{error.message}）"
      warn "[diagnostic] 自动降级为 Socket.pair 彩排：三场景、真实配置合并与连接初始化全部执行，报告 transport 字段如实标注。"
      harness = DiagnosticHarness.new(transport: :pair, report_basename: "db-attribution-report")
      report = harness.run
    end
    paths = { markdown: File.join(OUT_DIR, "db-attribution-report.md"),
             json: File.join(OUT_DIR, "db-attribution-report.json") }
    print_console_summary(report, paths)
    exit(report[:all_passed] ? 0 : 1)
  else
    puts "用法: ruby #{__FILE__} [auto|run|rehearsal|trace|selftest]"
    exit(2)
  end
end

main if __FILE__ == $PROGRAM_NAME
