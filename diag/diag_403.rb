# frozen_string_literal: true
# Minimal, self-contained WEBrick 403 / write-failure diagnostic.
# No request bodies are sent or printed: every request is a bare GET line.
#
# It exercises the real path  route -> servlet -> response write -> access log
# and separates:
#   A) APPLICATION 403 : mounted business code ran and set res.status = 403
#   B) FRAMEWORK 403   : WEBrick's FileHandler rejected the request; business
#                        code never ran
#   C) WRITE-STREAM ERR: handler set 200 but the body write raised locally;
#                        the access-log status is only an *attempt*, the client
#                        gets no complete response
#
# Transport:
#   * On a normal host it binds 127.0.0.1:0 (real TCP).
#   * If bind() is forbidden (sandbox) it uses an in-process Socket.pair and
#     calls HTTPServer#run directly -- the same method that services a real
#     connection, just without listen/accept. Probes and assertions are
#     identical in both modes.

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "webrick"
require "socket"
require "fileutils"
require "tmpdir"

root = File.join(Dir.mktmpdir("webrick-diag-"), "docroot")
FileUtils.mkdir_p(File.join(root, "static", "subdir"))
File.write(File.join(root, "static", "hello.txt"), "hello\n")
# subdir intentionally has NO index file -> directory-listing path

log_dir     = Dir.mktmpdir("webrick-diag-logs-")
access_path = File.join(log_dir, "access.log")
audit_path  = File.join(log_dir, "business-audit.log")
server_path = File.join(log_dir, "server.log")
access_io   = File.open(access_path, "w")
audit_io    = File.open(audit_path, "w")
server_io   = File.open(server_path, "w")

# Fails partway through writing, simulating a local disk/IO error while the
# response body is streamed onto the socket.
class FailingStream
  def initialize
    @bytes = 0
  end
  def write(chunk)
    @bytes += chunk.bytesize
    raise IOError, "simulated local write failure after #{@bytes} bytes"
  end
  alias << write
end

def tcp_bind_allowed?
  probe = Socket.new(Socket::AF_INET, Socket::SOCK_STREAM, 0)
  probe.bind(Socket.pack_sockaddr_in(0, "127.0.0.1"))
  probe.close
  true
rescue SystemCallError
  false
end

PAIR_MODE = !tcp_bind_allowed?

if PAIR_MODE
  # No real listener is available: :DoNotListen skips only socket setup. The
  # request-servicing method HTTPServer#run is left intact and driven via pair.
  WEBrick::GenericServer.define_method(:shutdown) { @status = :Shutdown }
end

server = WEBrick::HTTPServer.new(
  Port: 0, BindAddress: "127.0.0.1",
  DoNotListen: PAIR_MODE,
  Logger: WEBrick::Log.new(server_path),
  AccessLog: [[access_io, WEBrick::AccessLog::COMMON_LOG_FORMAT]]
)
server.instance_variable_set(:@status, :Running) if PAIR_MODE

# Business route #1: normal success (control; proves audit + happy path work)
server.mount_proc("/ok") do |req, res|
  audit_io.puts "AUDIT /ok reached business handler"
  res.status = 200
  res["content-type"] = "text/plain"
  res.body = "ok\n"
end

# Business route #2: APPLICATION-level 403 (business code definitely ran)
server.mount_proc("/deny") do |req, res|
  audit_io.puts "AUDIT /deny reached business handler and decided to forbid"
  res.status = 403
  res["content-type"] = "text/plain"
  res.body = "forbidden by application policy\n"
end

# Framework route: FileHandler with directory listing disabled. Requesting the
# index-less directory makes WEBrick itself raise HTTPStatus::Forbidden in
# FileHandler#set_dir_list. There is no mounted business proc on this path.
server.mount("/files", WEBrick::HTTPServlet::FileHandler,
             File.join(root, "static"), FancyIndexing: false)

# Write-stream error: handler returns 200 but streaming the body raises.
server.mount_proc("/stream-fail") do |req, res|
  audit_io.puts "AUDIT /stream-fail reached business handler; status set, streaming body"
  res.status = 200
  res["content-type"] = "text/plain"
  res["content-length"] = "100"
  res.body = proc { |socket| FailingStream.new.write("x" * 20) }
end

# Bare-GET client over an already-connected socket; never sends a body.
# Bounded read: waits on a select timeout instead of assuming the server
# closes the connection, and honours Content-Length for the body.
def read_response(sock)
  data = +""
  header_end = nil
  50.times do
    break if header_end
    unless IO.select([sock], nil, nil, 1)
      break # no further data within 1s (e.g. stalled/aborted stream)
    end
    begin
      chunk = sock.read_nonblock(4096, exception: false)
    rescue IOError, Errno::ECONNRESET, Errno::EPIPE
      break
    end
    case chunk
    when nil then break            # EOF
    when :wait_readable then next
    else
      data << chunk
      header_end = data.index("\r\n\r\n")
    end
  end

  head = header_end ? data[0...header_end] : data
  body = header_end ? data[(header_end + 4)..] || +"" : +""
  code = head.lines.first && head.lines.first[/\d{3}/]
  declared = head[/[Cc]ontent-[Ll]ength:\s*(\d+)/, 1]&.to_i
  [code, head.bytesize, body.bytesize, declared]
ensure
  sock.close
end

if PAIR_MODE
  # In-process: one Socket.pair per request, serviced by HTTPServer#run.
  def request(server, _port, path)
    srv_io, cli_io = Socket.pair(Socket::AF_UNIX, Socket::SOCK_STREAM, 0)
    worker = Thread.new { server.run(srv_io) }
    cli_io.write("GET #{path} HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n")
    result = read_response(cli_io)
    worker.join(5)
    srv_io.close unless srv_io.closed?
    result
  end
  port = nil
else
  Thread.new { server.start }
  sleep 0.1 until server.status == :Running
  port = server.config[:Port]
  def request(server, port, path)
    sock = TCPSocket.new("127.0.0.1", port)
    sock.write("GET #{path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    read_response(sock)
  end
end

cases = [
  ["/ok",            "business success (control)"],
  ["/deny",          "APPLICATION-level 403 (business code ran)"],
  ["/files/subdir/", "FRAMEWORK-level 403 (FileHandler; no business code)"],
  ["/stream-fail",   "local write-stream error (status only attempted)"],
]

puts "transport: #{PAIR_MODE ? "in-process Socket.pair (bind forbidden)" : "real TCP 127.0.0.1:#{port}"}"
puts "=" * 80
puts "EXTERNAL OBSERVABLE RESULT (bare GET, no request body)"
puts "=" * 80
cases.each do |path, label|
  code, head_bytes, body_bytes, declared = request(server, port, path)
  shown = declared ? "body_bytes=#{body_bytes}/declared=#{declared}" : "body_bytes=#{body_bytes}"
  puts sprintf("%-18s client_status=%-9s header_bytes=%-4d %-24s # %s",
               path, code || "<closed>", head_bytes, shown, label)
end

server.shutdown unless PAIR_MODE
[access_io, audit_io, server_io].each(&:close)

puts
puts "=" * 80
puts "ACCESS LOG  (CLF: %s = res.status [the attempt], %b = res.sent_size)"
puts "=" * 80
puts File.read(access_path)

puts "=" * 80
puts "BUSINESS AUDIT (proof of whether a mounted business handler actually ran)"
puts "=" * 80
puts File.read(audit_path)

puts "=" * 80
puts "SERVER ERROR LOG (the write failure is reported here, not as HTTP status)"
puts "=" * 80
puts File.read(server_path).lines.grep(/simulated local write failure|ERROR/).join

puts "=" * 80
puts "ARTIFACTS"
puts "=" * 80
puts "access log : #{access_path}"
puts "audit log  : #{audit_path}"
puts "server log : #{server_path}"
