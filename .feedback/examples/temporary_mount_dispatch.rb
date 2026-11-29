# Local dispatch check for WEBrick temporary mounts (no sockets required).
#
# Runs two requests through HTTPServer#service against /admin:
#   1. while the temporary mount is live  -> must enter the temporary servlet
#   2. after it expires                   -> must be refused with 503
# It then remounts a normal page on /admin and shows that the old lease's
# cleanup cannot remove the replacement.

$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
require "webrick"

class Labeled < WEBrick::HTTPServlet::AbstractServlet
  CALLS = []
  def initialize(server, label)
    super(server)
    @label = label
  end
  def do_GET(_req, res)
    CALLS << @label
    res.status = 200
    res.body = @label
  end
end

def dispatch(server, path)
  req = WEBrick::HTTPRequest.new(server.config)
  req.instance_variable_set(:@request_method, "GET")
  req.instance_variable_set(:@unparsed_uri, path)
  req.instance_variable_set(:@request_uri, URI.parse("http://127.0.0.1#{path}"))
  req.instance_variable_set(:@path, path)
  req.instance_variable_set(:@script_name, "")
  req.instance_variable_set(:@path_info, path)
  req.instance_variable_set(:@http_version, WEBrick::HTTPVersion.new("1.1"))
  res = WEBrick::HTTPResponse.new(server.config)
  server.service(req, res)
  [res.status, res.body]
rescue WEBrick::HTTPStatus::Status => ex
  [ex.code, ex.message]
end

server = WEBrick::HTTPServer.new(
  :DoNotListen => true,
  :Logger => WEBrick::Log.new(File::NULL),
  :AccessLog => []
)

lease = server.mount_temporary("/admin", Labeled, ["temporary-admin"],
                               ttl: 0.2, drain_timeout: 0.3)
puts format("lease token=%p expires_at=%s drain=%.2fs",
            lease.token, lease.expires_at.strftime("%H:%M:%S.%L"), lease.drain_timeout)

status1, body1 = dispatch(server, "/admin")
puts format("request #1 status=%d body=%p servlet=%p", status1, body1,
            server.lookup_mount("/admin")[0].servlet)
puts format("  calls=%p inflight=%d accepting=%p", Labeled::CALLS, lease.inflight, lease.accepting?)

sleep 0.3
status2, body2 = dispatch(server, "/admin")
puts format("request #2 status=%d body=%p (old mount still present=%p)",
            status2, body2, !server.lookup_mount("/admin")[0].nil?)
puts format("  calls=%p (unchanged => old servlet not entered)", Labeled::CALLS)

# Remount the same path with a normal page before the old lease reaps.
server.mount("/admin", Labeled, "normal-admin")
status3, body3 = dispatch(server, "/admin")
puts format("request #3 status=%d body=%p after same-path remount", status3, body3)

sleep 0.4
entry = server.lookup_mount("/admin")[0]
puts format("post-expiry cleanup: final servlet=%p lease_owner=%p",
            entry&.servlet, entry&.lease)
puts format("  old lease state=%s closed=%p", lease.state_name, lease.closed?)

server.shutdown
