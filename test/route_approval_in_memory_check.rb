# frozen_string_literal: true

# Standalone acceptance check for the optional Net::SSH route approval gate.
#
# Runs with only the shipped gem plus stdlib (no minitest/mocha):
#   sh .feedback/ruby-env.sh ruby -Ilib test/route_approval_in_memory_check.rb
#
# It uses the repository's in-memory Net::SSH::Test::Socket transport and a
# recording proxy handoff, so no real SSH server and no proxy process is
# started. Every scenario from the task is asserted:
#   * two aliases -> same final target, different jump ports, both approved;
#   * prepare -> approve -> change config -> the approved route stays pinned;
#   * unapproved routes exit before any transport/proxy open;
#   * an approved route's handshake/transport failure stays a handshake error;
#   * the gate is opt-in and connections without it still work.

require 'tempfile'
require 'logger'
require 'ostruct'

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'net/ssh'
require 'net/ssh/test'
require 'net/ssh/proxy/command'

module RouteCheck
  module Assertions
    @failures = 0
    @checks = 0

    def self.check(name, condition, detail = nil)
      @checks += 1
      if condition
        puts "  PASS  #{name}"
      else
        @failures += 1
        puts "  FAIL  #{name}#{detail ? " -- #{detail}" : ''}"
      end
    end

    def self.raises(klass)
      yield
      check("expected #{klass} to be raised", false, 'no exception')
      nil
    rescue klass => error
      check("raised #{klass} as expected", true)
      error
    rescue StandardError => error
      check("expected #{klass}, got #{error.class}: #{error.message}", false)
      nil
    end

    def self.summary
      puts
      puts "Route approval check: #{@checks - @failures}/#{@checks} checks passed"
      if @failures.zero?
        puts 'ALL ROUTE APPROVAL SCENARIOS PASSED'
        exit 0
      else
        puts "#{@failures} CHECK(S) FAILED"
        exit 1
      end
    end
  end
end

A = RouteCheck::Assertions

# --- Harness doubles -------------------------------------------------------

# Authentication is not under test; the route gate and transport handoff are.
class Net::SSH::Authentication::Session
  def authenticate(*_args)
    true
  end
end

# Records proxy handoffs and returns a fresh scripted in-memory SSH socket,
# replacing the real Proxy::Command#open (which would spawn a process).
$handoffs = []
Net::SSH::Proxy::Command.prepend(Module.new do
  def open(host, port, connection_options = nil)
    $handoffs << {
      proxy_class: self.class.name,
      template: command_line_template,
      host: host,
      port: port,
      config: connection_options && connection_options[:config]
    }
    Net::SSH::Test::Socket.new
  end
end)

class RecordingVerifier
  attr_reader :calls

  def initialize
    @calls = []
  end

  def verify(data)
    @calls << data
    true
  end

  def verify_signature(&block)
    block.call
  end
end

# A program-passed proxy that counts opens and fails the handoff on demand.
class RecordingProxy
  attr_reader :opens, :error

  def initialize(error = nil)
    @opens = 0
    @error = error
  end

  def open(host, port, _options = nil)
    @opens += 1
    raise @error if @error
    Net::SSH::Test::Socket.new
  end
end

def with_memory_transport
  Net::SSH::Test::Extensions::IO.with_test_extension { yield }
end

def write_config(content)
  file = Tempfile.create('route_approval_ssh_config')
  file.write(content)
  file.close
  file.path
end

MEMORY_KEX = {
  kex: 'test', host_key: 'ssh-rsa', encryption: '+none', hmac: '+none',
  append_all_supported_algorithms: true, logger: Logger.new(IO::NULL)
}.freeze

CONFIG_TWO_NAMES = <<~CFG
  Host svc-a
    HostName 10.0.0.10
    User deploy
    Port 2200
    ProxyJump ops@jump.internal:2201

  Host svc-b
    HostName 10.0.0.10
    User deploy
    Port 2200
    ProxyJump ops@jump.internal:2202

  Host svc-c
    HostName 10.0.0.10
    User deploy
    Port 2200
    ProxyJump ops@jump.internal:2203
CFG

# --- Scenario 1: two names, one target, different relay ports --------------
puts 'Scenario 1: two aliases map to the same target but use different jump ports'
config = write_config(CONFIG_TWO_NAMES)

route_a = Net::SSH.prepare_route('svc-a', 'deploy', config: config)
route_b = Net::SSH.prepare_route('svc-b', 'deploy', config: config)
route_c = Net::SSH.prepare_route('svc-c', 'deploy', config: config)

A.check('svc-a final target is 10.0.0.10:2200', route_a.host == '10.0.0.10' && route_a.port == 2200,
        "#{route_a.host}:#{route_a.port}")
A.check('svc-b final target is 10.0.0.10:2200', route_b.host == '10.0.0.10' && route_b.port == 2200)
A.check('both resolve as user deploy', route_a.user == 'deploy' && route_b.user == 'deploy')
A.check('svc-a jump is ops@jump.internal:2201',
        route_a.jumps.size == 1 && route_a.jumps.first.user == 'ops' &&
        route_a.jumps.first.host == 'jump.internal' && route_a.jumps.first.port == 2201,
        route_a.jumps.inspect)
A.check('svc-b jump is ops@jump.internal:2202',
        route_b.jumps.size == 1 && route_b.jumps.first.port == 2202, route_b.jumps.inspect)
A.check('svc-c jump is ops@jump.internal:2203', route_c.jumps.first.port == 2203)
A.check('config routes are Jump proxies', route_a.proxy.is_a?(Net::SSH::Proxy::Jump) &&
        route_b.proxy.is_a?(Net::SSH::Proxy::Jump))
A.check('the two routes have distinct canonical keys', route_a.canonical_key != route_b.canonical_key)
A.check('a target-only comparison would collide', route_a.target == route_b.target)

registry = Net::SSH::RouteApproval.new([route_a, route_b])
A.check('registry approves svc-a (port 2201)', registry.approved?(route_a))
A.check('registry approves svc-b (port 2202)', registry.approved?(route_b))
A.check('registry rejects svc-c (port 2203)', !registry.approved?(route_c))

hash_registry = Net::SSH::RouteApproval.new([
  { user: 'deploy', host: '10.0.0.10', port: 2200,
    jumps: [{ user: 'ops', host: 'jump.internal', port: 2201 }] },
  { user: 'deploy', host: '10.0.0.10', port: 2200,
    jumps: [{ user: 'ops', host: 'jump.internal', port: 2202 }] }
])
A.check('hand-written hash rules match the resolved routes',
        hash_registry.approved?(route_a) && hash_registry.approved?(route_b))
A.check('hash rules bind jump ports and reject 2203', !hash_registry.approved?(route_c))

# --- Scenario 2: in-memory happy path through Net::SSH.start ---------------
puts 'Scenario 2: approved routes connect over in-memory transport'
[['svc-a', route_a, 2201], ['svc-b', route_b, 2202]].each do |name, route, jump_port|
  $handoffs.clear
  verifier = RecordingVerifier.new
  conn = nil
  with_memory_transport do
    conn = Net::SSH.start(name, 'deploy', MEMORY_KEX.merge(
      config: config, route_approval: registry, verify_host_key: verifier
    ))
    transport = conn.transport
    A.check("#{name}: transport uses final host/port 10.0.0.10:2200",
            transport.host == '10.0.0.10' && transport.port == 2200,
            "#{transport.host}:#{transport.port}")
    A.check("#{name}: the caller host-identity verifier is the one selected",
            transport.host_key_verifier.equal?(verifier))
    A.check("#{name}: route-control options are not passed to the transport",
            !transport.options.key?(:route_approval) && !transport.options.key?(:route))
    A.check("#{name}: transport observed verify_host_key option",
            transport.options[:verify_host_key].equal?(verifier))
    conn.transport.close
  end

  handoff = $handoffs.first
  A.check("#{name}: exactly one proxy handoff to final target 10.0.0.10:2200",
          $handoffs.size == 1 && handoff[:host] == '10.0.0.10' && handoff[:port] == 2200,
          $handoffs.inspect)
  A.check("#{name}: the actual Jump template carries relay port #{jump_port}",
          handoff && handoff[:template].include?("-p #{jump_port}") &&
          handoff[:template].include?('-W %h:%p jump.internal'),
          handoff && handoff[:template])
  A.check("#{name}: no proxy process was started (in-memory socket used)",
          conn.transport.socket.is_a?(Net::SSH::Test::Socket))
end

# --- Scenario 3: unapproved routes exit before opening transport -----------
puts 'Scenario 3: unapproved routes stop before the transport opens'

$handoffs.clear
error_c = A.raises(Net::SSH::RouteNotApproved) do
  with_memory_transport do
    Net::SSH.start('svc-c', 'deploy', MEMORY_KEX.merge(config: config, route_approval: registry))
  end
end
A.check('svc-c error carries the rejected route', error_c&.route&.jumps&.first&.port == 2203)
A.check('svc-c never reached a proxy handoff', $handoffs.empty?, $handoffs.inspect)

memory_proxy = RecordingProxy.new
empty_registry = Net::SSH::RouteApproval.new([])
error_d = A.raises(Net::SSH::RouteNotApproved) do
  Net::SSH.start('internal.example', 'deploy', MEMORY_KEX.merge(
    config: false, proxy: memory_proxy, route_approval: empty_registry
  ))
end
A.check('program-passed proxy route is rejected by an empty (fail-closed) registry', !error_d.nil?)
A.check('the program-passed proxy was never opened', memory_proxy.opens.zero?, "opens=#{memory_proxy.opens}")

callable_approval = ->(route) { route.host == 'approved.example' }
error_e = A.raises(Net::SSH::RouteNotApproved) do
  Net::SSH.start('denied.example', 'deploy', MEMORY_KEX.merge(
    config: false, proxy: RecordingProxy.new, route_approval: callable_approval
  ))
end
A.check('a callable approval returning false raises RouteNotApproved', !error_e.nil?)

# --- Scenario 4: approved route but handshake/transport failure -----------
puts 'Scenario 4: an approved route\'s handshake error stays a handshake error'

failing_proxy = RecordingProxy.new(Net::SSH::Proxy::ConnectError.new('memory proxy refused'))
approved_via_proxy = Net::SSH::Route.resolve(
  'dead.internal', 'deploy', { config: false, proxy: failing_proxy }
)
proxy_registry = Net::SSH::RouteApproval.new([approved_via_proxy])
handshake_error = A.raises(Net::SSH::Proxy::ConnectError) do
  Net::SSH.start('dead.internal', 'deploy', MEMORY_KEX.merge(
    config: false, proxy: failing_proxy, route_approval: proxy_registry
  ))
end
A.check('the selected route\'s proxy ConnectError propagates',
        handshake_error.is_a?(Net::SSH::Proxy::ConnectError))
A.check('handshake error is not a RouteNotApproved',
        handshake_error && !handshake_error.is_a?(Net::SSH::RouteNotApproved))
A.check('the approved proxy was actually opened once (handshake stage reached)',
        failing_proxy.opens == 1, "opens=#{failing_proxy.opens}")

A.check('RouteNotApproved is a distinct Net::SSH::Exception family',
       Net::SSH::RouteNotApproved < Net::SSH::Exception &&
       !(Net::SSH::RouteNotApproved < Net::SSH::HostKeyError) &&
       !(Net::SSH::RouteNotApproved < Net::SSH::Proxy::Error))

strict_verifier = Net::SSH::Verifiers::Always.new
host_key_error = A.raises(Net::SSH::HostKeyUnknown) do
  strict_verifier.verify(
    key: nil, key_blob: nil, fingerprint: 'SHA256:memory',
    session: OpenStruct.new(host_keys: OpenStruct.new(empty?: true, host: 'mem.test'))
  )
end
A.check('strict host identity failure is HostKeyUnknown (handshake family)',
        host_key_error.is_a?(Net::SSH::HostKeyError))

# --- Scenario 5: prepare, approve, then change config -> pin the route -----
puts 'Scenario 5: after prepare+approve, a config change cannot switch the proxy'

pin_config = write_config(<<~CFG)
  Host svc-a
    HostName 10.0.0.10
    User deploy
    Port 2200
    ProxyJump ops@jump.internal:2201
CFG

prepared = Net::SSH.prepare_route('svc-a', 'deploy',
                                 config: pin_config, logger: Logger.new(IO::NULL))
pin_registry = Net::SSH::RouteApproval.new([prepared])
pin_registry.check!(prepared)
original_proxy = prepared.proxy
A.check('prepared route captured jump port 2201', prepared.jumps.first.port == 2201)
A.check('prepared route keeps the resolved Jump proxy object',
        prepared.proxy.object_id == original_proxy.object_id)

# Mutate the configuration file after the request was prepared and approved.
File.write(pin_config, <<~CFG)
  Host svc-a
    HostName 10.0.0.10
    User deploy
    Port 2200
    ProxyJump ops@jump.internal:2202
CFG

fresh_after_change = Net::SSH.prepare_route('svc-a', 'deploy',
                                           config: pin_config, logger: Logger.new(IO::NULL))
A.check('a fresh resolution after the change sees jump port 2202',
        fresh_after_change.jumps.first.port == 2202)
A.check('the old approval does not match the changed route (re-approval required)',
        !pin_registry.approved?(fresh_after_change))

$handoffs.clear
pinned_conn = nil
with_memory_transport do
  pinned_conn = prepared.start(
    MEMORY_KEX.merge(route_approval: pin_registry, verify_host_key: RecordingVerifier.new)
  )
  pinned_conn.transport.close
end
pinned_handoff = $handoffs.first
A.check('prepared.start after config change still used the approved 2201 proxy',
        pinned_handoff && pinned_handoff[:template].include?('-p 2201') &&
        !pinned_handoff[:template].include?('-p 2202'),
        pinned_handoff && pinned_handoff[:template])
A.check('the pinned transport options still reference the original Jump object',
        pinned_conn.transport.options[:proxy].object_id == original_proxy.object_id)

# The explicit :route snapshot branch must not re-read the config at all.
config_for_calls = 0
original_config_for = Net::SSH::Config.method(:for)
Net::SSH::Config.define_singleton_method(:for) do |*args, **kwargs|
  config_for_calls += 1
  original_config_for.call(*args, **kwargs)
end
$handoffs.clear
snapshot_conn = nil
with_memory_transport do
  snapshot_conn = Net::SSH.start('svc-a', 'deploy', MEMORY_KEX.merge(
    route: prepared, route_approval: pin_registry,
    config: pin_config, verify_host_key: :never
  ))
  snapshot_conn.transport.close
end
Net::SSH::Config.define_singleton_method(:for, original_config_for)
A.check(':route snapshot branch does not re-read ssh_config', config_for_calls.zero?,
        "Config.for called #{config_for_calls} time(s)")
snapshot_handoff = $handoffs.first
A.check(':route snapshot branch used the pinned 2201 route',
        snapshot_handoff && snapshot_handoff[:template].include?('-p 2201'),
        snapshot_handoff && snapshot_handoff[:template])

# A fresh start against the changed config with the old registry is rejected.
$handoffs.clear
A.raises(Net::SSH::RouteNotApproved) do
  with_memory_transport do
    Net::SSH.start('svc-a', 'deploy', MEMORY_KEX.merge(config: pin_config, route_approval: pin_registry))
  end
end
A.check('fresh start on the changed config is unapproved and never hands off',
        $handoffs.empty?)

# --- Scenario 6: the check is optional; plain connections still work -------
puts 'Scenario 6: without route_approval the historical path is unchanged'

$handoffs.clear
legacy_conn = nil
with_memory_transport do
  legacy_conn = Net::SSH.start('svc-a', 'deploy', MEMORY_KEX.merge(config: config))
  legacy_conn.transport.close
end
A.check('start without :route_approval connects over memory as before',
        !legacy_conn.nil? && $handoffs.size == 1)

# Literal direct path (no proxy, config disabled) with the transport layer
# captured by a lightweight double, proving the gate is not wired in unless
# an approval option is supplied.
captured = {}
default_ssh_port = Net::SSH::Transport::Session::DEFAULT_PORT
fake_transport_class = Class.new do
  attr_reader :host, :port, :options

  define_method(:initialize) do |host, options|
    @host = host
    @port = options[:port] || default_ssh_port
    @options = options
    captured[:transport] = self
  end

  def close; end
  def closed?; true; end
end
fake_auth_class = Class.new do
  def initialize(_transport, _options); end
  def authenticate(*_args); true; end
end
fake_connection_class = Class.new do
  attr_reader :transport

  def initialize(transport, _options)
    @transport = transport
  end

  def closed?; true; end
  def close; end
end
original_transport_session = Net::SSH::Transport::Session
original_auth_session = Net::SSH::Authentication::Session
original_connection_session = Net::SSH::Connection::Session
Net::SSH::Transport.const_set(:Session, fake_transport_class)
Net::SSH::Authentication.const_set(:Session, fake_auth_class)
Net::SSH::Connection.const_set(:Session, fake_connection_class)
begin
  direct_conn = Net::SSH.start('direct.internal', 'ops', config: false)
  A.check('direct start without approval reaches Transport::Session with the raw host',
          captured[:transport]&.host == 'direct.internal' && captured[:transport]&.port == 22)
  A.check('direct transport options contain no route-control keys',
          captured[:transport].options[:route_approval].nil? &&
          captured[:transport].options[:route].nil?)
  A.check('direct start returns the connection layer built on the captured transport',
          direct_conn.is_a?(fake_connection_class) && direct_conn.transport == captured[:transport])
ensure
  Net::SSH::Transport.const_set(:Session, original_transport_session)
  Net::SSH::Authentication.const_set(:Session, original_auth_session)
  Net::SSH::Connection.const_set(:Session, original_connection_session)
end

A.summary
