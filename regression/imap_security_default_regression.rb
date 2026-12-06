# frozen_string_literal: true

# Regression harness: prove which connections are actually affected when a
# Net::IMAP security default is upgraded.
#
# The value a connection receives can come from three different places:
#
#   1. a fixed (version-pinned) default  -> Config[0.4]
#   2. inheritance from the parent       -> Config.global
#   3. an explicit instance override     -> client.config.attr = ...
#
# Identical values before a restart do not imply the same *source*.  This
# harness drives REAL Net::IMAP connections (real greeting + receiver thread)
# over an in-process Socket.pair, so no TCP port has to be bound.  It records,
# for every connection, both:
#
#   * the configuration SOURCE  (pinned default / inherited / explicit)
#   * the effective VALUE the live connection actually receives
#
# and then separates what the OLD (already-open) connection keeps observing
# from what a NEW connection picks up after the parent default changed and one
# config was reset to inheritance.

require "net/imap"
require "socket"

# ---------------------------------------------------------------------------
# In-process IMAP peer.  One socket end is handed to the real Net::IMAP client;
# the other end is driven here, sending a greeting and tagged OK responses.
# ---------------------------------------------------------------------------
class FakePeer
  attr_reader :greeting, :commands

  def initialize(greeting: "* OK fake imap ready\r\n")
    @client_io, @server_io = Socket.pair(:UNIX, :STREAM)
    @greeting = greeting
    @commands = []
    @thread = Thread.new { serve }
    @thread.report_on_exception = false
  end

  attr_reader :client_io

  def join
    @thread.join
  end

  private

  def serve
    @server_io.write(greeting)
    until @server_io.closed?
      line = @server_io.gets or break
      @commands << line
      tag = line.split(/\s+/).first
      if line =~ /\ALOGOUT\b|\sLOGOUT\b/
        @server_io.write "* BYE fake imap logging out\r\n"
        @server_io.write "#{tag} OK LOGOUT completed\r\n"
        break
      else
        @server_io.write "#{tag} OK done\r\n"
      end
    end
  rescue IOError, Errno::EPIPE, Errno::ECONNRESET
    # peer closed
  ensure
    @server_io.close unless @server_io.closed?
  end
end

# Net::IMAP client that connects over the supplied (already connected) socket
# instead of calling Socket.tcp.  Everything else is the real Net::IMAP.  It
# also records the open_timeout the real tcp_socket would have handed to
# Socket.tcp at connect time, to expose connect-time option timing.
class PipeIMAP < Net::IMAP
  CONNECT_LOG = []

  def self.reset_connect_log!; CONNECT_LOG.clear end

  def initialize(io, label:, **kwargs)
    @pipe_io = io
    @label = label
    super("pipe.test", port: 0, **kwargs)
  end

  private def tcp_socket(_host, _port)
    # Same expression Net::IMAP#tcp_socket uses for :connect_timeout.
    CONNECT_LOG << { label: @label, at_connect_open_timeout: open_timeout }
    @pipe_io
  end
end

# ---------------------------------------------------------------------------
# Small assertion helper (the gem's test/unit framework is unavailable here).
# ---------------------------------------------------------------------------
module Check
  @failures = []
  class << self
    attr_reader :failures
  end

  def self.check(label, actual, expected)
    if actual == expected
      puts "    PASS  #{label}: #{actual.inspect}"
    else
      @failures << "#{label}: expected #{expected.inspect}, got #{actual.inspect}"
      puts "    FAIL  #{label}: expected #{expected.inspect}, got #{actual.inspect}"
    end
  end

  def self.summary
    if @failures.empty?
      puts "\nALL CHECKS PASSED (#{@failures.size} failures)"
      true
    else
      puts "\n#{@failures.size} CHECK(S) FAILED:"
      @failures.each { puts "  - #{_1}" }
      false
    end
  end
end

# ---------------------------------------------------------------------------
# Reporting helpers: distinguish source from effective value.
# ---------------------------------------------------------------------------
# Walk the inheritance chain to the config that actually supplies the value,
# distinguishing a frozen version-pinned default from a live parent override.
def provider_of(config, attr)
  return [config, "explicit on this config"] unless config.inherited?(attr)
  node = config
  node = node.parent while node.parent && node.inherited?(attr)
  if node.equal?(Net::IMAP::Config.global)
    [node, "inherited <- Config.global (live parent)"]
  elsif named_version_config?(node)
    [node, "fixed version default #{node_id(node)}"]
  else
    [node, "inherited <- #{node_id(node)}"]
  end
end
def named_version_config?(config)
  Net::IMAP::Config.version_defaults.values.any? { _1.equal?(config) } ||
    config.equal?(Net::IMAP::Config.default)
end

def node_id(config)
  if config.equal?(Net::IMAP::Config.global) then "Config.global"
  elsif config.equal?(Net::IMAP::Config.default) then "Config.default"
  elsif (entry = Net::IMAP::Config.version_defaults.find { |_, v| v.equal?(config) })
    "Config[#{version_label(entry.first)}]"
  else
    "custom parent"
  end
end

def source_of(config, attr)
  _node, label = provider_of(config, attr)
  label
end

# Render version keys (stored as Rational) as x.y, keep symbol names as-is.
def version_label(key)
  key.is_a?(Numeric) ? "%0.1f" % key.to_f : key.inspect
end

# Snapshot the full provenance (source category + provider + effective value).
def provenance(config, attr)
  provider, label = provider_of(config, attr)
  category =
    if !config.inherited?(attr)            then :explicit
    elsif named_version_config?(provider) then :fixed_default
    else                                       :inherited
    end
  {
    inherited: config.inherited?(attr),
    category:  category,
    provider:  category == :explicit ? "this config" : node_id(provider),
    source:    label,
    value:     config.public_send(attr),
  }
end

def open_connection(label, config_or_version, **opts)
  peer = FakePeer.new
  imap = PipeIMAP.new(peer.client_io, label: label, config: config_or_version, **opts)
  @sequence += 1
  seq = @sequence
  puts "  [connection ##{seq}] #{label}: greeting=#{imap.greeting.name} " \
       "state=#{imap.connection_state.to_sym} tls=#{imap.tls_socket?}"
  [peer, imap]
end

# ===========================================================================
# The security-relevant attribute under test.  max_response_size is a genuine
# security control (caps how much memory a malicious server response can force
# the client to allocate) and it has different versioned defaults:
#
#   Config[0.4].max_response_size # => nil   (legacy: no limit)
#   Config[:current]              # => 512 MiB
#
# open_timeout is tracked too, to show an attribute that stays explicitly
# overridden on one config while another attribute on the same config is reset.
# ===========================================================================
ATTRS = %i[max_response_size open_timeout].freeze
LEGACY_LIMIT   = nil                       # pre-hardening behaviour (no cap)
HARDENED_LIMIT = 1 << 20                   # new parent default: 1 MiB
OLD_TIMEOUT    = 30
NEW_TIMEOUT    = 10
EXPLICIT_LIMIT = 4096                      # instance hard override
EXPLICIT_TIMEOUT = 7

@sequence = 0
PipeIMAP.reset_connect_log!
global = Net::IMAP::Config.global
global.reset

# --- Establish the "before restart" parent defaults -------------------------
global.update(max_response_size: LEGACY_LIMIT, open_timeout: OLD_TIMEOUT)

puts "=" * 78
puts "PHASE 0 - parent (Config.global) baseline BEFORE the security upgrade"
puts "=" * 78
puts "  global.max_response_size = #{global.max_response_size.inspect}"
puts "  global.open_timeout       = #{global.open_timeout.inspect}"
puts "  Config[0.4].max_response_size = #{Net::IMAP::Config[0.4].max_response_size.inspect} (fixed legacy default)"
puts "  Config[:current].max_response_size = #{Net::IMAP::Config[:current].max_response_size.inspect}"

# --- Three small configs: one of each path ---------------------------------
# A) OLD/FIXED: version-pinned.  Its values are frozen on the version default;
#    only DEFAULT_TO_INHERIT attrs (debug) still reach Config.global.
# B) INHERITED: no local assignment; everything is read from Config.global.
# C) EXPLICIT:  local overrides win over the parent.
configs = {
  "A pinned (config: 0.4)"      => Net::IMAP::Config.new(Net::IMAP::Config[0.4]),
  "B inherited (no overrides)"  => Net::IMAP::Config.new(global),
  "C explicit override"         => Net::IMAP::Config.new(
    global, max_response_size: EXPLICIT_LIMIT, open_timeout: EXPLICIT_TIMEOUT
  ),
}

puts
puts "=" * 78
puts "PHASE 1 - start all three configs and record SOURCE + received VALUE"
puts "=" * 78

phase1_provenance = {}
connections = {}
configs.each do |label, cfg|
  puts "\n#{label}"
  ATTRS.each do |attr|
    p = provenance(cfg, attr)
    phase1_provenance[[label, attr]] = p
    puts "    source: %-45s value: %p" % [p[:source], p[:value]]
  end
  peer, imap = open_connection(label, cfg)
  connections[label] = { peer: peer, imap: imap, config: cfg }
end

# What each LIVE, already-open connection actually receives right now.
puts
puts "values received by the OPEN connections (effective, post-handshake):"
connections.each do |label, c|
  imap = c[:imap]
  puts "  %-26s max_response_size=%p open_timeout=%p" % [
    label, imap.max_response_size, imap.open_timeout
  ]
end

# --- Assert the phase-1 provenance ------------------------------------------
puts
puts "phase-1 checks:"
a = configs["A pinned (config: 0.4)"]
b = configs["B inherited (no overrides)"]
c = configs["C explicit override"]

prov_a = provenance(a, :max_response_size)
prov_b = provenance(b, :max_response_size)
prov_c = provenance(c, :max_response_size)

Check.check("A pin resolves to a FIXED version default (not Config.global)",
            prov_a[:category], :fixed_default)
Check.check("A's provider is the frozen Config[0.4]",
            prov_a[:provider], "Config[0.4]")
Check.check("A pinned value is the legacy nil default",
            a.max_response_size, LEGACY_LIMIT)
Check.check("B resolves via INHERITANCE from the live parent",
            prov_b[:category], :inherited)
Check.check("B's provider is Config.global", prov_b[:provider], "Config.global")
Check.check("B sees the parent's legacy nil", b.max_response_size, LEGACY_LIMIT)
Check.check("C carries an EXPLICIT local override",
            prov_c[:category], :explicit)
Check.check("C keeps its explicit cap", c.max_response_size, EXPLICIT_LIMIT)
Check.check("C explicitly overrides open_timeout", c.inherited?(:open_timeout), false)
Check.check("C explicit open_timeout", c.open_timeout, EXPLICIT_TIMEOUT)

# Note B and A currently resolve to the SAME value (nil), despite different
# sources.  This is the "looks identical before restart" trap.
puts
puts "NOTE: A and B both report max_response_size=nil right now, but A is a"
puts "      fixed version default whereas B only inherits nil from the parent."

# ===========================================================================
# PHASE 2 - change the parent defaults and reset one config to inheritance.
# The OLD connections stay open the whole time.
# ===========================================================================
puts
puts "=" * 78
puts "PHASE 2 - upgrade the PARENT default; reset C's max_response_size"
puts "=" * 78
global.update(max_response_size: HARDENED_LIMIT, open_timeout: NEW_TIMEOUT)
puts "  global.max_response_size = #{global.max_response_size.inspect} (was #{LEGACY_LIMIT.inspect})"
puts "  global.open_timeout       = #{global.open_timeout.inspect} (was #{OLD_TIMEOUT.inspect})"

removed = c.reset(:max_response_size)
puts "  C.reset(:max_response_size) -> removed local value #{removed.inspect}; now inherits"
# open_timeout on C is deliberately left explicit.

puts
puts "provenance AFTER the parent change + reset (config objects, no reconnect yet):"
configs.each do |label, cfg|
  ATTRS.each do |attr|
    p = provenance(cfg, attr)
    puts "  %-26s %-18s source: %-42s value: %p" % [
      label, attr, p[:source], p[:value]
    ]
  end
end

# --- What the still-OPEN (old) connections observe now ----------------------
#
# Config lookup is dynamic for *inherited* attributes (the reader re-reads
# client.max_response_size per response), but an explicit/fixed local value is
# a snapshot that does not move.
puts
puts "values the OLD, still-open connections now report:"
connections.each do |label, cc|
  imap = cc[:imap]
  puts "  %-26s max_response_size=%p open_timeout=%p" % [
    label, imap.max_response_size, imap.open_timeout
  ]
end

puts
puts "phase-2 checks (old connections vs new parent default):"
Check.check("A pinned OLD connection keeps legacy nil (fixed default unaffected)",
            connections["A pinned (config: 0.4)"][:imap].max_response_size,
            LEGACY_LIMIT)
Check.check("B inherited OLD connection now reads the hardened parent value",
            connections["B inherited (no overrides)"][:imap].max_response_size,
            HARDENED_LIMIT)
Check.check("C OLD connection's reset attr now reads the hardened parent value",
            connections["C explicit override"][:imap].max_response_size,
            HARDENED_LIMIT)
Check.check("C OLD connection keeps the still-explicit open_timeout",
            connections["C explicit override"][:imap].open_timeout,
            EXPLICIT_TIMEOUT)

# Data-path proof: the inherited OLD connection does not need a reconnect.
# ResponseReader re-reads client.max_response_size for every response, so the
# next response it consumes is already bounded by the new parent default.
b_imap = connections["B inherited (no overrides)"][:imap]
b_peer = connections["B inherited (no overrides)"][:peer]
before_reader = b_imap.instance_variable_get(:@reader)
                       .instance_variable_get(:@max_response_size)
b_peer.instance_variable_get(:@server_io)
       .write "* SEEN 0\r\n"
deadline = Time.now + 2
loop do
  seen = b_imap.responses("SEEN", &:size)
  break if seen && seen >= 1
  raise "timed out waiting for post-change response" if Time.now > deadline
  sleep 0.005
end
after_reader = b_imap.instance_variable_get(:@reader)
                      .instance_variable_get(:@max_response_size)
puts
puts "data-path check on OPEN inherited connection B:"
puts "  reader limit while idle before new response : #{before_reader.inspect}"
puts "  reader limit after consuming a new response  : #{after_reader.inspect}"
Check.check("inherited reader applies the new limit on the NEXT response (no reconnect)",
            after_reader, HARDENED_LIMIT)

# ===========================================================================
# PHASE 3 - open NEW connections.  This is the point at which every path is
# (re)evaluated: fixed defaults stay fixed, inheritance resolves to the NEW
# parent value, surviving explicit overrides still win.
# ===========================================================================
puts
puts "=" * 78
puts "PHASE 3 - open NEW connections and capture what they are built with"
puts "=" * 78

new_connections = {}
configs.each do |label, cfg|
  peer, imap = open_connection("#{label} (new)", cfg)
  new_connections[label] = { peer: peer, imap: imap }
end

puts
puts "NEW connection effective values:"
rows = configs.keys.map do |label|
  imap = new_connections[label][:imap]
  [label, imap.max_response_size, imap.open_timeout]
end
rows.each do |label, mrs, ot|
  puts "  %-30s max_response_size=%p open_timeout=%p" % [label, mrs, ot]
end

puts
puts "phase-3 checks (new connections):"
Check.check("NEW A pinned still gets legacy nil (version pin never follows parent)",
            new_connections["A pinned (config: 0.4)"][:imap].max_response_size,
            LEGACY_LIMIT)
Check.check("NEW B inherited gets the hardened parent value",
            new_connections["B inherited (no overrides)"][:imap].max_response_size,
            HARDENED_LIMIT)
Check.check("NEW C (reset attr) gets the hardened parent value",
            new_connections["C explicit override"][:imap].max_response_size,
            HARDENED_LIMIT)
Check.check("NEW C still gets its surviving explicit open_timeout",
            new_connections["C explicit override"][:imap].open_timeout,
            EXPLICIT_TIMEOUT)
Check.check("NEW B open_timeout follows the new parent timeout",
            new_connections["B inherited (no overrides)"][:imap].open_timeout,
            NEW_TIMEOUT)

# Connect-time timing: open_timeout is consumed inside tcp_socket while the
# connection is established.  An already-open connection never re-runs that
# path, so a changed open_timeout only reaches a brand-new connection.
puts
puts "connect-time open_timeout actually handed to Socket.tcp(:connect_timeout):"
PipeIMAP::CONNECT_LOG.each do |entry|
  puts "  %-30s open_timeout at connect=%p" % [entry[:label], entry[:at_connect_open_timeout]]
end
connect_at = ->(substring) {
  PipeIMAP::CONNECT_LOG.select { |e| e[:label].include?(substring) }
                         .map { |e| e[:at_connect_open_timeout] }
}
Check.check("B first connect used the OLD parent open_timeout",
            connect_at.("B inherited").first, OLD_TIMEOUT)
Check.check("B reconnect used the NEW parent open_timeout",
            connect_at.("B inherited").last, NEW_TIMEOUT)
Check.check("A connect open_timeout stays pinned at the version default",
            connect_at.("A pinned").uniq, [30])
Check.check("C connect open_timeout always uses the surviving explicit value",
            connect_at.("C explicit").uniq, [EXPLICIT_TIMEOUT])

# --- Clean shutdown of every connection -------------------------------------
(connections.values + new_connections.values).each do |cc|
  cc[:imap].logout!
  cc[:peer].join
end

# --- Final summary table -----------------------------------------------------
puts
puts "=" * 78
puts "SUMMARY - source vs effective value (history vs after the upgrade)"
puts "=" * 78
header = "%-26s %-18s %-14s %-13s %-14s %-14s" % [
  "config path", "attribute", "source", "provider", "OLD conn saw", "NEW conn gets"
]
puts header
puts "-" * header.length
configs.each do |label, cfg|
  ATTRS.each do |attr|
    old_v = connections[label][:imap].public_send(attr)
    new_v = new_connections[label][:imap].public_send(attr)
    prov = provenance(cfg, attr)
    puts "%-26s %-18s %-14s %-13s %-14p %-14p" % [
      label, attr, prov[:category], prov[:provider], old_v, new_v
    ]
  end
end

puts
ok = Check.summary
exit(ok ? 0 : 1)
