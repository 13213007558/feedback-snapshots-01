# frozen_string_literal: true

# Pre-flight audit of the address Rackup finally hands to its handler.
#
# This file is deliberately self-contained: it only needs the local rackup
# library and the rack gem, never opens a socket, and never binds a port.
# A recording handler stands in for the real server handler and captures the
# exact (Host, Port) pair that Rackup::Server#start would have delivered.
#
# Run it:
#
#   ruby examples/listen_audit/listen_audit.rb
#
# The audit has two parts:
#   1. Baseline pre-flight: everything that can be settled without starting.
#   2. Live dry runs: a fake handler records the address for each override
#      path, including a post-config re-selection and approval staleness.

require 'socket'
require 'stringio'
require 'tmpdir'

$LOAD_PATH.unshift File.expand_path('../../lib', __dir__)
require 'rackup'
require 'rack/builder'

module ListenAudit
  # Address that a pre-launch review has already signed off on.
  Approval = Struct.new(:host, :port, :note, keyword_init: true) do
    def covers?(host, port)
      self.host == host && self.port.to_i == port.to_i
    end

    def to_s
      "#{host}:#{port} (#{note})"
    end
  end

  # Raised if anything in this audit ever tries to actually open a socket.
  # The whole point of the audit is to prove no listener is created.
  class SocketForbidden < StandardError; end

  # Run a block with every socket entry point neutered. A real handler
  # (WEBrick/Puma/...) binds through Class#new -> #initialize or .open;
  # the recording handler uses none of them, so a clean run proves zero
  # listeners. The real methods are restored afterwards, even on failure.
  module Guard
    GUARDED_CLASSES = [
      Socket, IPSocket, TCPSocket, TCPServer, UDPSocket,
      UNIXSocket, UNIXServer
    ].freeze
    private_constant :GUARDED_CLASSES

    def self.without_binding
      saved = GUARDED_CLASSES.map do |klass|
        own = klass.private_method_defined?(:initialize, false) ||
              klass.method_defined?(:initialize, false)
        original = own ? klass.instance_method(:initialize) : nil
        [klass, own, original]
      end

      GUARDED_CLASSES.each do |klass|
        # Class#new invokes #initialize, so replacing it blocks every
        # TCPServer.new/UDPSocket.new/Socket.new bind attempt.
        klass.define_method(:initialize) do |*_args, **_kwargs|
          raise SocketForbidden, "blocked #{klass}#initialize during pre-flight"
        end

        # .open is a class-level shortcut that never touches our #initialize.
        klass.singleton_class.define_method(:open) do |*_args, **_kwargs|
          raise SocketForbidden, "blocked #{klass}.open during pre-flight"
        end
      end

      yield
    ensure
      saved.each do |klass, own, original|
        if own
          klass.define_method(:initialize, original)
        else
          # IPSocket inherits #initialize; removing the guard we added warns,
          # but is the correct way to expose the inherited method again.
          without_warnings { klass.remove_method(:initialize) }
        end
        # We always define .open on the class itself, so it is always removable.
        klass.singleton_class.remove_method(:open)
      end
    end

    def self.without_warnings
      previous = $VERBOSE
      $VERBOSE = nil
      yield
    ensure
      $VERBOSE = previous
    end
  end

  # A handler that records instead of serving. It implements the exact
  # contract Rackup::Server#start relies on: run(app, **options) plus an
  # optional #shutdown used by the INT trap.
  class RecordingHandler
    Call = Struct.new(:app_class, :host, :port, :raw_options, :reselected,
                      keyword_init: true)

    class << self
      def calls
        @calls ||= []
      end

      def reset!
        @calls = []
      end

      def last
        calls.last
      end

      # Mirror Rackup::Handler::WEBrick.run's address re-selection line for
      # line, so the recorded value is what a concrete WEBrick would bind:
      #
      #   if !options[:BindAddress] || options[:Host]
      #     options[:BindAddress] = options.delete(:Host) || default_host
      #   end
      #   options[:Port] ||= 8080
      def run(app, **options)
        host = options[:Host]
        port = options[:Port]

        bind_address = options[:BindAddress]
        if bind_address.nil? || !host.nil?
          bind_address = host || default_host
        end
        reselected = {
          Host: host,
          Port: port || 8080,
          BindAddress: bind_address,
        }

        calls << Call.new(
          app_class: app.class,
          host: host,
          port: port,
          raw_options: options.dup,
          reselected: reselected
        )

        calls.last
      end

      def shutdown; end

      def default_host
        (ENV['RACK_ENV'] || 'development') == 'development' ? 'localhost' : nil
      end
    end
  end

  # A second recording handler used to demonstrate re-resolving a registered
  # handler name after the configuration file has been read.
  class AltHandler < RecordingHandler; end

  class Runner
    def initialize(output: $stdout)
      @output = output
      @app = ->(_env) { [200, {}, ['ok']] }
    end

    def run
      register_handlers
      @output.puts preflight_report
      @output.puts live_demo_report
      @output.puts summary
    end

    private

    def register_handlers
      Rackup::Handler.register(:recording, RecordingHandler)
      Rackup::Handler.register(:recording_alt, AltHandler)
    end

    # ---- Part 1: baseline pre-flight -------------------------------------

    def preflight_report
      lines = []
      lines << banner('PART 1 — BASELINE PRE-FLIGHT (no process start, no socket)')
      lines << 'Settings that can be settled by reading code/config only:'
      lines << ''
      lines << static_rows
      lines << ''
      lines << 'Settings that stay open until launch — verify again at start:'
      lines << ''
      lines << runtime_rows
      lines << ''
      lines << magic_comment_finding
      lines.join("\n")
    end

    def static_rows
      dev_default = with_rack_env(nil) { Rackup::Server.new.default_options }
      prod_default = with_rack_env('production') { Rackup::Server.new.default_options }

      rows = [
        ['default Host (development)', dev_default[:Host].inspect,
         'Server#default_options; RACK_ENV unset/development'],
        ['default Port (development)', dev_default[:Port].inspect,
         'Server#default_options, fixed 9292'],
        ['default Host (RACK_ENV=production)', prod_default[:Host].inspect,
         'default_options flips to 0.0.0.0 outside development'],
        ['default Port (any environment)', prod_default[:Port].inspect,
         'port never changes with environment'],
        ['CLI -o/--host maps to', ':Host',
         'Server::Options parser (string value)'],
        ['CLI -p/--port maps to', ':Port',
         'Server::Options parser (string value, not Integer)'],
        ['CLI config path maps to', ':config',
         'last positional ARGV entry, expanded to absolute path'],
        ['merge rule (ARGV path)', 'default_options.merge(parsed)',
         'Server#options; CLI keys overwrite defaults'],
        ['merge rule (options hash path)', 'no defaults merged at all',
         'Server#options with @use_default_options=false'],
      ]

      format_rows(rows)
    end

    def runtime_rows
      rows = [
        ['selected handler class', "Handler.get(:server) || Handler.default",
         'resolved lazily in Server#server at start'],
        ['Handler.default when no -s', 'puma → falcon → webrick',
         'first installed gem wins; LoadError if none present'],
        ['RACKUP_HANDLER / RACK_HANDLER', 'env override of default pick',
         'only read inside Handler.default at start'],
        ['handler-local re-selection', 'WEBrick: BindAddress + Port||8080',
         'inside Handler#run, after Server hands options over'],
        ['OS permission to bind', 'not knowable statically',
         'sandbox/privileges can reject even a correct address'],
        ['CGI handler', 'ignores Host/Port entirely',
         'serves one stdio request; address options are dead keys'],
      ]

      format_rows(rows)
    end

    def magic_comment_finding
      Dir.mktmpdir('listen_audit') do |dir|
        path = File.join(dir, 'legacy.ru')
        File.write(path, "#\\ -p 4567 -o 0.0.0.0\nrun ->(e) { [200, {}, []] }\n")
        begin
          Rack::Builder.parse_file(path)
          result = 'unexpectedly accepted (older Rack allowed it)'
        rescue RuntimeError => e
          result = "REJECTED at config load: #{e.message}"
        end
        [
          'Legacy config.ru first-line magic comment (#\\ -p/-o):',
          "  #{result}",
          '  => it cannot override Host/Port on Rack 3; treat any approved',
          '     address derived from it as stale and re-approve explicitly.'
        ].join("\n")
      end
    end

    # ---- Part 2: live dry runs -------------------------------------------

    def live_demo_report
      RecordingHandler.reset!
      lines = [banner('PART 2 — LIVE DRY RUNS (recording handler, zero bound ports)')]

      lines << section('A. Defaults win: no override supplied (ARGV path)')
      lines.concat(demo_defaults)
      lines << ''

      lines << section('B. CLI options override defaults (real ARGV parse)')
      lines.concat(demo_cli_override)
      lines << ''

      lines << section('C. Options hash overrides (programmatic Server.start path)')
      lines.concat(demo_hash_override)
      lines << ''

      lines << section('D. Config file cannot set the address (Rack 3 builder isolation)')
      lines.concat(demo_config_isolation)
      lines << ''

      lines << section('E. Post-config handler re-selection and approval staleness')
      lines.concat(demo_reselect_with_approvals)
      lines << ''

      lines << guard_proof
      lines.join("\n")
    end

    def demo_defaults
      # -b supplies the app inline so no config.ru is needed; no -o/-p given,
      # so Host/Port fall through to default_options unchanged.
      argv = ['-s', 'recording', '-b', 'run ->(e){[200,{},[]]}']
      capture = start_via_argv(argv)
      [
        "  argv: #{argv.join(' ')}",
        record_line(capture, source: 'default_options (RACK_ENV=development)'),
        "  delivered Host=#{capture.host.inspect} Port=#{capture.port.inspect}",
      ]
    end

    def demo_cli_override
      argv = ['-s', 'recording', '-o', '10.0.0.8', '-p', '4100', '-b', 'run ->(e){[200,{},[]]}']
      capture = start_via_argv(argv)
      [
        "  argv: #{argv.join(' ')}",
        record_line(capture, source: 'Server::Options (-o/-p), merged over defaults'),
        "  delivered Host=#{capture.host.inspect} Port=#{capture.port.inspect} " \
          "(note Port is the String '4100')",
      ]
    end

    def demo_hash_override
      capture = Guard.without_binding do
        Rackup::Server.new(
          server: :recording,
          app: @app,
          Host: '192.168.10.20',
          Port: 8443
        ).start
      end
      [
        record_line(capture, source: 'explicit options hash (defaults suppressed)'),
        "  delivered Host=#{capture.host.inspect} Port=#{capture.port.inspect}",
      ]
    end

    def demo_config_isolation
      Dir.mktmpdir('listen_audit') do |dir|
        config = File.join(dir, 'app.ru')
        File.write(config, "run ->(e) { [200, {}, []] }\n")

        # Builder-level options stay inside the builder; Server never sees them.
        built = Rack::Builder.new(Host: '1.2.3.4', Port: 9999) { run @app }
        isolated = built.options.inspect

        server = Rackup::Server.new(server: :recording, config: config,
                                    Host: '127.0.0.1', Port: 7001)
        capture = Guard.without_binding { server.start }
        [
          "  builder-local options never reach Server: #{isolated}",
          record_line(capture, source: 'Server Host/Port; config.ru only builds the app'),
          "  delivered Host=#{capture.host.inspect} Port=#{capture.port.inspect}",
        ]
      end
    end

    def demo_reselect_with_approvals
      # Approvals collected before the run, e.g. from an earlier review ticket.
      approvals = [
        Approval.new(host: 'localhost', port: 9292, note: 'first-run default approval'),
      ]

      builder = 'run ->(e){[200,{},[]]}'

      # First run: same registered handler, plain default address.
      first = start_via_argv(['-s', 'recording', '-b', builder])

      # After the config is read, the address is re-selected on the *same*
      # registered handler name (no new handler registered, no process spawned).
      second = start_via_argv(['-s', 'recording', '-o', '10.0.0.8', '-p', '4100',
                               '-b', builder])
      effective = second.reselected

      # Re-resolve by name exactly as Server#server does, proving the name
      # recorded before config load still resolves to the same class afterwards.
      resolved = Rackup::Handler.get(:recording)
      alt_resolved = Rackup::Handler.get(:recording_alt)

      first_ok = approvals.any? { |a| a.covers?(first.host, first.port) }
      second_ok = approvals.any? { |a| a.covers?(second.host, second.port) }
      effective_ok = approvals.any? { |a| a.covers?(effective[:BindAddress], effective[:Port]) }

      lines = []
      lines << "  registered name :recording      resolves to #{resolved.name}"
      lines << "  registered name :recording_alt  resolves to #{alt_resolved.name}"
      lines << "  run 1 delivered pair  : #{first.host}:#{first.port}"
      lines << "    covered by existing approval? #{first_ok ? 'yes' : 'no'}"
      lines << "  run 2 delivered pair  : #{second.host}:#{second.port} (re-selected on same handler)"
      lines << "  handler re-selected   : BindAddress=#{effective[:BindAddress].inspect} " \
               "Port=#{effective[:Port]} (WEBrick-style derivation)"
      lines << "  old approval #{approvals.first} still usable for run 2? " \
               "#{second_ok ? 'yes' : 'NO — stale, fresh sign-off required'}"
      lines << "  approval covers re-selected address? #{effective_ok ? 'yes' : 'no'}"
      lines
    end

    def guard_proof
      proof = Guard.without_binding do
        begin
          TCPServer.new('127.0.0.1', 0)
          'FAIL: socket construction was not blocked'
        rescue SocketForbidden
          'TCPServer.new blocked — confirmed no listener can be created'
        end
      end
      "Binding guard: #{proof}."
    end

    # ---- helpers ----------------------------------------------------------

    def start_via_argv(argv)
      original_argv = ARGV.dup
      original_env = ENV.to_h
      ARGV.replace(argv)
      Guard.without_binding { Rackup::Server.new.start }
    ensure
      ARGV.replace(original_argv)
      ENV.replace(original_env)
      RecordingHandler.last
    end

    def with_rack_env(value)
      original = ENV['RACK_ENV']
      value.nil? ? ENV.delete('RACK_ENV') : ENV['RACK_ENV'] = value
      yield
    ensure
      original.nil? ? ENV.delete('RACK_ENV') : ENV['RACK_ENV'] = original
    end

    def record_line(call, source:)
      "  handler recorded host=#{call.host.inspect} port=#{call.port.inspect} " \
        "app=#{call.app_class} [source: #{source}]"
    end

    def banner(text)
      ['=' * text.length, text, '=' * text.length].join("\n")
    end

    def section(text)
      "-- #{text}"
    end

    def format_rows(rows)
      width = rows.map { |row| row[0].length }.max
      rows.map { |name, value, why| "  #{name.ljust(width)}  #{value.ljust(34)} # #{why}" }
    end

    def summary
      recorded = RecordingHandler.calls.length
      [
        banner('SUMMARY'),
        "Dry runs recorded: #{recorded}; sockets opened: 0 (guarded).",
        'Pre-flight settles defaults/parser/merge rules; the final bind address',
        'is only provable at start, so re-check it against approvals then.',
      ].join("\n")
    end
  end
end

if $PROGRAM_NAME == __FILE__
  ListenAudit::Runner.new.run
end
