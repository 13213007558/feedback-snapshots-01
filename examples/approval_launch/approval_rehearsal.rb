# frozen_string_literal: true

# Approval-policy rehearsal for the real Rackup startup path.
#
# This script is the acceptance drill for Rackup::Approval:
#
#   * two temporary config.ru files are created from one harmless base and
#     differ ONLY by an appended marker comment (version v1 vs. a normal
#     deployment replacement v2);
#   * two local handler doubles are written as real handler files under a
#     temporary load path (approved_echo / blocked_echo) and record callbacks
#     instead of serving, so no port is ever bound;
#   * every drill drives the genuine Rackup::Server path (OptionParser ->
#     Rackup::Server#start -> config gate -> Rack::Builder.parse_file ->
#     handler resolution/gate -> handler.run);
#   * an ordered callback log records, separately:
#       - config execution   (wrapper around Rack::Builder.parse_file),
#       - handler loading    (wrapper around Rackup::Handler.get plus the
#                             load callback inside each local double file),
#       - the real run call  (the double's self.run callback),
#     together with the Approval policy gate events.
#
# The three required drills are:
#   1. valid approval: v1 config + explicitly selected approved handler,
#      every callback fires in order and run is invoked;
#   2. ordinary version replacement: the approved path is replaced with the
#      v2-marked config; the launch stops at the config gate BEFORE execution;
#   3. default candidate not on the approval list: RACKUP_HANDLER points at
#      the unapproved double; the handler selector gate stops the launch
#      before that handler is loaded or run.
# Two additional drills prove the edges: policy disabled keeps the original
# behavior (4), and an environment-default candidate that IS approved is
# allowed through the same default-selection gate (5).
#
# Run (recommended, reproducible Ruby 3.3 + bundled rack):
#
#   sh .feedback/ruby-env.sh ruby examples/approval_launch/approval_rehearsal.rb
#
# Or with any Ruby that has rack available:
#
#   ruby examples/approval_launch/approval_rehearsal.rb

require 'fileutils'
require 'json'
require 'socket'
require 'tmpdir'

$LOAD_PATH.unshift(File.expand_path('../../lib', __dir__))

require 'rackup'

module ApprovalRehearsal
  class AssertionFailed < RuntimeError; end

  MARKER_V1 = 'approval-marker: config-version-v1 approved-for-launch'
  MARKER_V2 = 'approval-marker: config-version-v2 ordinary-deployment-replaced'

  BASE_CONFIG = <<~RUBY
    # frozen_string_literal: true
    # Harmless rehearsal config: builds a tiny Rack app and never opens a socket.
    run lambda { |_env| [200, { 'content-type' => 'text/plain' }, ['rackup approval rehearsal']] }
  RUBY

  # Template for a local handler double. It is written to
  # <tmp>/handlers/rackup/handler/<name>.rb so the real
  # Rackup::Handler.require_handler load path picks it up.
  HANDLER_TEMPLATE = <<~RUBY
    # frozen_string_literal: true
    # Local handler double for the Rackup approval rehearsal ("__NAME__").
    # It records lifecycle callbacks instead of serving and binds no port.
    module Rackup
      module Handler
        class __CLASS__
          def self.run(app, **options)
            $APPROVAL_REHEARSAL_EVENTS << [:callback, :run_called, '__NAME__',
                                          { host: options[:Host], port: options[:Port],
                                            environment: options[:environment] }]
            nil
          end

          def self.shutdown
            $APPROVAL_REHEARSAL_EVENTS << [:callback, :shutdown_called, '__NAME__']
          end
        end

        register :__NAME__, __CLASS__
      end
    end

    $APPROVAL_REHEARSAL_EVENTS << [:callback, :handler_loaded, '__NAME__']
  RUBY

  module_function

  # The rehearsal registers its two doubles in the global Handler registry and
  # loads their files. Clear that owned state so run! is safe to invoke more
  # than once in a single process (e.g. from a minitest spec).
  def reset_rehearsal_registry!
    registry = Rackup::Handler.instance_variable_get(:@handlers)
    registry.delete(:approved_echo) if registry
    registry.delete(:blocked_echo) if registry
    $LOADED_FEATURES.delete_if { |feature| feature.include?('rackup-approval-rehearsal-') }
  end

  def run!
    reset_rehearsal_registry!
    root = Dir.mktmpdir('rackup-approval-rehearsal-')
    restore_callbacks = install_callbacks!
    socket_calls = []
    trace = socket_trace(socket_calls)

    begin
      trace.enable
      fixtures = build_fixtures(root)
      results = [
        drill_valid_approval(fixtures),
        drill_replaced_config(fixtures),
        drill_default_unapproved(fixtures),
        drill_disabled_policy(fixtures),
        drill_default_approved(fixtures)
      ]
      trace.disable

      report = render_report(fixtures, results, socket_calls)
      verify_overall!(results, socket_calls)
      { report: report, results: results, root: root, socket_calls: socket_calls }
    ensure
      trace.disable rescue nil
      restore_callbacks.call rescue nil
      FileUtils.remove_entry(root) if root && Dir.exist?(root)
    end
  end

  # Build the two temporary configs, the deployed release path, the two local
  # handler doubles, the load path entry, and the JSON approval table.
  def build_fixtures(root)
    configs_dir = File.join(root, 'configs')
    deploy_dir = File.join(root, 'release')
    handlers_root = File.join(root, 'handlers')
    handler_dir = File.join(handlers_root, 'rackup', 'handler')

    FileUtils.mkdir_p([configs_dir, deploy_dir, handler_dir])

    config_v1 = File.join(configs_dir, 'config_v1.ru')
    config_v2 = File.join(configs_dir, 'config_v2.ru')
    deployed_config = File.join(deploy_dir, 'config.ru')

    File.write(config_v1, BASE_CONFIG + "# #{MARKER_V1}\n")
    File.write(config_v2, BASE_CONFIG + "# #{MARKER_V2}\n")
    FileUtils.cp(config_v1, deployed_config)

    write_handler_double(handler_dir, 'approved_echo', 'ApprovedEcho')
    write_handler_double(handler_dir, 'blocked_echo', 'BlockedEcho')

    $LOAD_PATH.unshift(handlers_root)

    sha_v1 = Rackup::Approval.fingerprint_file(config_v1)
    sha_v2 = Rackup::Approval.fingerprint_file(config_v2)
    sha_deployed = Rackup::Approval.fingerprint_file(deployed_config)
    raise 'v1 and v2 markers must produce different versions' if sha_v1 == sha_v2
    raise 'deployed config must start as the approved v1 bytes' unless sha_deployed == sha_v1

    manifest_path = File.join(root, 'approval-table.json')
    manifest = {
      'table' => 'ops-approval-table (rehearsal)',
      'launch' => '2026-12-05 rehearsal',
      'configs' => [
        { 'path' => deployed_config, 'sha256' => sha_v1, 'version' => 'config-version-v1' }
      ],
      'handlers' => %w[approved_echo]
    }
    File.write(manifest_path, JSON.pretty_generate(manifest))

    {
      root: root,
      config_v1: config_v1,
      config_v2: config_v2,
      deployed_config: deployed_config,
      handlers_root: handlers_root,
      manifest_path: manifest_path,
      sha_v1: sha_v1,
      sha_v2: sha_v2
    }
  end

  def write_handler_double(handler_dir, name, class_name)
    path = File.join(handler_dir, "#{name}.rb")
    content = HANDLER_TEMPLATE.gsub('__NAME__', name).gsub('__CLASS__', class_name)
    File.write(path, content)
    path
  end

  # Install callback wrappers at the three real seams and the policy observer
  # global. Returns a restorer.
  def install_callbacks!
    $APPROVAL_REHEARSAL_EVENTS = []
    $APPROVAL_REHEARSAL_OBSERVER = ->(event, details) do
      $APPROVAL_REHEARSAL_EVENTS << [:approval, event, details]
    end

    builder_singleton = class << Rack::Builder; self; end
    builder_original = builder_singleton.instance_method(:parse_file)
    builder_singleton.define_method(:parse_file) do |path, **options|
      $APPROVAL_REHEARSAL_EVENTS << [:callback, :config_parse_called, File.basename(path)]
      result = builder_original.bind(self).call(path, **options)
      $APPROVAL_REHEARSAL_EVENTS << [:callback, :config_executed, File.basename(path)]
      result
    end

    handler_singleton = class << Rackup::Handler; self; end
    handler_original = handler_singleton.instance_method(:get)
    handler_singleton.define_method(:get) do |name|
      $APPROVAL_REHEARSAL_EVENTS << [:callback, :handler_get, name&.to_s]
      handler_original.bind(self).call(name)
    end

    -> do
      builder_singleton.define_method(:parse_file, builder_original)
      handler_singleton.define_method(:get, handler_original)
    end
  end

  def socket_trace(calls)
    socket_classes = [Socket, IPSocket, TCPSocket, TCPServer, UDPSocket, UNIXSocket, UNIXServer]
    TracePoint.new(:call, :c_call) do |event|
      next unless %i[initialize open bind listen].include?(event.method_id)

      receiver = event.self
      if socket_classes.any? { |klass| receiver.is_a?(klass) || receiver.equal?(klass) }
        calls << [receiver.class.name, event.method_id]
      end
    end
  end

  # Run one drill through the real OptionParser + Rackup::Server path.
  def run_drill(name, argv, env: {})
    $APPROVAL_REHEARSAL_EVENTS = []

    saved = {}
    (env.keys + %w[RACKUP_HANDLER RACK_HANDLER RACKUP_APPROVAL RACK_ENV]).uniq.each do |key|
      saved[key] = ENV.fetch(key, nil)
    end
    env.each { |key, value| ENV[key] = value }

    begin
      parsed = Rackup::Server::Options.new.parse!(argv.dup)

      if parsed[:approval].is_a?(String)
        parsed[:approval] = Rackup::Approval.load_file(parsed[:approval],
                                                        observer: $APPROVAL_REHEARSAL_OBSERVER)
      end

      server = Rackup::Server.new(parsed)
      outcome =
        begin
          server.start
          { status: :started }
        rescue Rackup::Approval::Denied => error
          { status: :denied, error: error }
        end

      events = $APPROVAL_REHEARSAL_EVENTS.dup
      { name: name, argv: argv, outcome: outcome, events: events }
    ensure
      saved.each { |key, value| value.nil? ? ENV.delete(key) : ENV[key] = value }
    end
  end

  def drill_valid_approval(fixtures)
    argv = [
      '-E', 'none', '-o', '127.0.0.1', '-p', '19292',
      '--approval', fixtures[:manifest_path],
      '-s', 'approved_echo', fixtures[:deployed_config]
    ]
    result = run_drill('1. valid approval (explicit handler + v1 config)', argv)
    events = result[:events]

    assert result[:outcome][:status] == :started,
           "drill 1 should start, got #{result[:outcome].inspect}: #{result[:outcome][:error]&.message}"

    config_allowed = event_details(events, :approval, :config_allowed).last
    assert config_allowed && config_allowed[:sha256] == fixtures[:sha_v1],
           'drill 1: policy must bind the final config to the approved v1 fingerprint'
    assert config_allowed[:version] == 'config-version-v1', 'drill 1: approved version label missing'

    assert event_present?(events, :callback, :config_executed, 'config.ru'),
           'drill 1: config execution callback (Rack::Builder.parse_file) missing'
    assert ordered?(events,
                    [:approval, :config_allowed],
                    [:callback, :config_executed, 'config.ru']),
           'drill 1: config must be allowed before it is executed'

    assert event_present?(events, :callback, :handler_get, 'approved_echo'),
           'drill 1: handler loading callback (Handler.get) missing'
    assert event_present?(events, :callback, :handler_loaded, 'approved_echo'),
           'drill 1: local approved handler double file was not loaded'

    bound = event_details(events, :approval, :handler_bound).last
    assert bound && bound[:approved] == true && bound[:registered_keys].include?(:approved_echo),
           "drill 1: actual registered handler must be bound to approved key, got #{bound.inspect}"

    run_event = events.find { |e| e[0] == :callback && e[1] == :run_called && e[2] == 'approved_echo' }
    assert run_event, 'drill 1: the real handler run call was not recorded'
    assert run_event[3][:host] == '127.0.0.1' && run_event[3][:port] == '19292',
           "drill 1: run must receive the real options, got #{run_event[3].inspect}"

    assert ordered?(events,
                    [:callback, :config_executed, 'config.ru'],
                    [:callback, :handler_loaded, 'approved_echo'],
                    [:approval, :handler_bound],
                    [:callback, :run_called, 'approved_echo']),
           'drill 1: expected config -> load -> bind -> run callback order'

    result
  end

  def drill_replaced_config(fixtures)
    # Ordinary deployment replaces the approved path with the v2-marked file.
    FileUtils.cp(fixtures[:config_v2], fixtures[:deployed_config])
    replaced_sha = Rackup::Approval.fingerprint_file(fixtures[:deployed_config])
    assert replaced_sha == fixtures[:sha_v2], 'replacement must be the v2-marked config'

    argv = [
      '-E', 'none', '-o', '127.0.0.1', '-p', '19292',
      '--approval', fixtures[:manifest_path],
      '-s', 'approved_echo', fixtures[:deployed_config]
    ]
    result = run_drill('2. replaced config needs re-review (v2 marker)', argv)

    outcome = result[:outcome]
    assert outcome[:status] == :denied, 'drill 2 must stop with an approval denial'
    error = outcome[:error]
    assert error.is_a?(Rackup::Approval::Denied) && error.stage == :config,
           "drill 2: expected config-stage Denied, got #{error.inspect}"
    assert error.message.include?(fixtures[:sha_v2][0, 12]), 'drill 2: denial must name the final (v2) version'
    assert error.message.include?(fixtures[:sha_v1][0, 12]), 'drill 2: denial must reference the approved v1 version'

    events = result[:events]
    assert event_details(events, :approval, :config_read).last&.dig(:sha256) == fixtures[:sha_v2],
           'drill 2: the final read bytes must be fingerprinted'
    assert event_present?(events, :approval, :config_denied), 'drill 2: config_denied callback missing'
    refute event_present?(events, :callback, :config_executed),
           'drill 2: replaced config must NOT execute before the approval stop'
    refute event_present?(events, :callback, :config_parse_called),
           'drill 2: Rack::Builder.parse_file must not be reached'
    refute events.any? { |e| e[0] == :approval && %i[handler_select handler_bound].include?(e[1]) },
           'drill 2: handler stage must not be reached after a config denial'
    refute event_present?(events, :callback, :run_called),
           'drill 2: handler run must not be called'

    # Restore the approved version for the remaining drills.
    FileUtils.cp(fixtures[:config_v1], fixtures[:deployed_config])
    result
  end

  def drill_default_unapproved(fixtures)
    argv = [
      '-E', 'none', '-o', '127.0.0.1', '-p', '19293',
      '--approval', fixtures[:manifest_path],
      fixtures[:deployed_config]
    ]
    result = run_drill('3. default candidate not on approval list (RACKUP_HANDLER)',
                       argv, env: { 'RACKUP_HANDLER' => 'blocked_echo' })

    outcome = result[:outcome]
    assert outcome[:status] == :denied, 'drill 3 must stop with an approval denial'
    error = outcome[:error]
    assert error.is_a?(Rackup::Approval::Denied) && error.stage == :handler,
           "drill 3: expected handler-stage Denied, got #{error.inspect}"
    assert error.message.include?('blocked_echo'), 'drill 3: denial must name the default candidate'
    assert error.message.include?('default_env'), 'drill 3: denial must identify the environment-default source'

    events = result[:events]
    assert event_details(events, :approval, :config_allowed).last&.dig(:sha256) == fixtures[:sha_v1],
           'drill 3: the approved v1 config should still pass its gate'
    assert event_present?(events, :callback, :config_executed, 'config.ru'),
           'drill 3: approved config execution callback missing'

    select = event_details(events, :approval, :handler_select).last
    assert select && select[:selector] == 'blocked_echo' && select[:source] == :default_env,
           "drill 3: default selector must be observed, got #{select.inspect}"
    assert event_present?(events, :approval, :handler_denied), 'drill 3: handler_denied callback missing'

    refute event_present?(events, :callback, :handler_get, 'blocked_echo'),
           'drill 3: unapproved selector must be gated before Handler.get loads it'
    refute event_present?(events, :callback, :handler_loaded, 'blocked_echo'),
           'drill 3: unapproved handler double file must not be loaded'
    refute event_present?(events, :callback, :run_called, 'blocked_echo'),
           'drill 3: unapproved default handler run must not be called'

    result
  end

  def drill_disabled_policy(fixtures)
    argv = [
      '-E', 'none', '-o', '127.0.0.1', '-p', '19294',
      '-s', 'blocked_echo', fixtures[:deployed_config]
    ]
    result = run_drill('4. policy disabled (original behavior still works)', argv)

    outcome = result[:outcome]
    assert outcome[:status] == :started,
           "drill 4: without a policy the original path must work, got #{outcome.inspect}: #{outcome[:error]&.message}"

    events = result[:events]
    assert event_present?(events, :callback, :config_executed, 'config.ru'), 'drill 4: config should execute'
    assert event_present?(events, :callback, :handler_get, 'blocked_echo'), 'drill 4: handler should resolve'
    assert event_present?(events, :callback, :handler_loaded, 'blocked_echo'), 'drill 4: handler double should load'
    run_event = events.find { |e| e[0] == :callback && e[1] == :run_called && e[2] == 'blocked_echo' }
    assert run_event, 'drill 4: run should be called on the explicitly selected handler'
    assert events.none? { |e| e[0] == :approval }, 'drill 4: no approval events when policy is disabled'

    result
  end

  def drill_default_approved(fixtures)
    # Symmetric counterpart to drill 3: the environment-default candidate is
    # itself on the approval list, so the default selection path is checked
    # and allowed (not just the explicit -s path).
    argv = [
      '-E', 'none', '-o', '127.0.0.1', '-p', '19295',
      '--approval', fixtures[:manifest_path],
      fixtures[:deployed_config]
    ]
    result = run_drill('5. default candidate approved via RACKUP_HANDLER',
                       argv, env: { 'RACKUP_HANDLER' => 'approved_echo' })

    outcome = result[:outcome]
    assert outcome[:status] == :started,
           "drill 5: approved default candidate should start, got #{outcome.inspect}: #{outcome[:error]&.message}"

    events = result[:events]
    select = event_details(events, :approval, :handler_select).last
    assert select && select[:selector] == 'approved_echo' && select[:source] == :default_env,
           "drill 5: default selector must be observed, got #{select.inspect}"
    assert event_present?(events, :approval, :handler_selector_allowed),
           'drill 5: approved default selector must pass the pre-load gate'

    bound = event_details(events, :approval, :handler_bound).last
    assert bound && bound[:approved] == true && bound[:registered_keys].include?(:approved_echo),
           "drill 5: default-resolved handler must be bound to the approved registered key, got #{bound.inspect}"

    run_event = events.find { |e| e[0] == :callback && e[1] == :run_called && e[2] == 'approved_echo' }
    assert run_event, 'drill 5: the approved default handler run must be recorded'
    assert run_event[3][:port] == '19295', "drill 5: run must receive the real options, got #{run_event[3].inspect}"

    result
  end

  def event_present?(events, kind, name, *rest)
    events.any? do |event|
      event[0] == kind && event[1] == name && (rest.empty? || event[2, rest.size] == rest)
    end
  end

  def event_details(events, kind, name)
    events.select { |event| event[0] == kind && event[1] == name }.map { |event| event[2] }
  end

  # Assert that the named callback markers occur in the given order. A marker
  # is an array prefix matched against each event.
  def ordered?(events, *markers)
    positions = markers.map do |marker|
      index = events.index { |event| marker_matches?(event, marker) }
      return false if index.nil?
      index
    end
    positions == positions.sort && positions.uniq.size == positions.size
  end

  def marker_matches?(event, marker)
    marker.each_with_index.all? { |value, index| event[index] == value }
  end

  def assert(condition, message)
    raise AssertionFailed, message unless condition
  end

  def refute(condition, message)
    raise AssertionFailed, message if condition
  end

  def verify_overall!(results, socket_calls)
    results.each do |result|
      expected = result[:name].start_with?('2.', '3.') ? :denied : :started
      actual = result[:outcome][:status]
      raise AssertionFailed, "drill #{result[:name]} expected #{expected}, got #{actual}" unless actual == expected
    end
    unless socket_calls.empty?
      raise AssertionFailed, "unexpected socket calls during rehearsal: #{socket_calls.inspect}"
    end
  end

  def render_report(fixtures, results, socket_calls)
    out = String.new
    out << "Rackup approval-policy rehearsal (Rackup::Approval)\n"
    out << '=' * 68 << "\n"
    out << "temp root      : #{fixtures[:root]}\n"
    out << "config v1      : #{fixtures[:config_v1]}  sha256:#{fixtures[:sha_v1][0, 16]}...  (#{MARKER_V1})\n"
    out << "config v2      : #{fixtures[:config_v2]}  sha256:#{fixtures[:sha_v2][0, 16]}...  (#{MARKER_V2})\n"
    out << "deployed path  : #{fixtures[:deployed_config]} (final read target)\n"
    out << "handler doubles: approved_echo -> Rackup::Handler::ApprovedEcho\n"
    out << "                 blocked_echo  -> Rackup::Handler::BlockedEcho\n"
    out << "approval table : #{fixtures[:manifest_path]}\n"
    out << "\n"

    results.each do |result|
      out << '-' * 68 << "\n"
      out << "#{result[:name]}\n"
      display_argv = result[:argv].map { |a| a.include?('approval-table') ? '<approval-table>' : a }.join(' ')
      out << "argv: #{display_argv}\n"
      outcome = result[:outcome]
      if outcome[:status] == :started
        out << "outcome: STARTED (real Server#start reached the handler run)\n"
      else
        error = outcome[:error]
        out << "outcome: STOPPED by approval (#{error.stage} gate)\n"
        out << "error  : #{error.message}\n"
      end
      out << "callback trace (ordered):\n"
      result[:events].each { |event| out << "  - #{format_event(event)}\n" }
      out << "checks : PASS\n\n"
    end

    out << "socket construction/bind/listen calls during rehearsal: #{socket_calls.size}\n"
    out << "OVERALL: PASS - valid explicit and approved-default launches run; replaced version is blocked before execution; " \
           'unapproved default handler is blocked before load/run; disabled policy is unchanged.'
    out << "\n"
    out
  end

  def format_event(event)
    kind, name, *payload = event
    case kind
    when :approval
      "#{kind} #{name} #{(payload.first || {}).inspect}"
    when :callback
      if payload.size == 1 && payload.first.is_a?(Hash)
        "#{kind} #{name} #{payload[0].inspect}"
      else
        "#{kind} #{name} #{payload.inspect}"
      end
    else
      event.inspect
    end
  end
end

if __FILE__ == $PROGRAM_NAME
  begin
    result = ApprovalRehearsal.run!
    puts result[:report]
    puts 'Rehearsal completed: all callback checks passed.'
  rescue ApprovalRehearsal::AssertionFailed => error
    warn "REHEARSAL ASSERTION FAILED: #{error.message}"
    exit 1
  rescue StandardError => error
    warn "REHEARSAL ERROR: #{error.class}: #{error.message}"
    warn error.backtrace.first(12).join("\n") if error.backtrace
    exit 1
  end
end
