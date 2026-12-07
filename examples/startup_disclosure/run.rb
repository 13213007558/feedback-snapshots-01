# frozen_string_literal: true

# Acceptance/delivery scenario for the disclosure-aware Dry::System startup
# notifications.
#
# It runs the same matrix the task asks for:
#   * two in-memory subscribers:
#       - support_group     -> audience :public   (name + stage + public settings only)
#       - internal_diagnostics -> audience :internal (full settings + error details)
#   * their registration order is reversed across runs
#       - support_first:  support then internal
#       - internal_first: internal then support
#   * two providers per order:
#       - :normal               -> completes prepare + start
#       - :controllable_failure  -> registers a partial component then raises a
#                                  controlled, categorised failure during start
#
# For every run the script records each subscriber's actually received event
# snapshots, the final container component state and the failure reason category,
# verifies the disclosure boundary in both orders and on both success and failure
# paths, and writes the full delivery report to report.json next to this file.
#
# Run from the repository root with the prepared Ruby 3.3 environment:
#   sh .feedback/ruby-env.sh ruby -Ilib examples/startup_disclosure/run.rb
#
# The script exits non-zero if any disclosure or ordering invariant fails.

require "json"
require "time"

LIB_PATH = File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift(LIB_PATH) unless $LOAD_PATH.include?(LIB_PATH)

require "dry/system"

module StartupDisclosureDemo
  # Fake settings carried by the demo providers. The `public_*` keys are the fields
  # the support/shared group is allowed to see; the remaining keys stand in for
  # secrets that must never reach a `:public` subscription.
  PUBLIC_SETTING_KEYS = %i[service_name region support_channel].freeze

  SECRET_MARKERS = %w[
    api_key
    signing_secret
    internal_endpoint
    sk-live-8f3a9c2e-secret
    sign-91f7b2c4-internal
    https://internal-billing.example.local
    sk-controlled-failure-token
  ].freeze

  def self.settings
    @settings ||= {
      service_name: "billing-gateway",
      region: "cn-east-1",
      support_channel: "#billing-support",
      api_key: "sk-live-8f3a9c2e-secret",
      signing_secret: "sign-91f7b2c4-internal",
      internal_endpoint: "https://internal-billing.example.local"
    }
  end

  # A normal provider component.
  BillingClient = Struct.new(:service_name, keyword_init: true)

  # The controllable failure. It declares a stable disclosure-safe category via the
  # notification bus extension point; its message deliberately carries a fake secret
  # so the failure-path redaction can be proven.
  class ControlledProviderFailure < StandardError
    def initialize(stage)
      super("controlled provider failure during #{stage}: " \
            "upstream token=sk-controlled-failure-token")
    end

    def notification_failure_category
      :controlled_failure
    end
  end

  # One of the two in-memory subscribers. Records the independent, audience-projected
  # notification snapshots it actually receives.
  class MemorySubscriber
    attr_reader :name, :audience, :public_settings, :received

    def initialize(name:, audience:, public_settings: nil)
      @name = name.to_sym
      @audience = audience.to_sym
      @public_settings = public_settings
      @received = []
    end

    # The bus delivers a fresh projected record per subscription; storing `to_h`
    # snapshots keeps the delivered output independent from later mutation.
    def call(notification)
      @received << notification.to_h
    end

    def event_stages
      received.map { |event| event[:stage] }
    end
  end

  # Collects check failures and prints a compact pass/fail line for each invariant.
  class Checker
    attr_reader :failures, :passes

    def initialize
      @failures = []
      @passes = 0
    end

    def check(condition, label, detail = nil)
      if condition
        @passes += 1
        puts "  PASS  #{label}"
      else
        puts "  FAIL  #{label}#{detail ? " -- #{detail}" : ""}"
        @failures << "#{label}#{detail ? " (#{detail})" : ""}"
      end
    end

    def pass?
      @failures.empty?
    end
  end

  module_function

  def build_subscribers
    support = MemorySubscriber.new(
      name: :support_group,
      audience: Dry::System::StartupNotifications::PUBLIC_AUDIENCE,
      public_settings: PUBLIC_SETTING_KEYS
    )
    internal = MemorySubscriber.new(
      name: :internal_diagnostics,
      audience: Dry::System::StartupNotifications::INTERNAL_AUDIENCE
    )
    [support, internal]
  end

  # Registers the two subscribers in the requested order on a fresh container hub.
  def build_container(order)
    container = Class.new(Dry::System::Container)
    support, internal = build_subscribers

    ordered =
      if order == :support_first
        [support, internal]
      elsif order == :internal_first
        [internal, support]
      else
        raise ArgumentError, "unknown order #{order.inspect}"
      end

    ordered.each do |subscriber|
      container.startup_notifications.subscribe(
        subscriber,
        audience: subscriber.audience,
        name: subscriber.name,
        public_settings: subscriber.public_settings
      )
    end

    registration_order = ordered.map(&:name)
    [container, support, internal, registration_order]
  end

  # Registers and runs one provider kind against the container.
  def run_provider(container, kind)
    settings = StartupDisclosureDemo.settings

    container.register_provider(:billing, notification_settings: settings) do
      prepare do
        register(:settings, settings)
      end

      if kind == :normal
        start do
          register(
            :client,
            BillingClient.new(service_name: settings[:service_name])
          )
        end
      elsif kind == :controllable_failure
        start do
          # Registered inside the failing step before the raise; because `apply` runs
          # only after a step completes, this stays in the provider container and is
          # not merged into the target container.
          register(:partial_client, "temporary-partial-registration")
          raise ControlledProviderFailure, :start
        end
      else
        raise ArgumentError, "unknown provider kind #{kind.inspect}"
      end
    end

    if kind == :normal
      container.start(:billing)
      { status: :succeeded, raised_class: nil, failure_category: nil, message: nil }
    else
      begin
        container.start(:billing)
        { status: :unexpected_success, raised_class: nil, failure_category: nil,
          message: "expected ControlledProviderFailure to be raised" }
      rescue ControlledProviderFailure => error
        {
          status: :failed,
          raised_class: error.class.name,
          failure_category: Dry::System::StartupNotifications.category_for(error),
          message: error.message
        }
      end
    end
  end

  # Truthful snapshot of the components currently registered/resolveable in the target
  # container after the run.
  def component_state(container)
    container._container.keys.sort.map do |key|
      state = { key: key.to_s, registered: container.registered?(key) }

      begin
        value = container.resolve(key)
        state[:resolvable] = true
        state[:value_class] = value.class.name
        state[:preview] = preview_value(value)
      rescue StandardError => error
        state[:resolvable] = false
        state[:error_class] = error.class.name
        state[:failure_category] = Dry::System::StartupNotifications.category_for(error)
      end

      state
    end
  end

  def preview_value(value)
    case value
    when Hash
      { type: :hash, setting_keys: value.keys.map(&:to_s) }
    when BillingClient
      { type: :billing_client, service_name: value.service_name }
    when Symbol, String, Numeric, TrueClass, FalseClass, NilClass
      { type: value.class.name.downcase.to_sym, value: value }
    else
      { type: :object, class: value.class.name }
    end
  end

  def serialized(events)
    JSON.generate(events)
  end

  # Runs one matrix cell and returns the full delivery record.
  def run_cell(order, kind)
    container, support, internal, registration_order = build_container(order)
    outcome = run_provider(container, kind)
    components = component_state(container)

    {
      order: order,
      provider: kind,
      registration_order: registration_order.map(&:to_s),
      outcome: outcome,
      subscribers: {
        support_group: {
          audience: "public",
          public_setting_keys: PUBLIC_SETTING_KEYS.map(&:to_s),
          event_count: support.received.size,
          stages: support.event_stages.map(&:to_s),
          events: support.received
        },
        internal_diagnostics: {
          audience: "internal",
          event_count: internal.received.size,
          stages: internal.event_stages.map(&:to_s),
          events: internal.received
        }
      },
      final_components: components
    }
  end

  # Verifies one cell's disclosure and lifecycle invariants.
  def verify_cell!(checker, cell)
    kind = cell[:provider]
    order = cell[:order]
    label = "[#{order}/#{kind}]"

    expected_stages =
      kind == :normal ? %i[preparing prepared starting started] : %i[preparing prepared starting failed]

    support = cell[:subscribers][:support_group]
    internal = cell[:subscribers][:internal_diagnostics]

    checker.check(support[:stages].map(&:to_sym) == expected_stages,
                  "#{label} support received the expected stage sequence",
                  "got #{support[:stages].inspect}")
    checker.check(internal[:stages].map(&:to_sym) == expected_stages,
                  "#{label} internal received the expected stage sequence",
                  "got #{internal[:stages].inspect}")
    checker.check(support[:event_count] == internal[:event_count] && support[:event_count] == 4,
                  "#{label} both subscribers received one event per transition",
                  "support=#{support[:event_count]} internal=#{internal[:event_count]}")

    support[:events].each do |event|
      checker.check(event.keys == %i[name stage settings failure_category],
                    "#{label} public event exposes only disclosed fields",
                    "keys=#{event.keys.inspect}")
      checker.check(event[:name] == :billing, "#{label} public event carries the registration name")
      public_keys = event[:settings].keys.map(&:to_s)
      checker.check(public_keys.all? { |key| PUBLIC_SETTING_KEYS.map(&:to_s).include?(key) },
                    "#{label} public settings are limited to declared public fields",
                    "keys=#{public_keys.inspect}")
    end

    support_blob = serialized(support[:events])
    leaked = SECRET_MARKERS.select { |marker| support_blob.include?(marker) }
    checker.check(leaked.empty?,
                  "#{label} shared/support output contains no internal settings or failure secret",
                  "leaked markers=#{leaked.inspect}")

    internal_blob = serialized(internal[:events])
    checker.check(internal[:events].all? { |event| event[:settings].keys.map(&:to_s).sort ==
      StartupDisclosureDemo.settings.keys.map(&:to_s).sort },
                  "#{label} internal events retain the complete settings snapshot")
    checker.check(internal_blob.include?("sk-live-8f3a9c2e-secret"),
                  "#{label} internal output retains private settings for troubleshooting")

    failed_support = support[:events].find { |event| event[:stage] == :failed }
    failed_internal = internal[:events].find { |event| event[:stage] == :failed }

    if kind == :controllable_failure
      checker.check(cell[:outcome][:status] == :failed &&
                    cell[:outcome][:failure_category] == :controlled_failure,
                    "#{label} the controlled provider failure propagated with its category")
      checker.check(failed_support && failed_support[:failure_category] == :controlled_failure,
                    "#{label} support failure disclosure is the coarse category only")
      checker.check(failed_support[:message].nil? && failed_support[:error_class].nil? &&
                    failed_support[:backtrace].nil?,
                    "#{label} support failure record omits raw exception details")
      checker.check(failed_internal && failed_internal[:failure_category] == :controlled_failure &&
                    failed_internal[:error_class].end_with?("ControlledProviderFailure") &&
                    failed_internal[:message].to_s.include?("sk-controlled-failure-token") &&
                    failed_internal[:backtrace].is_a?(Array) && failed_internal[:backtrace].any?,
                    "#{label} internal failure record keeps class, message and backtrace")
    else
      checker.check(cell[:outcome][:status] == :succeeded, "#{label} normal provider completed")
      checker.check(support[:events].all? { |event| event[:failure_category].nil? },
                    "#{label} success events carry no failure category")
    end

    keys = cell[:final_components].map { |component| component[:key] }
    if kind == :normal
      checker.check(keys.include?("settings") && keys.include?("client"),
                    "#{label} final container exposes settings and client",
                    "keys=#{keys.inspect}")
      client = cell[:final_components].find { |component| component[:key] == "client" }
      checker.check(client && client[:resolvable] && client[:value_class].end_with?("BillingClient"),
                    "#{label} normal client component is resolvable", client.inspect)
    else
      checker.check(keys.include?("settings") && !keys.include?("client") && !keys.include?("partial_client"),
                    "#{label} failed start leaves only prepared settings in the target container",
                    "keys=#{keys.inspect}")
    end
  end

  # Compares the security-relevant receipts across the two registration orders.
  def verify_order_equivalence!(checker, cells)
    %i[normal controllable_failure].each do |kind|
      first = cells.find { |cell| cell[:order] == :support_first && cell[:provider] == kind }
      reversed = cells.find { |cell| cell[:order] == :internal_first && cell[:provider] == kind }

      support_first = first[:subscribers][:support_group][:events]
      support_reversed = reversed[:subscribers][:support_group][:events]
      checker.check(support_first == support_reversed,
                    "support receipts identical regardless of registration order (#{kind})")

      project_internal = ->(events) {
        events.map { |event| event.slice(:name, :stage, :step, :settings, :failure_category,
                                       :error_class, :message) }
      }
      internal_first = project_internal.call(first[:subscribers][:internal_diagnostics][:events])
      internal_reversed = project_internal.call(reversed[:subscribers][:internal_diagnostics][:events])
      checker.check(internal_first == internal_reversed,
                    "internal receipts identical regardless of registration order (#{kind})")

      order_a = first[:registration_order]
      order_b = reversed[:registration_order]
      checker.check(order_a == %w[support_group internal_diagnostics] &&
                    order_b == %w[internal_diagnostics support_group],
                    "the two orders are genuinely reversed",
                    "#{order_a.inspect} vs #{order_b.inspect}")
    end
  end

  # Proves per-delivery object independence and snapshot semantics.
  def verify_independence_probes!(checker)
    settings = StartupDisclosureDemo.settings

    # 1. Mutating a public record must not touch the internal record of the same event,
    #    and each delivery must project a brand-new record.
    probe_app = Class.new(Dry::System::Container)
    hub = probe_app.startup_notifications
    internal_records = []
    public_records = []

    hub.subscribe(audience: :public, name: :probe_support,
                  public_settings: PUBLIC_SETTING_KEYS) do |record|
      public_records << record
      record.settings[:service_name] = "MUTATED_BY_PUBLIC_SUBSCRIBER" if public_records.size == 1
    end
    hub.subscribe(audience: :internal, name: :probe_internal) do |record|
      internal_records << record
    end

    probe_event = lambda do
      Dry::System::StartupNotifications::Event.new(
        name: :probe_provider, stage: :started, settings: settings
      )
    end

    hub.publish(probe_event.call)

    checker.check(public_records.first.settings[:service_name] == "MUTATED_BY_PUBLIC_SUBSCRIBER",
                  "public subscriber can mutate its own delivered record")
    checker.check(internal_records.first.settings[:service_name] == "billing-gateway",
                  "public record mutation does not reach the internal record")
    checker.check(internal_records.first.settings[:api_key] == "sk-live-8f3a9c2e-secret",
                  "internal record still carries private settings")
    checker.check(public_records.first.object_id != internal_records.first.object_id &&
                  public_records.first.settings.object_id != internal_records.first.settings.object_id,
                  "the two audiences receive distinct record and settings objects")

    hub.publish(probe_event.call)
    checker.check(public_records.size == 2 &&
                  public_records[1].settings[:service_name] == "billing-gateway",
                  "each delivery projects a fresh public record")
    checker.check(public_records[0].settings[:service_name] == "MUTATED_BY_PUBLIC_SUBSCRIBER",
                  "mutation of one delivered record never rewrites another delivery")

    # 2. Snapshot semantics: mutating the live settings after emission must not rewrite
    #    already recorded receipts (checked again on the matrix cells below).
    settings[:api_key] = "ROTATED_AFTER_RUN"
    settings[:service_name] = "ROTATED_SERVICE_NAME"

    # 3. A raising subscriber must not block other subscribers or publication.
    fault_app = Class.new(Dry::System::Container)
    fault_hub = fault_app.startup_notifications
    good = []
    fault_hub.subscribe(audience: :internal, name: :bad_sink) do
      raise "subscriber boom"
    end
    fault_hub.subscribe(audience: :internal, name: :good_sink) { |record| good << record }
    fault_hub.publish(Dry::System::StartupNotifications::Event.new(
      name: :fault_provider, stage: :failed,
      error: ControlledProviderFailure.new(:start)
    ))
    bad_subscription = fault_hub.subscriptions.first

    checker.check(good.size == 1 && good.first.stage == :failed,
                  "a failing subscriber does not block independent subscribers")
    checker.check(bad_subscription.last_error.is_a?(RuntimeError),
                  "the failing subscription retains its delivery error for diagnostics")

    { mutation_isolation: "verified", snapshot_isolation: "verified",
      sink_fault_isolation: "verified" }
  end

  # After the live settings rotation, recorded matrix receipts must keep the originals.
  def verify_snapshot_immutability!(checker, cells)
    cells.each do |cell|
      internal_events = cell[:subscribers][:internal_diagnostics][:events]
      internal_events.each do |event|
        checker.check(event[:settings][:api_key] == "sk-live-8f3a9c2e-secret",
                      "#{cell[:order]}/#{cell[:provider]} internal receipt keeps the emitted settings snapshot")
      end

      support_events = cell[:subscribers][:support_group][:events]
      support_events.each do |event|
        checker.check(event[:settings][:service_name] == "billing-gateway",
                      "#{cell[:order]}/#{cell[:provider]} public receipt keeps the emitted public snapshot")
      end
    end
  end

  def print_human_report(report)
    puts "=" * 78
    puts "Dry::System 启动通知披露隔离 — 交付报告"
    puts "Ruby: #{RUBY_DESCRIPTION}"
    puts "公开设置字段(支持组): #{report[:public_setting_keys].join(", ")}"
    puts "内部设置字段(诊断):   #{report[:internal_setting_keys].join(", ")}"
    puts "=" * 78

    report[:runs].each do |cell|
      puts
      puts "-" * 78
      puts "场景: 登记顺序=#{cell[:order]}  provider=#{cell[:provider]}"
      puts "  实际登记顺序: #{cell[:registration_order].join(" -> ")}"
      outcome = cell[:outcome]
      puts "  运行结果: #{outcome[:status]}#{outcome[:raised_class] ? " (#{outcome[:raised_class]})" : ""}"
      puts "  失败原因类别: #{outcome[:failure_category].inspect}"

      support = cell[:subscribers][:support_group]
      puts "  [支持组/共享订阅 :public] 实收 #{support[:event_count]} 个事件:"
      support[:events].each do |event|
        settings = event[:settings].map { |key, value| "#{key}=#{value.inspect}" }.join(", ")
        category = event[:failure_category] ? " category=#{event[:failure_category]}" : ""
        puts "    • #{event[:name]} stage=#{event[:stage]}#{category} settings={#{settings}}"
      end

      internal = cell[:subscribers][:internal_diagnostics]
      puts "  [内部诊断订阅 :internal] 实收 #{internal[:event_count]} 个事件:"
      internal[:events].each do |event|
        setting_keys = event[:settings].keys.join(", ")
        line = "    • #{event[:name]} stage=#{event[:stage]} settings_keys=[#{setting_keys}]"
        if event[:stage] == :failed
          line += " category=#{event[:failure_category]} error=#{event[:error_class]} msg=#{event[:message].inspect}"
        end
        puts line
      end

      puts "  最终组件状态:"
      cell[:final_components].each do |component|
        detail = component[:resolvable] ? "resolvable=yes class=#{component[:value_class]}" :
          "resolvable=no #{component[:error_class]}"
        extra = component[:preview] ? " preview=#{component[:preview].inspect}" : ""
        puts "    - #{component[:key]} registered=#{component[:registered]} #{detail}#{extra}"
      end
    end

    puts
    puts "-" * 78
    puts "隔离探针: #{report[:probes].inspect}"
    puts "检查结果: #{report[:checks_passed]} passed, #{report[:checks_failed]} failed"
    puts "机器可读报告: #{report[:report_file]}"
    puts "=" * 78
  end

  def main
    checker = Checker.new

    cells = %i[support_first internal_first].flat_map do |order|
      %i[normal controllable_failure].map { |kind| run_cell(order, kind) }
    end

    cells.each { |cell| verify_cell!(checker, cell) }
    verify_order_equivalence!(checker, cells)
    probes = verify_independence_probes!(checker)
    verify_snapshot_immutability!(checker, cells)

    report = {
      scenario: "dry-system startup notification disclosure isolation",
      generated_at: Time.now.utc.iso8601,
      ruby: RUBY_DESCRIPTION,
      public_setting_keys: PUBLIC_SETTING_KEYS.map(&:to_s),
      internal_setting_keys: settings.keys.map(&:to_s),
      runs: cells,
      probes: probes,
      checks_passed: checker.passes,
      checks_failed: checker.failures.length,
      failures: checker.failures
    }

    report_file = File.expand_path("report.json", __dir__)
    report[:report_file] = report_file
    File.write(report_file, JSON.pretty_generate(report))

    print_human_report(report)

    if checker.pass?
      puts "ALL DISCLOSURE CHECKS PASSED"
      exit 0
    else
      warn "DISCLOSURE CHECKS FAILED:"
      checker.failures.each { |failure| warn "  - #{failure}" }
      exit 1
    end
  end
end

StartupDisclosureDemo.main if __FILE__ == $PROGRAM_NAME
