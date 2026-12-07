# Startup notification disclosure isolation

This scenario delivers the acceptance exercise for the task
「诊断插件隔离启动设置的披露」: the support/shared group subscribes to
`Dry::System` startup notifications and may only see the provider registration
name, the lifecycle stage and the settings fields that are explicitly public.
Internal diagnostics keep a complete record for troubleshooting.

## Run

From the repository root, using the prepared Ruby 3.3 environment:

```sh
sh .feedback/ruby-env.sh ruby -Ilib examples/startup_disclosure/run.rb
```

The script:

- defines two in-memory subscribers:
  - `support_group` — `audience: :public` with
    `public_settings: %i[service_name region support_channel]`;
  - `internal_diagnostics` — `audience: :internal` (all settings plus the full
    exception class/message/backtrace);
- registers them in **both** orders (`support_first` and `internal_first`);
- runs two providers in each order:
  - `:normal` — completes `prepare` + `start` and registers `settings` and
    `client`;
  - `:controllable_failure` — registers a temporary component inside `start`
    and raises `ControlledProviderFailure`, which declares the stable category
    `:controlled_failure` and whose message carries a fake secret;
- records, for every cell, each subscriber's **actually received event
  snapshots**, the **final container component state** and the **failure reason
  category**;
- asserts the disclosure boundary in both orders and on both success and
  failure paths, cross-order receipt equivalence, per-delivery object
  independence, settings snapshot semantics and subscriber fault isolation;
- writes the full machine-readable delivery report to
  [`report.json`](report.json) and prints a Chinese/English summary.

It exits `0` with `ALL DISCLOSURE CHECKS PASSED` (136 checks) or `1` with the
failed invariants.

## API

```ruby
app = Class.new(Dry::System::Container)

# In-memory subscriber: any object responding to #call(record), or a block.
support = MemorySubscriber.new(
  name: :support_group,
  audience: :public,
  public_settings: %i[service_name region support_channel]
)
internal = MemorySubscriber.new(name: :internal_diagnostics, audience: :internal)

# Registration order is arbitrary; each subscription is projected independently.
app.startup_notifications.subscribe(
  support, audience: :public, name: :support_group,
  public_settings: %i[service_name region support_channel]
)
app.subscribe_startup_notifications(
  internal, audience: :internal, name: :internal_diagnostics
) { |record| internal.events << record.to_h }

settings = {
  service_name: "billing-gateway", # public
  region: "cn-east-1",             # public
  api_key: "sk-...",               # internal only
  signing_secret: "..."            # internal only
}

app.register_provider(:billing, notification_settings: settings) do
  prepare { register(:settings, settings) }
  start   { register(:client, BillingClient.new) }
end

app.start(:billing)
```

Delivery records:

- `Dry::System::StartupNotifications::PublicNotification` exposes only
  `name`/`provider`, `stage`/`status`, `settings` (whitelisted slice) and
  `failure_category`; `to_h` has exactly those keys. On failure the raw
  exception message, class and backtrace are never reachable.
- `Dry::System::StartupNotifications::InternalNotification` exposes the full
  `settings` snapshot plus `failure_category`, `error_class`, `message`,
  `backtrace` and the original `error`.
- `Dry::System::StartupNotifications.category_for(error)` maps exceptions to
  stable categories (`:controlled_failure` via the
  `#notification_failure_category` hook, `:configuration_error`,
  `:invalid_arguments`, `:missing_component`, `:provider_step_failed`, ...).

The hub is wired into `Dry::System::Provider#run_step`, so events are emitted by
the real provider lifecycle (`preparing`, `prepared`, `starting`, `started`,
`failed`, and the `stopping`/`stopped` pair for `stop`). No `dry-monitor`
dependency is required.

## Automated coverage

- `spec/unit/startup_notifications_spec.rb` — hub ordering, sinks, policies,
  redaction, categories and output independence (16 examples).
- `spec/integration/startup_disclosure_spec.rb` — the full two-orders ×
  two-providers matrix through real containers (20 examples).

Run them with RSpec available on the load path, e.g. the same focused runner the
review harness uses:

```sh
sh .feedback/ruby-env.sh ruby -Ilib -e \
  'Dir["/opt/homebrew/lib/ruby/gems/4.0.0/gems/rspec-*/lib"].each { |p| $LOAD_PATH.unshift(p) }; require "rspec/core"; exit RSpec::Core::Runner.run(ARGV)' \
  -- --options /dev/null \
  spec/unit/startup_notifications_spec.rb \
  spec/integration/startup_disclosure_spec.rb
```
