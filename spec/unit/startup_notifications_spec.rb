# frozen_string_literal: true

require "json"
require "rspec/expectations"
require "rspec/mocks"
require "dry/system"

SN = Dry::System::StartupNotifications

class StartupNotificationsUpdateSink
  attr_reader :updated

  def initialize
    @updated = []
  end

  def update(event)
    @updated << event.name
  end
end

RSpec.describe Dry::System::StartupNotifications do
  let(:settings) do
    {
      service_name: "billing-gateway",
      region: "cn-east-1",
      support_channel: "#billing-support",
      api_key: "sk-live-secret",
      signing_secret: "sign-secret",
      nested: { token: "nested-secret" }
    }
  end

  let(:public_keys) { %i[service_name region support_channel] }

  def notification_event(**overrides)
    SN::Event.new(name: :billing, stage: :started, step: :start, settings: settings, **overrides)
  end

  def projection(audience, **options)
    SN::Subscription.new(audience: audience, **options) { |_record| }
  end

  describe SN::Hub do
    it "delivers each event to block and object sinks in registration order" do
      hub = SN::Hub.new
      calls = []

      hub.subscribe(name: :block_sink) { |event| calls << [:block, event.stage] }
      object_sink = Class.new {
        attr_reader :seen

        def initialize
          @seen = []
        end

        def call(event)
          @seen << event.stage
        end
      }.new
      hub.subscribe(object_sink, name: :object_sink)

      hub.publish(notification_event)

      expect(calls).to eq([[:block, :started]])
      expect(object_sink.seen).to eq([:started])
      expect(hub.subscriptions.map(&:name)).to eq(%i[block_sink object_sink])
      expect(hub.size).to eq(2)
    end

    it "supports Observable-style #update sinks" do
      hub = SN::Hub.new
      sink = StartupNotificationsUpdateSink.new
      hub.subscribe(sink)

      hub.publish(notification_event)

      expect(sink.updated).to eq([:billing])
    end

    it "raises for an unknown audience" do
      expect { SN::Subscription.new(audience: :what) { |_event| } }
        .to raise_error(ArgumentError, /Unknown startup notification audience/)
    end

    it "raises when the sink neither calls nor updates" do
      expect { SN::Subscription.new(Object.new) }.to raise_error(ArgumentError)
    end

    it "contains sink errors so later subscribers still receive the event" do
      hub = SN::Hub.new
      good = []
      bad = hub.subscribe(audience: :internal, name: :bad) { raise "sink boom" }
      hub.subscribe(audience: :internal, name: :good) { |event| good << event }

      hub.publish(notification_event)

      expect(good.size).to eq(1)
      expect(bad.last_error).to be_a(RuntimeError)
      expect(bad.last_error.message).to eq("sink boom")
    end

    it "clears subscriptions with #clear!" do
      hub = SN::Hub.new
      hub.subscribe { |_event| }

      expect { hub.clear! }.to change(hub, :size).from(1).to(0)
    end
  end

  describe "the :public disclosure boundary" do
    it "projects only name, stage, whitelisted settings and failure category" do
      record = projection(:public, name: :support, public_settings: public_keys).project(notification_event)

      expect(record).to be_a(SN::PublicNotification)
      expect(record.name).to eq(:billing)
      expect(record.provider).to eq(:billing)
      expect(record.stage).to eq(:started)
      expect(record.status).to eq(:started)
      expect(record.keys).to eq(%i[name stage settings failure_category])
      expect(record.to_h.keys).to eq(%i[name stage settings failure_category])
      expect(record.settings.keys.map(&:to_s).sort).to eq(%w[region service_name support_channel])
      expect(record.settings[:api_key]).to be_nil
      expect(record.settings[:signing_secret]).to be_nil
      expect(record.settings[:nested]).to be_nil
      expect(record.failure_category).to be_nil
    end

    it "matches public keys given as strings or symbols" do
      record = projection(:public, public_settings: %w[service_name region]).project(notification_event)

      expect(record.settings).to eq(service_name: "billing-gateway", region: "cn-east-1")
    end

    it "denies every setting by default for a public subscription" do
      record = projection(:public).project(notification_event)

      expect(record.settings).to eq({})
    end

    it "never exposes raw exception details on the failure path" do
      error = RuntimeError.new("secret token sk-leak-123 exploded")
      allow(error).to receive(:backtrace).and_return(["/app/provider.rb:1"])
      event = notification_event(stage: :failed, step: :start, error: error)
      record = projection(:public, public_settings: public_keys).project(event)

      expect(record.failed?).to be(true)
      expect(record.failure_category).to eq(:provider_step_failed)
      expect(record.to_h).not_to have_key(:message)
      expect(record.to_h).not_to have_key(:error_class)
      expect(record.to_h).not_to have_key(:backtrace)
      expect(record.inspect).not_to include("sk-leak-123")
      expect(JSON.generate(record.to_h)).not_to include("sk-leak-123")
    end

    it "honours a provider-declared failure category" do
      failure = Class.new(StandardError) do
        def notification_failure_category
          :controlled_failure
        end
      end.new("controlled")
      event = notification_event(stage: :failed, error: failure)

      expect(SN.category_for(failure)).to eq(:controlled_failure)
      record = projection(:public, public_settings: public_keys).project(event)

      expect(record.failure_category).to eq(:controlled_failure)
    end
  end

  describe "the :internal diagnostics record" do
    it "retains the complete settings snapshot" do
      record = projection(:internal, name: :internal).project(notification_event)

      expect(record).to be_a(SN::InternalNotification)
      expect(record.settings).to eq(settings)
      expect(record.settings[:api_key]).to eq("sk-live-secret")
      expect(record.settings[:nested]).to eq(token: "nested-secret")
      expect(record.failure_category).to be_nil
      expect(record.failed?).to be(false)
    end

    it "retains exception class, message and backtrace on failure" do
      error = RuntimeError.new("boom")
      def error.backtrace
        ["/app/provider.rb:42:in `start'"]
      end
      event = notification_event(stage: :failed, error: error)
      record = projection(:internal).project(event)

      expect(record.failed?).to be(true)
      expect(record.failure_category).to eq(:provider_step_failed)
      expect(record.error_class).to eq("RuntimeError")
      expect(record.message).to eq("boom")
      expect(record.backtrace).to eq(["/app/provider.rb:42:in `start'"])
      expect(record.error).to be(error)
      expect(record.to_h[:error_class]).to eq("RuntimeError")
    end

    it "classifies common errors into stable categories" do
      expect(SN.category_for(ArgumentError.new)).to eq(:invalid_arguments)
      expect(SN.category_for(KeyError.new("key"))).to eq(:missing_component)
      expect(SN.category_for(TypeError.new)).to eq(:invalid_type)
      expect(SN.category_for(LoadError.new)).to eq(:dependency_unavailable)
      expect(SN.category_for(nil)).to be_nil
    end
  end

  describe "independent outputs" do
    it "gives each audience distinct records and deep-copied settings" do
      hub = SN::Hub.new
      public_records = []
      internal_records = []

      hub.subscribe(audience: :public, public_settings: public_keys) do |record|
        public_records << record
        record.settings[:service_name] = "MUTATED"
      end
      hub.subscribe(audience: :internal) { |record| internal_records << record }

      hub.publish(notification_event)

      public_record = public_records.first
      internal_record = internal_records.first

      expect(public_record.object_id).not_to eq(internal_record.object_id)
      expect(public_record.settings.object_id).not_to eq(internal_record.settings.object_id)
      expect(internal_record.settings[:service_name]).to eq("billing-gateway")
      expect(internal_record.settings[:nested][:token]).to eq("nested-secret")

      internal_record.settings[:nested][:token] = "changed"
      expect(public_record.settings).not_to have_key(:nested)
    end

    it "snapshots settings at emission time" do
      live_settings = { service_name: "before", api_key: "secret-before" }
      event = SN::Event.new(name: :p, stage: :started, settings: live_settings)
      live_settings[:service_name] = "after"
      live_settings[:api_key] = "secret-after"

      record = projection(:internal).project(event)

      expect(record.settings[:service_name]).to eq("before")
      expect(record.settings[:api_key]).to eq("secret-before")
    end
  end
end
