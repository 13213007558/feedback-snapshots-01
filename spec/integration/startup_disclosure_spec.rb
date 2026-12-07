# frozen_string_literal: true

require "json"
require "rspec/expectations"
require "rspec/mocks"
require "dry/system"

# Controlled failure used by the matrix; named so its class name is observable in
# the internal failure record.
class StartupDisclosureControlledFailure < StandardError
  def notification_failure_category
    :controlled_failure
  end
end

RSpec.describe "Startup notifications / disclosure isolation" do
  let(:public_keys) { %i[service_name region support_channel] }
  let(:public_key_strings) { public_keys.map(&:to_s) }
  let(:settings) do
    {
      service_name: "billing-gateway",
      region: "cn-east-1",
      support_channel: "#billing-support",
      api_key: "sk-live-8f3a9c2e-secret",
      signing_secret: "sign-91f7b2c4-internal",
      internal_endpoint: "https://internal-billing.example.local"
    }
  end

  # In-memory subscriber that records the exact projected snapshots it receives.
  class RecordingSubscriber
    attr_reader :name, :audience, :public_settings, :events

    def initialize(name:, audience:, public_settings: nil)
      @name = name
      @audience = audience
      @public_settings = public_settings
      @events = []
    end

    def call(notification)
      @events << notification.to_h
    end

    def stages
      events.map { |event| event[:stage] }
    end
  end

  def build_scenario(order, kind)
    container = Class.new(Dry::System::Container)
    settings_hash = settings
    public_key_list = public_keys

    support = RecordingSubscriber.new(
      name: :support_group,
      audience: :public,
      public_settings: public_key_list
    )
    internal = RecordingSubscriber.new(name: :internal_diagnostics, audience: :internal)

    ordered =
      if order == :support_first
        [support, internal]
      else
        [internal, support]
      end

    ordered.each do |subscriber|
      container.startup_notifications.subscribe(
        subscriber,
        audience: subscriber.audience,
        name: subscriber.name,
        public_settings: subscriber.public_settings
      )
    end

    container.register_provider(:billing, notification_settings: settings_hash) do
      prepare { register(:settings, settings_hash) }

      if kind == :normal
        start { register(:client, Object.new) }
      else
        start do
          register(:partial_client, "temporary")
          raise StartupDisclosureControlledFailure, "controlled failure token=sk-controlled-failure-token"
        end
      end
    end

    outcome =
      if kind == :normal
        container.start(:billing)
        { raised: nil }
      else
        begin
          container.start(:billing)
          { raised: nil, unexpected: true }
        rescue StandardError => error
          { raised: error }
        end
      end

    {
      container: container,
      support: support,
      internal: internal,
      order: order,
      kind: kind,
      registration_order: ordered.map(&:name),
      outcome: outcome
    }
  end

  %i[support_first internal_first].each do |order|
    context "with registration order #{order}" do
      context "and a normal provider" do
        let(:scenario) { build_scenario(order, :normal) }

        it "delivers the full success stage sequence to both subscribers" do
          expect(scenario[:outcome][:raised]).to be_nil
          expect(scenario[:support].stages).to eq(%i[preparing prepared starting started])
          expect(scenario[:internal].stages).to eq(%i[preparing prepared starting started])
        end

        it "gives the shared/support group only name, stage and public settings" do
          scenario[:support].events.each do |event|
            expect(event.keys).to eq(%i[name stage settings failure_category])
            expect(event[:name]).to eq(:billing)
            expect(event[:failure_category]).to be_nil
            expect(event[:settings].keys.map(&:to_s)).to all(satisfy { |key| public_key_strings.include?(key) })
          end

          blob = JSON.generate(scenario[:support].events)
          expect(blob).not_to include("sk-live-8f3a9c2e-secret")
          expect(blob).not_to include("sign-91f7b2c4-internal")
          expect(blob).not_to include("internal_endpoint")
        end

        it "gives the internal subscriber the complete settings record" do
          scenario[:internal].events.each do |event|
            expect(event[:settings].keys.map(&:to_s).sort).to eq(
              settings.keys.map(&:to_s).sort
            )
          end
          expect(JSON.generate(scenario[:internal].events)).to include("sk-live-8f3a9c2e-secret")
        end

        it "ends with the prepared settings and the started client resolvable" do
          expect(scenario[:container].registered?(:settings)).to be(true)
          expect(scenario[:container].registered?(:client)).to be(true)
          expect(scenario[:container][:client]).to be_a(Object)
        end
      end

      context "and a controllable-failure provider" do
        let(:scenario) { build_scenario(order, :controllable_failure) }

        it "propagates the controlled failure with its category" do
          error = scenario[:outcome][:raised]
          expect(error).to be_a(StartupDisclosureControlledFailure)
          expect(Dry::System::StartupNotifications.category_for(error)).to eq(:controlled_failure)
        end

        it "delivers the failure stage sequence to both subscribers" do
          expect(scenario[:support].stages).to eq(%i[preparing prepared starting failed])
          expect(scenario[:internal].stages).to eq(%i[preparing prepared starting failed])
        end

        it "applies the same disclosure decision on the failure path to the shared group" do
          failed = scenario[:support].events.find { |event| event[:stage] == :failed }
          expect(failed[:failure_category]).to eq(:controlled_failure)
          expect(failed).not_to have_key(:message)
          expect(failed).not_to have_key(:error_class)
          expect(failed).not_to have_key(:backtrace)
          expect(failed[:settings].keys.map(&:to_s)).to all(satisfy { |key| public_key_strings.include?(key) })

          blob = JSON.generate(scenario[:support].events)
          expect(blob).not_to include("sk-controlled-failure-token")
          expect(blob).not_to include("sk-live-8f3a9c2e-secret")
        end

        it "keeps the full exception record for internal troubleshooting" do
          failed = scenario[:internal].events.find { |event| event[:stage] == :failed }
          expect(failed[:failure_category]).to eq(:controlled_failure)
          expect(failed[:error_class]).to eq("StartupDisclosureControlledFailure")
          expect(failed[:message]).to include("sk-controlled-failure-token")
          expect(failed[:backtrace]).to be_an(Array)
          expect(failed[:backtrace]).not_to be_empty
        end

        it "leaves only the successfully prepared settings in the target container" do
          expect(scenario[:container].registered?(:settings)).to be(true)
          expect(scenario[:container].registered?(:client)).to be(false)
          expect(scenario[:container].registered?(:partial_client)).to be(false)
        end
      end
    end
  end

  it "produces identical per-audience receipts regardless of registration order" do
    normal_first = build_scenario(:support_first, :normal)
    normal_reversed = build_scenario(:internal_first, :normal)
    failure_first = build_scenario(:support_first, :controllable_failure)
    failure_reversed = build_scenario(:internal_first, :controllable_failure)

    expect(normal_first[:registration_order]).to eq(%i[support_group internal_diagnostics])
    expect(normal_reversed[:registration_order]).to eq(%i[internal_diagnostics support_group])

    expect(normal_first[:support].events).to eq(normal_reversed[:support].events)
    expect(failure_first[:support].events).to eq(failure_reversed[:support].events)

    project_internal = ->(events) {
      events.map { |event| event.slice(:name, :stage, :step, :settings, :failure_category,
                                      :error_class, :message) }
    }
    expect(project_internal.call(normal_first[:internal].events))
      .to eq(project_internal.call(normal_reversed[:internal].events))
    expect(project_internal.call(failure_first[:internal].events))
      .to eq(project_internal.call(failure_reversed[:internal].events))
  end

  it "does not require subscribers to keep the existing lifecycle call path working" do
    plain = Class.new(Dry::System::Container)
    plain.register_provider(:worker) do
      prepare { register(:config, :prepared) }
      start { register(:worker, :started) }
    end

    expect(plain.start(:worker)).to equal(plain)
    expect(plain[:config]).to eq(:prepared)
    expect(plain[:worker]).to eq(:started)
    expect(plain.start(:worker)).to equal(plain) # already started: no duplicate run
  end
end
