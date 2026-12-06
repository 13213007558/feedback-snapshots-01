# frozen_string_literal: true

RSpec.describe "Providers / Progress events" do
  subject(:container) {
    Class.new(Dry::System::Container)
  }

  let(:observer) { [] }
  let(:fail_start_state) { {value: true} }

  def events_for(provider_name)
    observer.select { |event| event.provider == provider_name }
  end

  def statuses_for(provider_name)
    events_for(provider_name).map(&:status)
  end

  def resolvable?(container, key)
    container._container.key?(key)
  end

  def expect_components_match_container(container, event)
    expect(event.components).to eq(
      event.components.select { |key| resolvable?(container, key) }
    )
  end

  shared_context "providers with a dependency" do
    let(:failure_switch) { fail_start_state }
    let(:catalog_stop_count) { [] }

    before do
      failure = failure_switch
      stops = catalog_stop_count

      container.register_provider(:catalog) do
        start do
          register(:catalog, "ready")
        end

        stop do
          stops << :stopped
        end
      end

      container.register_provider(:client) do
        start do
          target.start(:catalog)
          register(:client, "partial")
          raise "start failed" if failure[:value]
          register(:client_ready, "ready")
        end
      end
    end
  end

  context "with an observer registered for all providers" do
    include_context "providers with a dependency"

    before do
      observer = self.observer
      container.observe_providers { |event| observer << event }
    end

    it "reports preparing, failed start, successful restart and stop in order" do
      expect {
        container.start(:client)
      }.to raise_error(RuntimeError, "start failed")

      expect(statuses_for(:client)).to eq %i[preparing prepared starting failed]

      failure_switch[:value] = false
      container.start(:client)

      expect(statuses_for(:client)).to eq %i[preparing prepared starting failed starting started]

      container.stop(:client)

      expect(statuses_for(:client).last(2)).to eq %i[stopping stopped]
    end

    it "only reports components that are actually resolvable" do
      expect {
        container.start(:client)
      }.to raise_error(RuntimeError, "start failed")

      observer.each do |event|
        expect_components_match_container(container, event)
      end

      failed = events_for(:client).last
      expect(failed).to be_failed
      expect(failed.components).to eq []
      expect(failed.error).to be_a(RuntimeError)

      expect(resolvable?(container, "client")).to be false
      expect(resolvable?(container, "client_ready")).to be false
      expect(container.keys).to eq %w[catalog]
    end

    it "reports the exact components registered by each step" do
      expect {
        container.start(:client)
      }.to raise_error(RuntimeError, "start failed")

      failure_switch[:value] = false
      container.start(:client)

      started = events_for(:client).last
      expect(started.status).to eq :started
      expect(started.components).to eq %w[client client_ready]

      expect(events_for(:catalog).last.components).to eq %w[catalog]
    end

    it "does not re-announce a dependency that stays available" do
      expect {
        container.start(:client)
      }.to raise_error(RuntimeError, "start failed")

      failure_switch[:value] = false
      container.start(:client)

      expect(statuses_for(:catalog)).to eq %i[preparing prepared starting started]
      expect(statuses_for(:catalog).count(:started)).to eq 1
      expect(events_for(:catalog).map(&:components).last).to eq %w[catalog]
    end

    it "does not re-announce start or stop for a provider that was already running" do
      failure_switch[:value] = false
      container.start(:client)
      container.start(:client)

      expect(statuses_for(:client).count(:starting)).to eq 1
      expect(statuses_for(:client).count(:started)).to eq 1

      container.stop(:client)
      container.stop(:client)

      expect(statuses_for(:client).count(:stopping)).to eq 1
      expect(statuses_for(:client).count(:stopped)).to eq 1
      expect(catalog_stop_count).to eq []

      container.shutdown!

      expect(catalog_stop_count).to eq [:stopped]
    end

    it "reports stable provider names and the components resolvable after stop" do
      failure_switch[:value] = false
      container.start(:client)

      event = events_for(:client).last
      expect(event.provider).to eq :client
      expect(event.components).to eq %w[client client_ready]

      container.stop(:client)

      stopped = events_for(:client).last
      expect(stopped.provider).to eq :client
      expect(stopped.components).to eq %w[client client_ready]
      stopped.components.each do |key|
        expect(resolvable?(container, key)).to be true
      end
    end
  end

  context "with a per-call observer" do
    include_context "providers with a dependency"

    it "notifies the per-call observer in addition to the configured observer" do
      configured = []
      container.observe_providers { |event| configured << event }

      scoped = []
      expect {
        container.start(:client, observer: ->(event) { scoped << event })
      }.to raise_error(RuntimeError, "start failed")

      expect(scoped.map(&:provider)).to eq(
        %i[client client client] + %i[catalog catalog catalog catalog] + %i[client]
      )
      expect(scoped.map(&:status)).to eq(
        %i[preparing prepared starting] +
        %i[preparing prepared starting started] +
        %i[failed]
      )

      # The configured observer sees the same lifecycle, and keeps receiving events
      # after the per-call observer is gone.
      expect(configured.map(&:to_h)).to eq scoped.map(&:to_h)

      failure_switch[:value] = false
      container.start(:client)

      expect(configured.select { |event| event.provider == :client }.map(&:status).last(2))
        .to eq %i[starting started]
      expect(scoped.size).to eq 8
    end
  end

  context "without an observer" do
    it "keeps the existing lifecycle behavior unchanged" do
      container.register_provider(:catalog) do
        start do
          register(:catalog, "ready")
        end
      end

      container.register_provider(:client) do
        start do
          target.start(:catalog)
          register(:client, "ok")
        end
      end

      expect(container.start(:client)).to be container
      expect(container[:client]).to eq "ok"
      expect(container[:catalog]).to eq "ready"

      expect(container.stop(:client)).to be container
    end
  end
end
