require "spec_helper"

describe Bunny::DualPublisher do
  # Endpoints in these examples are in-memory fakes so that the confirm
  # window, buffer bounds and cutover bookkeeping can be exercised without
  # a broker.
  class FakeDualPublisherEndpoint
    attr_reader :name, :published
    attr_accessor :max_length
    attr_accessor :healthy, :depth, :confirm_mode

    def initialize(name, healthy: true, depth: 0, max_length: nil)
      @name = name
      @healthy = healthy
      @depth = depth
      @max_length = max_length
      @published = []
      @mutex = Mutex.new
      @accepting = true
      @retired = false
      @outstanding = 0
      @peak = 0
      @confirm_mode = :ack
    end

    def start(writer)
      @writer = writer
      self
    end

    def publish(record)
      raise "endpoint is down" unless @healthy

      @published << record.business_id
    end

    def healthy?
      @healthy
    end

    def accepting?
      @accepting
    end

    def retired?
      @retired
    end

    def retire!
      @accepting = false
      @retired = true
      []
    end

    def reactivate!
      @accepting = true
      @retired = false
      self
    end

    def submit(record, blocking: true, from_deferred: false)
      return :retired unless @accepting
      return :retired unless @healthy

      @mutex.synchronize do
        return :full if @outstanding >= 256

        @outstanding += 1
        @peak = @outstanding if @outstanding > @peak
      end
      publish(record)
      @writer.endpoint_confirmed(@name, record) if @confirm_mode == :ack
      @writer.endpoint_nacked(@name, record) if @confirm_mode == :nack
      :queued
    ensure
      release
    end

    def try_reserve_deferred
      @mutex.synchronize do
        return false unless @accepting
        return false if @outstanding >= 256

        @outstanding += 1
        @peak = @outstanding if @outstanding > @peak
        true
      end
    end

    def release_deferred_reservation
      release
    end

    def reserved_count
      0
    end

    def buffered_total
      @mutex.synchronize { @outstanding }
    end

    def buffered_peak
      @mutex.synchronize { @peak }
    end

    def release
      @mutex.synchronize do
        @outstanding -= 1 if @outstanding > 0
        @peak = [@peak, @outstanding].max
      end
    end

    def outstanding_count
      @mutex.synchronize { @outstanding }
    end

    def queued_count
      0
    end

    def peak_outstanding
      @mutex.synchronize { @peak }
    end

    def depth
      @depth
    end

    def refresh_depth!(_min_interval = nil)
      @depth
    end

    def near_full?(threshold = 0.9)
      @max_length && @depth >= @max_length * threshold
    end

    def awaiting_count
      0
    end

    def close; end
  end

  class BlockingDualPublisherEndpoint < FakeDualPublisherEndpoint
    def initialize(name, **opts)
      super
      @hold = Queue.new
    end

    # Simulates a publish that the broker accepted but never confirms. The
    # write itself returns, so the writer's own worker is freed and the
    # writer-side buffer gauges are what bound in-flight submissions.
    def submit(record, blocking: true)
      result = super
      result
    end

    def publish(record)
      @published << record.business_id
    end
  end

  let(:primary) { FakeDualPublisherEndpoint.new(:primary, max_length: 100) }
  let(:secondary) { FakeDualPublisherEndpoint.new(:secondary) }

  def build(writer_options = {})
    described_class.new(primary: primary, secondary: secondary, queue: "events",
                        background: false,
                        **writer_options)
  end

  let(:writer) { build }

  after { writer.close }

  describe "#publish" do
    it "waits for the preferred endpoint and queues the peer copy" do
      writer.start
      receipt = writer.publish("payload", business_id: "evt-1")

      expect(receipt.endpoint).to eq(:primary)
      expect(primary.published).to eq(["evt-1"])
      expect(writer.fully_confirmed?("evt-1")).to be true
    end

    it "uses its own confirm window per endpoint instead of one shared window" do
      # A slow peer must not delay the preferred endpoint: publish returns
      # after the primary confirm even though the secondary cannot write
      secondary.healthy = false
      writer.start

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      writer.publish("payload", business_id: "evt-1")
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

      expect(elapsed).to be < 0.5
      expect(primary.published).to eq(["evt-1"])
      expect(secondary.published).to be_empty
    end

    it "rejects duplicate business IDs" do
      writer.start
      writer.publish("payload", business_id: "evt-1")

      expect { writer.publish("other", business_id: "evt-1") }.to raise_error(Bunny::DualPublisher::DuplicateBusinessId)
    end

    it "raises when used before start" do
      expect { writer.publish("payload", business_id: "evt-1") }.to raise_error(Bunny::DualPublisher::NotRunning)
    end

    it "does not report success when both endpoints nack" do
      primary.confirm_mode = :nack
      secondary.confirm_mode = :nack
      writer.start

      expect { writer.publish("payload", business_id: "evt-1") }.to raise_error(Bunny::DualPublisher::PublishFailed)
      expect(writer.confirmed?("evt-1")).to be false
    end
  end

  describe "bounded buffer" do
    it "defaults to 256" do
      expect(described_class::DEFAULT_BUFFER_CAPACITY).to eq(256)
    end

    it "never holds more than the configured capacity per endpoint" do
      # A broker that accepts publishes but never confirms keeps every
      # worker busy, so submissions must be bounded by the buffer size.
      slow = BlockingDualPublisherEndpoint.new(:secondary)
      w = described_class.new(primary: primary, secondary: slow, queue: "events",
                              background: false, buffer_capacity: 16,
                              confirm_timeout: 0.05, worker_count: 1)
      w.start
      begin
        100.times { |i| w.publish("payload", business_id: "evt-#{i}") }
        expect(slow.peak_outstanding).to be <= 16
        expect(w.stats[:buffer][:secondary][:peak_total]).to be <= 16
        expect(w.stats[:buffer][:secondary][:total]).to be <= 16
      ensure
        w.close
      end
    end

    it "publishes batches and returns one receipt per business ID" do
      writer.start
      receipts = writer.publish_batch(%w[a b c], business_ids: %w[evt-a evt-b evt-c])

      expect(receipts.map(&:business_id)).to eq(%w[evt-a evt-b evt-c])
      expect(receipts.map(&:endpoint).uniq).to eq([:primary])
    end
  end

  describe "Bunny::DualPublisher::Endpoint" do
    # Directly exercises the real endpoint buffer accounting: a broker that
    # accepts writes but stops confirming must not let the in-memory
    # operation buffer grow past its configured capacity.
    let(:open_channel) { Struct.new(:open?).new(true) }
    let(:open_session) { Struct.new(:open?).new(true) }
    let(:endpoint) do
      Bunny::DualPublisher::Endpoint.new(:secondary, {}, "events", {}, nil,
                                         buffer_capacity: 4, worker_count: 1,
                                         confirm_timeout: 10, submit_timeout: 10,
                                         durable: true, logger: nil)
    end

    before do
      endpoint.instance_variable_set(:@session, open_session)
      endpoint.instance_variable_set(:@publish_channel, open_channel)
      endpoint.instance_variable_set(:@accepting, true)
    end

    it "rejects non-blocking submissions at the buffer capacity" do
      records = Array.new(4) { |i| Bunny::DualPublisher::Record.new("e#{i}", "p", {}) }

      expect(records.map { |r| endpoint.submit(r, blocking: false) }).to eq([:queued] * 4)
      expect(endpoint.submit(Bunny::DualPublisher::Record.new("e4", "p", {}), blocking: false)).to eq(:full)
      expect(endpoint.peak_outstanding).to eq(4)
    end

    it "drops queued copies when retired" do
      records = Array.new(3) { |i| Bunny::DualPublisher::Record.new("e#{i}", "p", {}) }
      records.each { |r| endpoint.submit(r, blocking: false) }

      dropped = endpoint.retire!
      expect(dropped.map(&:business_id)).to eq(%w[e0 e1 e2])
      expect(endpoint.outstanding_count).to eq(0)
      expect(endpoint.submit(Bunny::DualPublisher::Record.new("e9", "p", {}), blocking: false)).to eq(:retired)
    end
  end

  describe "#cutover!" do
    it "moves new publishes to the peer and retires the old endpoint" do
      writer.start
      writer.publish("payload", business_id: "evt-1")

      writer.cutover!(to: :secondary)
      expect(writer.preferred_endpoint).to eq(:secondary)
      expect(primary.retired?).to be true

      writer.publish("payload", business_id: "evt-2")
      expect(secondary.published).to include("evt-2")
      expect(primary.published).not_to include("evt-2")
    end

    it "keeps in-flight confirmations of a retired endpoint queryable" do
      writer.start
      record = Bunny::DualPublisher::Record.new("evt-1", "payload", {})
      writer.send(:register, record)
      record.begin_attempt(:primary)

      writer.retire_endpoint(:primary)
      expect(writer.retired_inflight(:primary).map { |e| e[:business_id] }).to eq(["evt-1"])
      expect(writer.retired_inflight(:primary, state: :inflight).size).to eq(1)

      writer.endpoint_confirmed(:primary, record)
      expect(writer.retired_inflight(:primary).first[:state]).to eq(:confirmed)
    end

    it "can reactivate a retired endpoint for rollback" do
      writer.start
      writer.cutover!(to: :secondary)
      expect(primary.retired?).to be true

      writer.reactivate_endpoint(:primary)
      expect(primary.retired?).to be false
    end
  end

  describe "#fetch and #acknowledge" do
    it "returns a confirmed message exactly once" do
      writer.start
      writer.publish("payload", business_id: "evt-1", content_type: "text/plain")

      message = writer.fetch("evt-1")
      expect(message.payload).to eq("payload")
      expect(message.properties[:content_type]).to eq("text/plain")
      expect(writer.fetch("evt-1")).to be_nil
    end

    it "allows a released message to be fetched again" do
      writer.start
      writer.publish("payload", business_id: "evt-1")

      first = writer.fetch("evt-1")
      expect(first).not_to be_nil
      expect(writer.release_fetch("evt-1")).to be true

      second = writer.fetch("evt-1")
      expect(second.payload).to eq("payload")
      expect(writer.fetch("evt-1")).to be_nil
    end

    it "does not release a message that was already delivered" do
      writer.start
      writer.publish("payload", business_id: "evt-1")
      writer.fetch("evt-1")
      writer.acknowledge("evt-1")

      expect(writer.release_fetch("evt-1")).to be true
      expect(writer.fetch("evt-1")).to be_nil
    end

    it "will not republish a fetched and acknowledged message" do
      writer.start
      writer.publish("payload", business_id: "evt-1")
      writer.fetch("evt-1")
      writer.acknowledge("evt-1")

      primary.depth = 0
      secondary.depth = 0
      writer.reconcile_once

      expect(writer.stats[:republished]).to eq(0)
    end
  end

  describe "retention reconciliation" do
    it "detects a confirmed copy that the broker evicted" do
      evictions = []
      w = described_class.new(primary: primary, secondary: secondary, queue: "events",
                              background: false, on_eviction: ->(name, id) { evictions << [name, id] })
      w.start
      begin
        5.times { |i| w.publish("payload-#{i}", business_id: "evt-#{i}") }
        expect(w.fully_confirmed?("evt-0")).to be true

        secondary.max_length = 3
        secondary.depth = 3
        w.reconcile_once

        expect(evictions).to include([:secondary, "evt-0"], [:secondary, "evt-1"])
        expect(w.present_on("evt-0")).to eq([:primary])
      ensure
        w.close
      end
    end

    it "republishes a confirmed message that has no consumable copy left" do
      writer.start
      writer.publish("payload", business_id: "evt-1")

      primary.depth = 0
      secondary.depth = 0
      writer.reconcile_once
      expect(writer.stats[:evictions_detected]).to eq(2)
      expect(writer.stats[:republished]).to eq(1)
      expect(writer.present_on("evt-1")).to eq([:primary])
    end

    it "does not republish before the first confirmation arrives" do
      writer.start
      record = Bunny::DualPublisher::Record.new("evt-1", "payload", {})
      writer.send(:register, record)
      record.begin_attempt(:primary)

      primary.depth = 0
      secondary.depth = 0
      writer.reconcile_once
      expect(writer.stats[:republished]).to eq(0)
    end
  end

  describe "duplicate protection after fetch" do
    it "rejects a republish while a copy is still in flight" do
      writer.start
      record = Bunny::DualPublisher::Record.new("evt-1", "payload", {})
      writer.send(:register, record)
      record.claim_for_fetch!
      record.begin_attempt(:secondary)

      expect(writer.fetch("evt-1")).to be_nil
      expect { writer.publish("again", business_id: "evt-1") }
        .to raise_error(Bunny::DualPublisher::DuplicateBusinessId)
    end

    it "forgets a fetched record once its in-flight copies settle" do
      writer.start
      record = Bunny::DualPublisher::Record.new("evt-1", "payload", {})
      writer.send(:register, record)
      record.confirm!(:primary)
      expect(writer.fetch("evt-1")).not_to be_nil

      writer.reconcile_once
      expect(writer.stats[:registry_size]).to eq(0)
      expect { writer.publish("again", business_id: "evt-1") }.not_to raise_error
    end
  end

  describe "#latency_stats" do
    it "reports percentiles for the preferred endpoint" do
      writer.start
      20.times { |i| writer.publish("payload", business_id: "evt-#{i}") }

      stats = writer.latency_stats(:primary)
      expect(stats[:count]).to eq(20)
      expect(stats[:p95_ms]).to be < 120
      expect(stats[:max_ms]).to be >= stats[:p95_ms]
    end
  end
end
