# frozen_string_literal: true

require "minitest/autorun"
require "digest"
require "tmpdir"
require "sidekiq"

class CutoverFakeClient
  attr_reader :deliveries

  def initialize(chain, sink, backend)
    @chain = chain
    @sink = sink
    @backend = backend
    @deliveries = []
  end

  def verify_json(_payload)
  end

  def normalize_item(item)
    item
  end

  def push_prepared(payloads)
    jids = payloads.map { |payload| payload["jid"] }
    @deliveries << jids
    @sink << {backend: @backend, jids: jids, payloads: payloads}
  end
end

class CutoverPosFilter
  def initialize(drop_positions)
    @drop_positions = Array(drop_positions)
  end

  def call(_klass, msg, _queue, _pool)
    position = msg["args"].first["pos"]
    return nil if @drop_positions.include?(position)

    yield
  end
end

class CutoverGatewayTest < Minitest::Test
  def jid_for(batch_id, position)
    Digest::SHA256.hexdigest("#{batch_id}:#{position}")[0, 24]
  end

  def build_gateway(drop_positions = [], faults: nil, router: nil, routing_file: nil)
    chain = Sidekiq::Middleware::Chain.new
    chain.add(CutoverPosFilter, drop_positions) if drop_positions.any?

    sink = []
    factory = ->(backend) { CutoverFakeClient.new(chain, sink, backend) }
    gateway = Sidekiq::Cutover::Gateway.new(
      old_pool: :old_pool,
      new_pool: :new_pool,
      chain: chain,
      router: router || Sidekiq::Cutover::Router.new(mode: :old),
      faults: faults,
      routing_file: routing_file,
      jid_generator: ->(batch_id, position) { jid_for(batch_id, position) },
      client_factory: factory,
      backoff_seconds: 0
    )
    [gateway, sink, chain]
  end

  def batch_args(count)
    (0...count).map { |position| [{"pos" => position}] }
  end

  def descriptor(count)
    {"class" => "CutoverTestJob", "queue" => "uploads", "args" => batch_args(count)}
  end

  def test_receipts_keep_filtered_slots_in_place
    gateway, sink, = build_gateway([0, 2])

    receipt = gateway.push_bulk(descriptor(5), batch_id: "align", batch_size: 2)

    assert_equal 5, receipt.size
    assert_equal %i[filtered enqueued filtered enqueued enqueued], receipt.receipts.map(&:status)
    assert_equal [nil, jid_for("align", 1), nil, jid_for("align", 3), jid_for("align", 4)],
      receipt.jids
    assert_equal [0, 2], receipt.filtered.map(&:position)
    assert_equal [1, 3, 4], receipt.enqueued.map(&:position)

    delivered = sink.flat_map { |record| record[:payloads] }
    assert_equal 3, delivered.size
    delivered.each do |payload|
      position = payload["args"].first["pos"]
      assert_equal jid_for("align", position), payload["jid"]
      assert_equal receipt.receipt_at(position).jid, payload["jid"]
    end

    assert_equal [jid_for("align", 1), jid_for("align", 3), jid_for("align", 4)],
      sink.flat_map { |record| record[:jids] }
  end

  def test_filter_at_first_position_does_not_shift_later_ids
    gateway, sink, = build_gateway([0])

    receipt = gateway.push_bulk(descriptor(4), batch_id: "first-gap")

    assert_nil receipt.jids[0]
    1.upto(3) do |position|
      assert_equal jid_for("first-gap", position), receipt.jids[position]
      payload = sink.flat_map { |r| r[:payloads] }.find { |p| p["args"].first["pos"] == position }
      assert_equal receipt.jids[position], payload["jid"]
    end

    compacted = receipt.jids.compact
    assert_equal [jid_for("first-gap", 1), jid_for("first-gap", 2), jid_for("first-gap", 3)], compacted
    assert_equal jid_for("first-gap", 2), receipt.receipt_at(2).jid
  end

  def test_timeout_after_delivery_retries_with_identical_ids
    faults = Sidekiq::Cutover::FaultPlan.new
    faults.timeout_after_delivery("middle", attempt: 1)
    gateway, sink, = build_gateway([0, 4], faults: faults)

    receipt = gateway.push_bulk(descriptor(10), batch_id: "middle")

    assert_equal 2, receipt.attempts
    assert receipt.timed_out
    assert_equal 2, sink.size, "the timed-out attempt and the resend both deliver"
    assert_equal sink[0][:jids], sink[1][:jids], "retry reuses the same JIDs"
    assert_equal receipt.enqueued.map(&:jid), sink[0][:jids]
    assert_equal 1, faults.events.count { |event| event[:point] == :after_delivery && event[:attempt] == 1 }
    assert_equal 0, faults.scheduled_count
    receipt.receipts.each { |r| assert_equal 2, r.attempts }
  end

  def test_router_split_alternates_and_reload_switches_mode
    router = Sidekiq::Cutover::Router.new(mode: :old)
    gateway, = build_gateway([], router: router)

    first = gateway.push_bulk(descriptor(1), batch_id: "a")
    assert_equal :old, first.backend

    router.reload!(mode: :split)
    backends = Array.new(6) do |index|
      gateway.push_bulk(descriptor(1), batch_id: "split-#{index}").backend
    end
    assert_equal %i[old new old new old new], backends

    router.reload!(mode: :new)
    single = gateway.push(
      {"class" => "J", "queue" => "q", "args" => [{"pos" => 0}]},
      batch_id: "single-new"
    )
    assert_equal :new, single.backend
    assert_equal jid_for("single-new", 0), single.jid
    assert single.enqueued?

    router.reload!(mode: :old)
    single_old = gateway.push(
      {"class" => "J", "queue" => "q", "args" => [{"pos" => 0}]},
      batch_id: "single-old"
    )
    assert_equal :old, single_old.backend
  end

  def test_reload_reads_routing_file
    Dir.mktmpdir do |dir|
      path = File.join(dir, "routing.json")
      File.write(path, JSON.generate("mode" => "split"))
      gateway, = build_gateway([], routing_file: path)

      assert_equal :old, gateway.active_mode
      policy = gateway.reload!
      assert_equal :split, policy.mode
      assert_equal 1, policy.generation
      assert_equal :split, gateway.active_mode
    end
  end

  def test_filtered_single_returns_filtered_receipt
    gateway, = build_gateway([0])

    receipt = gateway.push(
      {"class" => "CutoverTestJob", "queue" => "uploads", "args" => [{"pos" => 0}]},
      batch_id: "single-filtered"
    )

    assert receipt.filtered?
    assert_nil receipt.jid
    assert_equal :old, receipt.backend
  end
end
