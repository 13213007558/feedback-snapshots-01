# frozen_string_literal: true

# Standalone tests for Puma::Admission and the ThreadPool fast lane.
# Runs with the locked minimal gem set:
#   ruby -Ilib -Itest test/test_admission.rb
# (No test/helper.rb plugins such as minitest/proveit are required.)

require 'minitest/autorun'
require 'json'
require 'stringio'
require_relative '../lib/puma'
require_relative '../lib/puma/admission'
require_relative '../lib/puma/thread_pool'
require_relative '../lib/puma/app/status'
require_relative '../lib/puma/json_serialization'

class TestAdmissionPolicy < Minitest::Test
  def setup
    @admission = Puma::Admission.new(Object.new, hard_max: 8)
  end

  def test_baseline_is_native_at_configured_max
    policy = @admission.current_policy
    assert_equal 0, policy['generation']
    assert_equal 8, policy['capacity']
    assert_equal false, policy['enforced']
    assert @admission.native_mode?
  end

  def test_confirm_and_revert_generations
    first = @admission.confirm(capacity: 6, fast_reserve: 2, reason: 'peak')
    assert_equal 1, first.generation
    assert_equal 6, first.capacity
    assert_equal true, first.enforced

    second = @admission.confirm(capacity: 4, fast_reserve: 1)
    assert_equal 2, second.generation

    restored = @admission.revert!
    assert_equal 3, restored.generation
    assert_equal 6, restored.capacity
    assert_equal 2, restored.fast_reserve
    assert_equal 'revert', restored.source

    baseline = @admission.revert!
    assert_equal 4, baseline.generation
    assert_equal 8, baseline.capacity
    assert_equal 0, baseline.fast_reserve
    assert_equal false, baseline.enforced
    assert @admission.native_mode?
    assert_nil @admission.revert!
  end

  def test_confirm_rejects_capacity_above_hard_max
    error = assert_raises(Puma::Admission::InvalidPolicy) do
      @admission.confirm(capacity: 9)
    end
    assert_match(/exceeds approved max_threads 8/, error.message)
    assert_equal 0, @admission.current_policy['generation']
  end

  def test_confirm_rejects_bad_reserve
    assert_raises(Puma::Admission::InvalidPolicy) { @admission.confirm(capacity: 4, fast_reserve: 5) }
    assert_raises(Puma::Admission::InvalidPolicy) { @admission.confirm(capacity: 0) }
  end

  def test_hard_max_tracks_pool_resize
    @admission.update_hard_max(12)
    policy = @admission.confirm(capacity: 12, fast_reserve: 2)
    assert_equal 12, policy.capacity
    assert_raises(Puma::Admission::InvalidPolicy) { @admission.confirm(capacity: 13) }
  end
end

class TestAdmissionGate < Minitest::Test
  def setup
    @admission = Puma::Admission.new(Object.new, hard_max: 8)
    @admission.confirm(capacity: 2, fast_reserve: 1)
  end

  def test_normal_lane_respects_capacity_minus_reserve
    slow_env = { 'PATH_INFO' => '/slow', 'QUERY_STRING' => '' }
    first = @admission.begin_request(slow_env)
    assert first.gate_slot

    blocked = Thread.new { @admission.begin_request(slow_env) }
    Thread.pass until blocked.status == 'sleep' || blocked.status == 'run'
    sleep 0.15
    assert_equal true, blocked.alive?, 'second normal request waits for the normal quota'

    @admission.end_request(first, status: 200)
    receipt = join_thread(blocked)
    assert receipt.gate_slot
    @admission.end_request(receipt, status: 200)

    record = @admission.record
    assert_equal 0, record['admission']['gates']['active_normal']
  end

  def test_fast_lane_uses_reserved_slots
    slow = @admission.begin_request({ 'PATH_INFO' => '/slow' })
    # Normal quota is capacity - reserve = 1 and is now full; the fast lane
    # still has the reserved slot because total active (1) < capacity (2).
    health = @admission.begin_request({ 'PATH_INFO' => '/health' })
    assert_equal 'fast', health.lane
    assert health.gate_slot

    @admission.end_request(health, status: 200)
    @admission.end_request(slow, status: 200)
  end

  def test_fast_classification_rules
    assert @admission.fast_lane?({ 'PATH_INFO' => '/health' })
    assert @admission.fast_lane?({ 'PATH_INFO' => '/healthz' })
    assert @admission.fast_lane?({ 'PATH_INFO' => '/ready' })
    assert @admission.fast_lane?({ 'PATH_INFO' => '/x', 'HTTP_X_PUMA_LANE' => 'fast' })
    assert @admission.fast_lane?({ 'PATH_INFO' => '/x', 'QUERY_STRING' => 'lane=fast' })
    assert @admission.fast_lane?({ 'PATH_INFO' => '/x', 'QUERY_STRING' => 'priority=fast&a=1' })
    refute @admission.fast_lane?({ 'PATH_INFO' => '/slow' })
    refute @admission.fast_lane?(Object.new)
  end

  def test_native_mode_never_blocks
    native = Puma::Admission.new(Object.new, hard_max: 2)
    5.times do
      receipt = native.begin_request({ 'PATH_INFO' => '/slow' })
      refute receipt.gate_slot
      native.end_request(receipt)
    end
  end

  def test_shutdown_unblocks_waiters
    slow = @admission.begin_request({ 'PATH_INFO' => '/slow' })
    waiter = Thread.new { @admission.begin_request({ 'PATH_INFO' => '/slow' }) }
    sleep 0.1
    @admission.shutdown!
    receipt = join_thread(waiter)
    refute receipt.gate_slot, 'waiter proceeds without a slot after shutdown'
    @admission.end_request(slow)
  end

  private

  def join_thread(thread)
    thread.join(2)
    flunk 'blocked gate thread did not return' if thread.alive?
    thread.value
  end
end

class TestAcceptanceLedger < Minitest::Test
  def setup
    @admission = Puma::Admission.new(Object.new, hard_max: 4)
  end

  def test_business_ticket_terminates_exactly_once
    ticket = @admission.accept_ticket!('T-000001')
    assert_equal 'accepted', ticket.state

    @admission.start_ticket!('T-000001')
    assert_equal 'running', @admission.ticket('T-000001').state

    first_finish = @admission.finish_ticket!('T-000001', outcome: 'succeeded', status: 200)
    second_finish = @admission.finish_ticket!('T-000001', outcome: 'failed')
    assert_same first_finish, second_finish
    assert_equal 'succeeded', second_finish.state
    assert_equal({'running' => 0, 'accepted' => 0, 'succeeded' => 1},
                 @admission.ledger_counts.slice('accepted', 'running', 'succeeded'))
  end

  def test_accept_is_idempotent_for_same_id
    first = @admission.accept_ticket!('DUP')
    second = @admission.accept_ticket!('DUP')
    assert_same first, second
    assert_equal 1, @admission.ledger_counts['accepted']
  end

  def test_unknown_ticket_raises
    assert_raises(Puma::Admission::InvalidPolicy) { @admission.finish_ticket!('missing') }
  end

  def test_record_is_json_safe_and_bundles_three_sections
    @admission.accept_ticket!('T-1')
    @admission.finish_ticket!('T-1')
    record = @admission.record(
      pool_stats: { backlog: 0, running: 2, max_threads: 4 },
      socket_wait: { reactor_clients: 3, reactor_max: 9 }
    )
    json = Puma::JSONSerialization.generate(record)
    parsed = JSON.parse(json)
    assert_includes parsed.keys, 'admission'
    assert_includes parsed.keys, 'thread_pool'
    assert_includes parsed.keys, 'socket_wait'
    assert_includes parsed.keys, 'acceptance'
    assert parsed['recorded_at']
    assert_equal Process.pid, parsed['pid']
    assert_equal 2, parsed['thread_pool']['running']
    assert_equal 3, parsed['socket_wait']['reactor_clients']
    assert_equal 'succeeded', parsed['acceptance']['tickets'].first['state']
    assert_equal 1, parsed['acceptance']['ticket_counts']['succeeded']
    # The same record must also be standard-JSON encodable for evidence files.
    JSON.generate(record)
  end
end

class TestThreadPoolFastLane < Minitest::Test
  def test_shift_prefers_fast_queue
    pool = Puma::ThreadPool.new('test', { min_threads: 0, max_threads: 2 }) { |_p, _w| }
    fast_queue = pool.instance_variable_get(:@fast_todo)
    todo = pool.instance_variable_get(:@todo)

    todo << 'normal-1'
    fast_queue << 'fast-1'
    todo << 'normal-2'

    first = pool.with_mutex { pool.send(:shift_work_locked) }
    second = pool.with_mutex { pool.send(:shift_work_locked) }
    third = pool.with_mutex { pool.send(:shift_work_locked) }
    assert_equal 'fast-1', first
    assert_equal 'normal-1', second
    assert_equal 'normal-2', third
    pool.shutdown(-1)
  end

  def test_enqueue_routes_through_classifier_and_stats
    processed = Queue.new
    pool = Puma::ThreadPool.new('test', { min_threads: 1, max_threads: 2 }) do |_processor, work|
      processed << work
    end
    pool.fast_lane_classifier = ->(work) { work.is_a?(Hash) && work[:lane] == 'fast' }

    pool << { lane: 'normal', id: 'n' }
    pool << { lane: 'fast', id: 'f' }

    fast_backlog_seen = nil
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      stats = pool.stats
      fast_backlog_seen = stats[:fast_backlog] if stats[:fast_backlog].positive? || stats[:backlog].zero?
      break if processed.size >= 2
      sleep 0.02
    end

    ids = 2.times.map { processed.pop(timeout: 2)[:id] }
    assert_equal 2, ids.size
    assert_includes ids, 'f'
    assert_includes ids, 'n'
    pool.shutdown(-1)
  end
end

class TestServerAdmissionWiring < Minitest::Test
  def test_server_creates_controller_and_record_shape
    app = ->(_env) { [200, {}, ['ok']] }
    server = Puma::Server.new(app, nil, { min_threads: 0, max_threads: 5 })
    assert_instance_of Puma::Admission, server.admission
    assert_equal 5, server.admission.hard_max

    policy = server.confirm_admission(capacity: 3, fast_reserve: 1, reason: 'unit')
    assert_equal 3, policy.capacity
    record = server.admission_record
    assert record['admission']
    assert record['thread_pool'].is_a?(Hash)
    assert record['socket_wait'].is_a?(Hash)
    assert record['acceptance'].is_a?(Hash)
    JSON.generate(record)

    restored = server.revert_admission!
    assert_equal false, restored.enforced
    assert_raises(Puma::Admission::InvalidPolicy) do
      server.confirm_admission(capacity: 6)
    end
  end
end

class TestAdmissionStatusCommands < Minitest::Test
  class FakeLauncher
    def initialize(server)
      @server = server
    end

    def admission_record
      @server.admission_record
    end

    def apply_admission_policy(capacity:, fast_reserve: nil, reason: nil, source: 'control')
      reserve = fast_reserve.nil? || fast_reserve.to_s.empty? ? nil : Integer(fast_reserve)
      @server.confirm_admission(
        capacity: Integer(capacity),
        fast_reserve: reserve,
        reason: reason,
        source: source
      )
    end

    def revert_admission_policy
      @server.revert_admission!
    end
  end

  def setup
    @server = Puma::Server.new(->(_env) { [200, {}, ['ok']] }, nil,
                               { min_threads: 0, max_threads: 8 })
    @launcher = FakeLauncher.new(@server)
    @app = Puma::App::Status.new(@launcher)
  end

  def call_status(path_info, query = '', method = 'GET', body = nil)
    env = {
      'REQUEST_METHOD' => method,
      'PATH_INFO' => path_info,
      'QUERY_STRING' => query,
      'SERVER_PROTOCOL' => 'HTTP/1.0',
      'rack.input' => body ? StringIO.new(body) : StringIO.new('')
    }
    status, _headers, parts = @app.call(env)
    [status, JSON.parse(parts.first)]
  end

  def test_admission_record_command
    status, payload = call_status('/admission')
    assert_equal 200, status
    assert payload['admission']
    assert payload['thread_pool']
    assert payload['socket_wait']
    assert payload['acceptance']
    assert_equal 0, payload['admission']['policy']['generation']
  end

  def test_apply_and_revert_commands_over_http_surface
    status, payload = call_status('/admission-apply', 'capacity=5&fast_reserve=2&reason=test')
    assert_equal 200, status
    assert_equal 5, payload['policy']['capacity']
    assert_equal 2, payload['policy']['fast_reserve']
    assert_equal true, payload['policy']['enforced']
    assert_equal 'gated', payload['record']['admission']['mode']

    status, payload = call_status('/admission')
    assert_equal 200, status
    assert_equal 5, payload['admission']['policy']['capacity']

    status, payload = call_status('/admission-revert')
    assert_equal 200, status
    assert_equal 8, payload['policy']['capacity']
    assert_equal false, payload['policy']['enforced']
  end

  def test_apply_rejects_invalid_capacity_with_400
    status, payload = call_status('/admission-apply', 'capacity=99')
    assert_equal 400, status
    assert_includes payload['error'], 'exceeds approved max_threads 8'
    assert_equal 0, @server.admission.current_policy['generation']
  end

  def test_revert_without_history_returns_409
    status, payload = call_status('/admission-revert')
    assert_equal 409, status
    assert_equal false, payload['ok']
  end

  def test_unknown_command_still_404
    env = {
      'REQUEST_METHOD' => 'GET',
      'PATH_INFO' => '/nope',
      'QUERY_STRING' => '',
      'SERVER_PROTOCOL' => 'HTTP/1.0',
      'rack.input' => StringIO.new('')
    }
    status, _headers, parts = @app.call(env)
    assert_equal 404, status
    assert_equal 'Unsupported action', parts.first
  end
end
