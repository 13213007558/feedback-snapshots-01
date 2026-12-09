# frozen_string_literal: true

require 'time'

module Puma
  # Runtime, reversible admission control and acceptance ledger for one
  # {Puma::Server} (one Puma process in single mode, one worker in cluster
  # mode).
  #
  # The incident this module addresses has three distinct waiting points that
  # are easy to conflate when concurrency is lowered live:
  #
  #   1. accepted TCP sockets waiting in the listener/accept path,
  #   2. fully buffered clients waiting in the {Puma::Reactor} ("socket wait"),
  #   3. work items waiting in the {Puma::ThreadPool} todo queues and running on
  #      processor threads.
  #
  # The HTTP acceptance point (the business issuing an acceptance number,
  # "受理编号") is yet another boundary: a request can already carry an
  # acceptance id while its result has not been produced.
  #
  # {Admission} therefore keeps:
  #
  # * a *policy generation* with an operator-confirmed effective capacity
  #   (`capacity`) and a small fast-lane reservation (`fast_reserve`); every
  #   confirmation is pushed onto an undo stack so the temporary peak policy
  #   can be withdrawn with {#revert!} on the same process and listener;
  # * a lane-aware concurrency gate so requests that *start after* a
  #   confirmation never exceed the effective capacity, while the configured
  #   `max_threads` stays the hard thread ceiling and is never raised;
  # * an acceptance ledger where business acceptance ids ({#accept_ticket!})
  #   and Puma request receipts ({#begin_request}) each reach exactly one
  #   terminal state ({#finish_ticket!}, {#end_request});
  # * {#record}, one JSON-safe snapshot combining the policy/gate gauges with
  #   the thread-pool stats, the reactor socket-wait count and the acceptance
  #   list ("同一段记录").
  #
  # When no policy has been confirmed the controller is in `native` mode:
  # {#begin_request} does not take a gate slot, so Puma's historic scheduling
  # and the upstream test suite are unchanged.
  class Admission
    class Error < StandardError; end
    class InvalidPolicy < Error; end
    class Unavailable < Error; end

    # Path prefixes that carry short health/readiness traffic. Such requests
    # are classified as the `fast` lane so the reserved fast capacity and the
    # pool's priority dequeue protect their P99 when slow requests fill the
    # normal lane.
    DEFAULT_FAST_PATHS = [
      %r{\A/health(?:/|\z)},
      %r{\A/healthz(?:/|\z)},
      %r{\A/ready(?:/|\z)},
      %r{\A/readyz(?:/|\z)},
      %r{\A/ping(?:/|\z)},
      %r{\A/up(?:/|\z)}
    ].freeze

    TERMINAL_OUTCOMES = %w[succeeded failed cancelled].freeze

    REQUEST_RECEIPT_LIMIT = 200
    TICKET_LEDGER_LIMIT = 2000
    POLICY_HISTORY_LIMIT = 50

    # An immutable effective-capacity policy generation.
    class Policy
      attr_reader :generation, :capacity, :fast_reserve, :source, :reason,
                  :confirmed_at, :enforced

      def initialize(generation:, capacity:, fast_reserve:, source:, reason:,
                      confirmed_at:, enforced:)
        @generation = generation
        @capacity = capacity
        @fast_reserve = fast_reserve
        @source = source.to_s
        @reason = reason.to_s
        @confirmed_at = confirmed_at
        @enforced = enforced
      end

      def self.baseline(hard_max, at)
        new(generation: 0, capacity: hard_max, fast_reserve: 0,
            source: 'baseline', reason: 'configured max_threads',
            confirmed_at: at, enforced: false)
      end

      def undo_values
        { capacity: @capacity, fast_reserve: @fast_reserve,
          source: @source, generation: @generation }
      end

      def to_h
        {
          'generation' => @generation,
          'capacity' => @capacity,
          'fast_reserve' => @fast_reserve,
          'source' => @source,
          'reason' => @reason,
          'confirmed_at' => @confirmed_at.iso8601(3),
          'enforced' => @enforced
        }
      end
    end

    # One acceptance item (a business ticket or a Puma request receipt).
    class Receipt
      attr_reader :id, :kind, :lane, :generation, :state, :created_at,
                  :updated_at, :terminal_at, :status_code, :detail, :gate_slot, :path

      def initialize(id:, kind:, lane:, generation:, state:, at:, detail: nil,
                      gate_slot: false, path: nil)
        @id = id
        @kind = kind
        @lane = lane
        @generation = generation
        @state = state
        @created_at = at
        @updated_at = at
        @terminal_at = nil
        @status_code = nil
        @detail = detail
        @gate_slot = gate_slot
        @path = path
      end

      def mark_running!(at)
        @state = 'running'
        @updated_at = at
      end

      def take_gate_slot!
        @gate_slot = true
      end

      def finish!(state, at, status_code: nil, detail: nil)
        @state = state
        @terminal_at = at
        @updated_at = at
        @status_code = status_code
        @detail = detail unless detail.nil?
      end

      def terminal?
        TERMINAL_OUTCOMES.include?(@state)
      end

      def to_h
        {
          'id' => @id,
          'kind' => @kind,
          'lane' => @lane,
          'path' => @path,
          'generation' => @generation,
          'state' => @state,
          'status_code' => @status_code,
          'created_at' => @created_at.iso8601(3),
          'updated_at' => @updated_at.iso8601(3),
          'terminal_at' => @terminal_at&.iso8601(3),
          'detail' => @detail
        }
      end
    end

    attr_reader :hard_max

    def initialize(server, hard_max:, fast_paths: nil)
      @server = server
      @hard_max = Integer(hard_max)
      raise InvalidPolicy, 'admission hard max must be a positive integer' if @hard_max < 1

      @fast_paths = Array(fast_paths).map do |pattern|
        pattern.is_a?(Regexp) ? pattern : Regexp.new(pattern.to_s)
      end
      @fast_paths.concat(DEFAULT_FAST_PATHS)

      @mutex = Mutex.new
      @condition = ConditionVariable.new

      now = Time.now
      @current = Policy.baseline(@hard_max, now)
      @undo_stack = []
      @policy_history = [@current.to_h]

      @active = { 'fast' => 0, 'normal' => 0 }
      @waiters = { 'fast' => 0, 'normal' => 0 }
      @generation_starts = Hash.new { |hash, key| hash[key] = { 'fast' => 0, 'normal' => 0 } }
      @closed = false

      @tickets = {}
      @ticket_order = []
      @ticket_state_counts = Hash.new(0)
      @ticket_sequence = 0

      @requests = []
      @request_sequence = 0
      @request_total = 0
      @request_active = 0
      @request_terminal = 0
    end

    # The configured thread ceiling may itself be changed through
    # {Puma::Server#update_thread_pool_min_max}; the admission gate never lets
    # the effective capacity exceed it.
    def update_hard_max(max)
      @mutex.synchronize { @hard_max = Integer(max) }
    end

    def current_policy
      @mutex.synchronize { @current.to_h }
    end

    def native_mode?
      @mutex.synchronize { !@current.enforced }
    end

    # Classify a Rack env (or any object responding to +#env+) into `fast` or
    # `normal`. Explicit opt-in via `X-Puma-Lane: fast`, `X-Priority: fast`
    # or `?lane=fast`/`?priority=fast`, plus the built-in health prefixes.
    def fast_lane?(work_or_env)
      env =
        if work_or_env.is_a?(Hash)
          work_or_env
        elsif work_or_env.respond_to?(:env)
          work_or_env.env
        end
      return false unless env.is_a?(Hash)

      return true if env['HTTP_X_PUMA_LANE'].to_s.downcase == 'fast'
      return true if env['HTTP_X_PRIORITY'].to_s.downcase == 'fast'

      query = env['QUERY_STRING'].to_s
      return true if /(?:^|&)(?:lane|priority)=fast(?:&|$)/i.match?(query)

      path = env['PATH_INFO'].to_s
      @fast_paths.any? { |pattern| pattern.match?(path) }
    end

    # Confirm a new effective capacity for requests starting after this call.
    # The previous policy is retained for {#revert!}.
    #
    # @param capacity [Integer] effective maximum concurrently started requests
    # @param fast_reserve [Integer, nil] slots reserved for the fast lane
    # @param reason [String, nil] operator/business reason recorded in history
    # @param source [String] where the confirmation came from
    # @return [Policy] the new current policy
    def confirm(capacity:, fast_reserve: nil, reason: nil, source: 'ops')
      cap = Integer(capacity)
      reserve = fast_reserve.nil? ? default_fast_reserve(cap) : Integer(fast_reserve)

      @mutex.synchronize do
        validate_policy_locked!(cap, reserve)

        @undo_stack << @current.undo_values
        generation = @current.generation + 1
        policy = Policy.new(
          generation: generation,
          capacity: cap,
          fast_reserve: reserve,
          source: source,
          reason: reason,
          confirmed_at: Time.now,
          enforced: true
        )
        @current = policy
        append_history_locked!(policy)
        @condition.broadcast
        policy
      end
    end

    # Withdraw the most recent confirmed policy and restore the previous one.
    # Restoring the baseline capacity returns the controller to native mode.
    # Returns the restored policy, or nil when there is nothing to undo.
    def revert!
      @mutex.synchronize do
        return nil if @undo_stack.empty?

        previous = @undo_stack.pop
        generation = @current.generation + 1
        enforced = !(previous[:capacity] == @hard_max && previous[:fast_reserve] == 0)
        policy = Policy.new(
          generation: generation,
          capacity: previous[:capacity],
          fast_reserve: previous[:fast_reserve],
          source: 'revert',
          reason: "undo #{previous[:source]}##{previous[:generation]}",
          confirmed_at: Time.now,
          enforced: enforced
        )
        @current = policy
        append_history_locked!(policy)
        @condition.broadcast
        policy
      end
    end

    # Stop gate waiting during server shutdown; in-flight requests still drain.
    def shutdown!
      @mutex.synchronize do
        @closed = true
        @condition.broadcast
      end
    end

    # Begin tracking one Puma request at the application boundary. Returns a
    # receipt that must be passed to {#end_request} exactly once. In gated
    # mode this blocks the processor thread until a lane slot is available,
    # which is the enforcement point for the confirmed capacity.
    def begin_request(work_or_env)
      env =
        if work_or_env.is_a?(Hash)
          work_or_env
        elsif work_or_env.respond_to?(:env)
          work_or_env.env
        end
      lane = fast_lane?(env) ? 'fast' : 'normal'
      path = env.is_a?(Hash) ? env['PATH_INFO'].to_s : nil
      at = Time.now

      @mutex.synchronize do
        @request_sequence += 1
        receipt = Receipt.new(
          id: format('REQ-%06d', @request_sequence),
          kind: 'request',
          lane: lane,
          path: path,
          generation: @current.generation,
          state: 'accepted',
          at: at
        )
        @requests << receipt
        @requests.shift if @requests.size > REQUEST_RECEIPT_LIMIT
        @request_total += 1
        @request_active += 1

        if @current.enforced && !@closed
          @waiters[lane] += 1
          begin
            until @closed || slot_available_locked?(lane)
              @condition.wait(@mutex)
            end
          ensure
            @waiters[lane] -= 1
          end

          unless @closed
            @active[lane] += 1
            receipt.take_gate_slot!
            @generation_starts[@current.generation][lane] += 1
          end
        end

        receipt.mark_running!(Time.now)
        receipt
      end
    end

    # Terminate a request receipt exactly once and release its gate slot.
    def end_request(receipt, status: nil, error: nil)
      return unless receipt

      @mutex.synchronize do
        @request_active -= 1 if @request_active > 0
        @request_terminal += 1

        if receipt.gate_slot
          @active[receipt.lane] -= 1 if @active[receipt.lane] > 0
          @condition.broadcast
        end

        outcome = if error
                    'failed'
                  elsif status && status.to_i >= 500
                    'failed'
                  else
                    'succeeded'
                  end
        status_code = status.nil? ? nil : status.to_i
        receipt.finish!(outcome, Time.now, status_code: status_code)
      end
    end

    # Register a business acceptance id (the "受理编号" returned to a client).
    # Registering the same id again is idempotent and returns the existing
    # ticket, so retried submissions never create a second work item.
    def accept_ticket!(id = nil, lane: 'normal', detail: nil)
      @mutex.synchronize do
        if id && (existing = @tickets[id.to_s])
          return existing
        end

        @ticket_sequence += 1
        ticket_id = id ? id.to_s : format('T-%06d', @ticket_sequence)
        lane = lane == 'fast' ? 'fast' : 'normal'
        ticket = Receipt.new(
          id: ticket_id,
          kind: 'business',
          lane: lane,
          generation: @current.generation,
          state: 'accepted',
          at: Time.now,
          detail: detail
        )
        @tickets[ticket_id] = ticket
        @ticket_order << ticket_id
        if @ticket_order.size > TICKET_LEDGER_LIMIT
          evicted = @ticket_order.shift
          @tickets.delete(evicted)
        end
        @ticket_state_counts['accepted'] += 1
        ticket
      end
    end

    def start_ticket!(id)
      @mutex.synchronize do
        ticket = @tickets[id.to_s] or raise InvalidPolicy, "unknown acceptance id #{id.inspect}"
        if ticket.state == 'accepted'
          @ticket_state_counts['accepted'] -= 1
          ticket.mark_running!(Time.now)
          @ticket_state_counts['running'] += 1
        end
        ticket
      end
    end

    # Move a business ticket to a terminal state exactly once. A second call
    # for an already terminal id returns the same receipt and does not touch
    # the counters, so every accepted piece of work has exactly one ending.
    def finish_ticket!(id, outcome: 'succeeded', status: nil, detail: nil)
        outcome = outcome.to_s
      raise InvalidPolicy, "unknown terminal outcome #{outcome.inspect}" unless TERMINAL_OUTCOMES.include?(outcome)

      @mutex.synchronize do
        ticket = @tickets[id.to_s] or raise InvalidPolicy, "unknown acceptance id #{id.inspect}"
        return ticket if ticket.terminal?

        previous_state = ticket.state
        @ticket_state_counts[previous_state] -= 1 if @ticket_state_counts[previous_state].positive?
        ticket.finish!(outcome, Time.now, status_code: status, detail: detail)
        @ticket_state_counts[outcome] += 1
        ticket
      end
    end

    def ticket(id)
      @mutex.synchronize { @tickets[id.to_s] }
    end

    def tickets_snapshot(limit: 100)
      @mutex.synchronize do
        @ticket_order.last(limit).map { |ticket_id| @tickets[ticket_id].to_h }
      end
    end

    def ledger_counts
      @mutex.synchronize { @ticket_state_counts.dup }
    end

    # Build the single JSON-safe evidence record that pairs the admission
    # state with the thread-pool stats, reactor socket wait and acceptance
    # list. +pool_stats+ and +socket_wait+ are supplied by {Puma::Server} so
    # this class stays decoupled from the pool/reactor internals.
    def record(pool_stats: {}, socket_wait: {})
      @mutex.synchronize do
        generation_starts = @generation_starts.map do |generation, lanes|
          [generation.to_s, { 'fast' => lanes['fast'], 'normal' => lanes['normal'] }]
        end.to_h

        {
          'recorded_at' => Time.now.iso8601(3),
          'pid' => Process.pid,
          'admission' => {
            'enabled' => @current.enforced,
            'mode' => @current.enforced ? 'gated' : 'native',
            'hard_max_threads' => @hard_max,
            'policy' => @current.to_h,
            'policy_history' => @policy_history.last(POLICY_HISTORY_LIMIT),
            'gates' => {
              'active_total' => @active['fast'] + @active['normal'],
              'active_fast' => @active['fast'],
              'active_normal' => @active['normal'],
              'waiters_fast' => @waiters['fast'],
              'waiters_normal' => @waiters['normal'],
              'closed' => @closed
            },
            'generation_starts' => generation_starts
          },
          'thread_pool' => stringify_keys(pool_stats),
          'socket_wait' => {
            'reactor_clients' => socket_wait.fetch(:reactor_clients, 0).to_i,
            'reactor_max' => socket_wait.fetch(:reactor_max, 0).to_i
          },
          'acceptance' => {
            'ticket_counts' => @ticket_state_counts.dup,
            'tickets' => @ticket_order.last(100).map { |ticket_id| @tickets[ticket_id].to_h },
            'request_receipts' => {
              'total' => @request_total,
              'active' => @request_active,
              'terminal' => @request_terminal,
              'recent' => @requests.last(50).map(&:to_h)
            }
          }
        }
      end
    end

    private

    def default_fast_reserve(capacity)
      [(capacity / 4).floor, 1].max
    end

    def validate_policy_locked!(capacity, fast_reserve)
      raise InvalidPolicy, "capacity must be a positive integer (got #{capacity.inspect})" if capacity < 1
      raise InvalidPolicy, "capacity #{capacity} exceeds approved max_threads #{@hard_max}" if capacity > @hard_max
      if fast_reserve < 0 || fast_reserve > capacity
        raise InvalidPolicy, "fast_reserve must be between 0 and capacity (got #{fast_reserve})"
      end
    end

    def slot_available_locked?(lane)
      active_total = @active['fast'] + @active['normal']
      return false if active_total >= @current.capacity

      if lane == 'normal'
        normal_quota = @current.capacity - @current.fast_reserve
        return false if @active['normal'] >= normal_quota
      end

      true
    end

    def append_history_locked!(policy)
      @policy_history << policy.to_h
      @policy_history.shift if @policy_history.size > POLICY_HISTORY_LIMIT
    end

    def stringify_keys(hash)
      hash.each_with_object({}) { |(key, value), out| out[key.to_s] = value }
    end
  end
end
