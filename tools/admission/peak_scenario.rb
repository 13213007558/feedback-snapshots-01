# frozen_string_literal: true

# Reference business scenario for the FB-20261209-SS-R17 admission exercise.
#
# It models the incident from the prompt:
#   * GET  /health        short health requests that must keep P99 < 55 ms
#                          (classified as the `fast` lane by Puma::Admission);
#   * GET  /slow?ms=N     slow requests that occupy processor threads while
#                          queues are building (the `normal` lane);
#   * POST /tickets       the acceptance point: mints a business acceptance
#                          id ("受理编号"), records it in the Puma admission
#                          ledger and returns 202 immediately; a worker inside
#                          the same Puma process later drives the ticket to a
#                          terminal state and finishes the ledger receipt
#                          exactly once;
#   * GET  /tickets/:id   poll a ticket's terminal state;
#   * GET  /scene         JSON snapshot of the scenario's own concurrency
#                          gauges (cross-checks the Puma admission gates).
#
# The file is required by the generated Puma config in
# `peak_policy_check.rb` and can also be reused by an independent probe:
#
#   require_relative 'peak_scenario'
#   Puma::Server.new(PeakScenario.app, nil, { max_threads: 16 }).run
#
# Only the Ruby stdlib is used by this scenario; Puma is already loaded by
# the hosting process.

require 'json'
require 'thread'
require 'uri'

module PeakScenario
  module_function

  def now_ms
    Process.clock_gettime(Process::CLOCK_MONOTONIC, :millisecond)
  end

  class Store
    attr_reader :job_ms, :tickets

    def initialize(job_ms: 120)
      @mutex = Mutex.new
      @tickets = {}
      @sequence = 0
      @job_ms = job_ms
      @slow_active = 0
      @slow_max = 0
      @health_active = 0
      @health_max = 0
      @accept_total = 0
      @terminal_total = 0
    end

    def create_ticket
      @mutex.synchronize do
        @sequence += 1
        @accept_total += 1
        id = format('T-%06d', @sequence)
        @tickets[id] = {
          'ticket_id' => id,
          'state' => 'accepted',
          'created_at_ms' => now_ms,
          'result' => nil,
          'error' => nil
        }
        id
      end
    end

    def complete_ticket(id, state, result: nil, error: nil)
      @mutex.synchronize do
        ticket = @tickets[id]
        return ticket unless ticket
        # Exactly-once terminal transition at the business store too.
        return ticket if %w[succeeded failed cancelled].include?(ticket['state'])

        ticket['state'] = state
        ticket['result'] = result
        ticket['error'] = error
        ticket['terminal_at_ms'] = now_ms
        @terminal_total += 1
        ticket
      end
    end

    def ticket(id)
      @mutex.synchronize { @tickets[id] }
    end

    def track(lane)
      @mutex.synchronize do
        if lane == :slow
          @slow_active += 1
          @slow_max = @slow_active if @slow_max < @slow_active
        else
          @health_active += 1
          @health_max = @health_active if @health_max < @health_active
        end
      end
      begin
        yield
      ensure
        @mutex.synchronize do
          if lane == :slow
            @slow_active -= 1
          else
            @health_active -= 1
          end
        end
      end
    end

    def snapshot
      @mutex.synchronize do
        states = Hash.new(0)
        @tickets.each_value { |ticket| states[ticket['state']] += 1 }
        {
          'pid' => Process.pid,
          'accept_total' => @accept_total,
          'terminal_total' => @terminal_total,
          'ticket_states' => states,
          'slow_active' => @slow_active,
          'slow_max' => @slow_max,
          'health_active' => @health_active,
          'health_max' => @health_max,
          'job_ms' => @job_ms
        }
      end
    end

    def reset_maxima!
      @mutex.synchronize do
        @slow_max = 0
        @health_max = 0
      end
    end

    private

    def now_ms
      Process.clock_gettime(Process::CLOCK_MONOTONIC, :millisecond)
    end
  end

  def json_headers
    { 'content-type' => 'application/json', 'cache-control' => 'no-store' }
  end

  # Build the Rack callable. +options[:job_ms]+ controls ticket work duration.
  def app(options = {})
    store = Store.new(job_ms: options.fetch(:job_ms, 120))

    lambda do |env|
      path = env['PATH_INFO'].to_s
      query = env['QUERY_STRING'].to_s

      server =
        begin
          Puma::Server.current
        rescue StandardError
          nil
        end

      case path
      when '/health'
        store.track(:health) do
          [200, json_headers, [{ 'ok' => true, 'pid' => Process.pid, 'ms' => now_ms }.to_json]]
        end

      when '/slow'
        requested = query[/(?:^|&)ms=(\d+)/, 1]
        ms = requested ? requested.to_i : store.job_ms
        ms = [[ms, 1].max, 5_000].min
        store.track(:slow) do
          sleep(ms / 1000.0)
          [200, { 'content-type' => 'text/plain' }, ["slow #{ms}ms pid=#{Process.pid}\n"]]
        end

      when '/tickets'
        # The acceptance point: mint and return the id before the job finishes.
        id = store.create_ticket
        server&.admission&.accept_ticket!(id, lane: 'normal', detail: { endpoint: '/tickets' })

        Thread.new(server, id, store.job_ms) do |host_server, ticket_id, job_ms|
          begin
            host_server&.admission&.start_ticket!(ticket_id)
            # Jittered downstream work so terminals do not all land together.
            delay = job_ms / 1000.0 * (0.7 + rand * 0.6)
            sleep(delay)
            store.complete_ticket(ticket_id, 'succeeded', result: { answer: 42 })
            host_server&.admission&.finish_ticket!(ticket_id, outcome: 'succeeded', status: 200)
          rescue StandardError => e
            store.complete_ticket(ticket_id, 'failed', error: e.message)
            begin
              host_server&.admission&.finish_ticket!(ticket_id, outcome: 'failed', detail: e.message)
            rescue StandardError
              # Ledger may have rotated the id under extreme load; the business
              # store remains the system of record for the client poll.
            end
          end
        end

        [202, json_headers, [{ 'ticket_id' => id, 'state' => 'accepted' }.to_json]]

      when '/scene'
        store.reset_maxima! if query[/(?:^|&)reset=1(?:&|$)/]
        [200, json_headers, [store.snapshot.to_json]]

      else
        if path.start_with?('/tickets/')
          id = URI.decode_www_form_component(path.delete_prefix('/tickets/'))
          ticket = store.ticket(id)
          if ticket
            [200, json_headers, [ticket.to_json]]
          else
            [404, json_headers, [{ 'error' => 'unknown ticket', 'ticket_id' => id }.to_json]]
          end
        else
          [404, { 'content-type' => 'text/plain' }, ["peak scenario: #{path} not found\n"]]
        end
      end
    end
  end
end
