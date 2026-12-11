# frozen_string_literal: false
# Self-contained minitest coverage for RingFinger discovery-window semantics:
# late replies from retired instances are never promoted, remain traceable to
# their source address and window deadline, and do not accumulate.
$LOAD_PATH.unshift File.expand_path('../../lib', __dir__)

require 'minitest/autorun'
require 'socket'
require 'drb/drb'
require 'rinda/ring'
require 'rinda/tuplespace'

module Rinda
  module LoopbackAvailable
    def loopback_available?
      socket = Socket.new(:AF_INET, :SOCK_DGRAM, 0)
      socket.bind(Addrinfo.udp('127.0.0.1', 0))
      socket.close
      true
    rescue Errno::EACCES, Errno::EPERM, Errno::EADDRNOTAVAIL
      false
    end
  end

  class TestCandidateRegistry < Minitest::Test
    def setup
      @registry = RingFinger::CandidateRegistry.new
    end

    def test_accepts_only_inside_open_window
      ts = Object.new
      @registry.open(0.2)
      candidate = @registry.accept(ts)
      refute_nil candidate
      assert_same ts, candidate.ts
      assert_kind_of Time, candidate.deadline
    end

    def test_rejects_and_logs_late_reply_after_window
      old_ts = Object.new
      @registry.open(0.15)
      @registry.accept(Object.new)
      @registry.close
      assert_nil @registry.accept(old_ts)

      late = @registry.late_replies
      assert_equal 1, late.size
      assert_kind_of Time, late.first[:deadline]
      assert late.first.key?(:uri)
      assert_empty @registry.accepted.select { |c| c.ts.equal?(old_ts) }
    end

    def test_late_reply_keeps_original_deadline_after_close
      @registry.open(0.1)
      deadline = @registry.accept(Object.new).deadline
      @registry.close
      @registry.accept(Object.new)
      assert_equal deadline, @registry.late_replies.first[:deadline]
    end

    def test_deduplicates_answers_within_a_window
      ts = Object.new
      @registry.open(0.2)
      first = @registry.accept(ts)
      second = @registry.accept(ts)
      refute_nil first
      assert_nil second
      assert_equal 1, @registry.candidates.size
    end

    def test_late_reply_log_is_bounded
      @registry.open(0.05)
      @registry.close
      (RingFinger::MAX_LATE_REPLIES + 25).times { @registry.accept(Object.new) }
      assert_operator @registry.late_replies.size, :<=, RingFinger::MAX_LATE_REPLIES
      assert_empty @registry.candidates
    end

    def test_close_returns_all_accepted_in_arrival_order
      @registry.open(0.3)
      first = Object.new
      second = Object.new
      @registry.accept(first)
      @registry.accept(second)
      accepted = @registry.close
      assert_same first, accepted.first.ts
      assert_same second, accepted.last.ts
    end
  end

  class TestRingFingerLateReply < Minitest::Test
    include LoopbackAvailable

    def setup
      skip 'DRb loopback unavailable in this environment' unless loopback_available?
      DRb.start_service("druby://127.0.0.1:0") unless DRb.primary_server
      @finger = RingFinger.new(['127.0.0.1'], 0)
      def @finger.send_message(address, message); end
    end

    def test_late_reply_is_never_delivered_or_promoted
      old_ts = Object.new
      new_ts = Object.new
      delivered = []
      thread = Thread.new { @finger.lookup_ring(0.2) { |ts| delivered << ts } }
      sleep 0.03
      @finger.handle_reply(new_ts)
      sleep 0.3
      @finger.handle_reply(old_ts)
      thread.join

      assert_equal [new_ts], delivered
      assert_same new_ts, @finger.primary
      assert_empty @finger.to_a
      assert_equal 1, @finger.late_replies.size
      assert_empty @finger.candidate_registry.accepted.select { |c| c.ts.equal?(old_ts) }
    end

    def test_stale_primary_is_refreshed_by_a_new_query
      old_ts = Object.new
      new_ts = Object.new

      run_discovery(old_ts)
      assert_same old_ts, @finger.primary

      @finger.instance_variable_get(:@primary_candidate)
             .instance_variable_set(:@deadline, Time.now - 1)
      @finger.send(:forget_stale!)
      assert_nil @finger.primary

      run_discovery(new_ts)
      assert_same new_ts, @finger.primary
    end

    def test_to_a_returns_tuplespaces_not_candidates
      ts_a = Object.new
      ts_b = Object.new
      run_discovery(ts_a, ts_b)
      assert_includes @finger.to_a, ts_b
      assert(@finger.to_a.all? { |x| !x.is_a?(RingFinger::Candidate) })
    end

    private

    def run_discovery(*answers)
      thread = Thread.new { @finger.lookup_ring(0.2) { } }
      sleep 0.03
      answers.each { |ts| @finger.handle_reply(ts) }
      thread.join
    end
  end

  class TestRingFingerWireDiscovery < Minitest::Test
    include LoopbackAvailable

    def setup
      skip 'loopback sockets unavailable in this environment' unless loopback_available?
      @port = 43_000 + (Process.pid % 500)
      @ts = TupleSpace.new
      begin
        @server = RingServer.new(@ts, ['127.0.0.1'], @port)
      rescue Errno::EACCES, Errno::EPERM, Errno::EADDRNOTAVAIL => e
        skip "UDP ring discovery unavailable in this environment: #{e.class}"
      end
      DRb.start_service("druby://127.0.0.1:0") unless DRb.primary_server
      @finger = RingFinger.new(['127.0.0.1'], @port)
    end

    def teardown
      @server&.shutdown
    end

    def test_real_udp_drb_discovery_returns_tuplespace
      found = nil
      thread = Thread.new { @finger.lookup_ring(0.5) { |ts| found = ts } }
      thread.join
      assert_same @ts, found
      assert_same @ts, @finger.lookup_ring_any(0.5)
    end

    def test_directory_entry_count_stays_consistent_through_swap
      entry = @ts.write([:name, :svc, :OLD, 'old'], 30)
      assert_equal 1, @ts.read_all([:name, nil, nil, nil]).size
      entry.cancel
      assert_equal 0, @ts.read_all([:name, nil, nil, nil]).size
      @ts.write([:name, :svc, :NEW, 'new'], 30)
      assert_equal 1, @ts.read_all([:name, nil, nil, nil]).size
    end

    def test_healthy_discovery_latency_under_150ms
      latencies = Array.new(7) do
        start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        @finger.lookup_ring_any(0.5)
        Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
      end.sort
      p99 = latencies[[(latencies.size * 0.99).floor, latencies.size - 1].min]
      assert_operator p99 * 1000.0, :<, 150.0
    end
  end
end
