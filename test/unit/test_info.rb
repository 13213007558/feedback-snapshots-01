# frozen_string_literal: true

require 'test_helper'

module Pitchfork
  class TestInfo < Test
    def test_close_all_ios_except_marked_ones
      if RUBY_VERSION < '3.2.3'
        assert_raises NoMethodError do
          Info.close_all_ios!
        end
      else
        r, w = IO.pipe

        Info.keep_io(w)

        pid = Process.fork do
          Info.close_all_ios!

          w.write(Marshal.dump([
            $stdin.closed?,
            $stdout.closed?,
            $stderr.closed?,
            r.closed?,
            w.closed?
          ]))
          Process.exit!(0)
        end

        _, status = Process.wait2(pid)
        assert_predicate status, :success?

        info = Marshal.load(r)

        assert_equal([
          false, # $stdin
          false, # $stdout
          false, # $stderr
          true, # r
          false, # w
        ], info)
      end
    end

    def test_idle_workers_count
      Info.workers_count = 10
      now = Pitchfork.time_now(true)
      Info.workers_count.times do |i|
        state = SharedMemory.worker_state(i)
        state.ready = true
        state.busy = false
        state.deadline = now + 1_000
      end

      assert_equal 10, Info.workers_count
      assert_equal 10, Info.idle_workers_count

      SharedMemory.worker_state(2).busy = true
      assert_equal 9, Info.idle_workers_count

      SharedMemory.worker_state(3).ready = false
      assert_equal 8, Info.idle_workers_count

      SharedMemory.worker_state(3).busy = true
      assert_equal 8, Info.idle_workers_count

      SharedMemory.worker_state(4).deadline = now - 5
      assert_equal 7, Info.idle_workers_count
    end

    def test_live_and_idle_workers_ignore_previous_generation
      Info.workers_count = 4
      now = Pitchfork.time_now(true)
      SharedMemory.current_generation = 1
      SharedMemory.current_version = 0

      # Two workers from the current generation and ready.
      [0, 1].each do |nr|
        state = SharedMemory.worker_state(nr)
        state.reset!
        state.generation = 1
        state.ready = true
        state.deadline = now + 1_000
      end

      # An old-generation worker still transmitting a long in-flight response.
      # It is ready and has a live deadline but must not welcome new connections.
      old = SharedMemory.worker_state(2)
      old.reset!
      old.generation = 0
      old.ready = true
      old.exiting = true
      old.deadline = now + 1_000

      # An old-generation worker that has not been told to exit yet is equally
      # unable to serve the current rollout, so it is not counted either.
      other_old = SharedMemory.worker_state(3)
      other_old.reset!
      other_old.generation = 0
      other_old.ready = true
      other_old.deadline = now + 1_000

      assert_equal 2, Info.live_workers_count
      assert_equal 2, Info.idle_workers_count
    end

    def test_live_and_idle_workers_ignore_exiting_current_generation
      Info.workers_count = 2
      now = Pitchfork.time_now(true)
      SharedMemory.current_generation = 0
      SharedMemory.current_version = 0

      2.times do |nr|
        state = SharedMemory.worker_state(nr)
        state.reset!
        state.generation = 0
        state.ready = true
        state.deadline = now + 1_000
      end

      assert_equal 2, Info.live_workers_count

      SharedMemory.worker_state(0).exiting = true
      assert_equal 1, Info.live_workers_count
      assert_equal 1, Info.idle_workers_count
    end

    def test_live_and_idle_workers_ignore_other_version
      Info.workers_count = 1
      now = Pitchfork.time_now(true)
      SharedMemory.current_generation = 0
      SharedMemory.current_version = 1

      state = SharedMemory.worker_state(0)
      state.reset!
      state.generation = 0
      state.version = 0
      state.ready = true
      state.deadline = now + 1_000

      assert_equal 0, Info.live_workers_count
      assert_equal 0, Info.idle_workers_count

      state.version = 1
      assert_equal 1, Info.live_workers_count
      assert_equal 1, Info.idle_workers_count
    end

    def test_withdrawn_worker_slot_disappears_from_capacity
      Info.workers_count = 2
      now = Pitchfork.time_now(true)
      SharedMemory.current_generation = 0
      SharedMemory.current_version = 0

      2.times do |nr|
        state = SharedMemory.worker_state(nr)
        state.reset!
        state.generation = 0
        state.ready = true
        state.deadline = now + 1_000
      end

      assert_equal 2, Info.live_workers_count

      # A failed candidate is reaped and its slot reset, leaving no ready flag.
      SharedMemory.worker_state(1).reset!
      assert_equal 1, Info.live_workers_count

      # Even if the flags linger, an expired deadline drops the stale record.
      stale = SharedMemory.worker_state(1)
      stale.generation = 0
      stale.ready = true
      stale.exiting = true
      stale.deadline = now - 1
      assert_equal 1, Info.live_workers_count
    end
  end
end
