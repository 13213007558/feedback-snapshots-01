# frozen_string_literal: true
require 'test_helper'

module Pitchfork
  class TestLogSink < Test
    def setup
      super
      @old = StringIO.new
      @new = StringIO.new
      @sink = LogSink.new(@old)
    end

    def test_write_goes_to_current_destination
      @sink.write("hello")
      assert_equal "hello", @old.string
    end

    def test_logger_compatible
      logger = Logger.new(@sink)
      logger.info("logged")
      assert_match(/logged/, @old.string)
    end

    def test_swap_redirects_new_writes
      @sink.write("before\n")
      @sink.swap(@new)
      @sink.write("after\n")
      assert_equal "before\n", @old.string
      assert_equal "after\n", @new.string
    end

    def test_swap_closes_unpinned_old_destination
      @sink.swap(@new)
      assert_predicate @old, :closed?
      refute_predicate @new, :closed?
    end

    def test_swap_same_io_is_noop
      @sink.swap(@old)
      refute_predicate @old, :closed?
      assert_equal 1, @sink.open_destinations
    end

    def test_pinned_destination_survives_swap_until_unpin
      @sink.pin!
      @sink.swap(@new)
      refute_predicate @old, :closed?
      assert_equal 2, @sink.open_destinations

      # writes from the pinning thread keep going to the old destination
      @sink.write("in-flight\n")
      assert_equal "in-flight\n", @old.string
      assert_equal "", @new.string

      @sink.unpin!
      assert_predicate @old, :closed?
      assert_equal 1, @sink.open_destinations

      @sink.write("after\n")
      assert_equal "after\n", @new.string
    end

    def test_nested_pins_release_in_order
      @sink.pin!
      @sink.pin!
      @sink.swap(@new)
      @sink.unpin!
      refute_predicate @old, :closed?
      @sink.unpin!
      assert_predicate @old, :closed?
    end

    def test_unpin_without_pin_raises
      assert_raises(IOError) { @sink.unpin! }
    end

    def test_pins_are_per_thread
      @sink.pin!
      other = Thread.new do
        assert_raises(IOError) { @sink.unpin! }
        true
      end
      assert other.value
      @sink.unpin!
    end

    def test_swap_is_nonblocking_with_stalled_destination
      reader, writer = IO.pipe
      writer.sync = true
      # fill the pipe buffer so any write to the old destination would block
      chunk = "x" * 4096
      written = 0
      loop do
        case writer.write_nonblock(chunk, exception: false)
        when :wait_writable then break
        else
          written += 1
          raise "pipe never filled" if written > 10_000
        end
      end

      sink = LogSink.new(writer)
      sink.pin! # hold the stalled destination like an in-flight request would

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      sink.swap(@new)
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      assert elapsed < 1, "swap blocked for #{elapsed}s on a stalled destination"

      refute_predicate writer, :closed?
      sink.unpin!
      assert_predicate writer, :closed?
    ensure
      reader.close unless reader.closed?
      writer.close unless writer.closed?
    end

    def test_exactly_once_across_swap
      @sink.pin!
      @sink.write("record-1\n")
      @sink.swap(@new)
      @sink.write("record-2\n")
      @sink.unpin!
      @sink.write("record-3\n")

      assert_equal "record-1\nrecord-2\n", @old.string
      assert_equal "record-3\n", @new.string
    end

    def test_close_closes_all_destinations
      @sink.pin!
      @sink.swap(@new)
      @sink.close
      assert_predicate @old, :closed?
      assert_predicate @new, :closed?
      assert_predicate @sink, :closed?
      assert_raises(IOError) { @sink.swap(StringIO.new) }
      assert_raises(IOError) { @sink.write("x") }
    ensure
      @sink.unpin! rescue nil
    end

    def test_sync_is_applied_to_new_destinations
      io_a = StringIO.new
      io_b = StringIO.new
      sink = LogSink.new(io_a)
      sink.sync = true
      assert io_a.sync
      sink.swap(io_b)
      assert io_b.sync
    end
  end
end
