# -*- encoding: binary -*-
# frozen_string_literal: true

module Pitchfork
  # LogSink is an IO-like object suitable as a log destination
  # (e.g. for +Logger.new+) whose underlying stream can be swapped
  # at runtime, without restarting the server and without blocking
  # the process that serves requests.
  #
  # It is designed around the failure modes of naive log rotation:
  #
  # * +swap+ never touches the previous destination: it doesn't write
  #   to it, flush it or close it synchronously, so a stalled log
  #   receiver can never block the process calling +swap+.  The
  #   previous destination is closed once the last thread holding it
  #   releases it (natural drain).
  #
  # * A thread can pin the current destination with +pin!+/+unpin!+.
  #   While pinned, all writes from that thread keep going to the
  #   pinned destination, so the records of a single operation always
  #   land in a single destination, exactly once, even if +swap+ is
  #   called concurrently.  Pitchfork pins the destination for the
  #   duration of each request when a listener is configured with a
  #   LogSink (see the +log_sink+ listener option).
  #
  # LogSink is thread-safe, but like most of Pitchfork it must not be
  # used from a signal handler (it relies on a Mutex).  Call +swap+
  # from a regular thread or process, e.g. a control thread watching
  # for a rotation command.
  class LogSink
    # :stopdoc:
    class Destination
      attr_reader :io
      attr_accessor :refs
      attr_writer :retired

      def initialize(io)
        @io = io
        @refs = 0
        @retired = false
      end

      def retired?
        @retired
      end
    end
    # :startdoc:

    def initialize(io)
      @mutex = Mutex.new
      @current = Destination.new(io)
      @retired = []
      @closed = false
      @sync = nil
      @pin_key = "pitchfork_log_sink_pins_#{object_id}".freeze
    end

    # The IO currently receiving unpinned writes.
    def io
      @mutex.synchronize { @current.io }
    end

    def closed?
      @mutex.synchronize { @closed }
    end

    # Installs +new_io+ as the destination for future writes and
    # returns immediately.  The previous destination is left
    # untouched: it is closed once the last pin holding it is
    # released.  Returns self.
    def swap(new_io)
      drained = @mutex.synchronize do
        raise IOError, "cannot swap a closed LogSink" if @closed
        return self if new_io.equal?(@current.io)

        old = @current
        @current = Destination.new(new_io)
        apply_sync(@current)
        old.retired = true
        if old.refs == 0
          old.io
        else
          @retired << old
          nil
        end
      end
      close_io(drained)
      self
    end

    # Pins the current destination for the calling thread: subsequent
    # writes from this thread go to that destination until +unpin!+ is
    # called, even across swaps.  Pins nest; every +pin!+ must be
    # balanced by an +unpin!+.
    def pin!
      dest = @mutex.synchronize do
        raise IOError, "cannot pin a closed LogSink" if @closed
        @current.refs += 1
        @current
      end
      pins << dest
      dest.io
    end

    # Releases the most recent +pin!+ of the calling thread.  When the
    # released destination was swapped out and this was its last pin,
    # its IO is closed.
    def unpin!
      dest = pins.pop or raise IOError, "unpin! without a matching pin!"
      release(dest)
      dest.io
    end

    # Number of destinations currently held open, including the active
    # one.  Exposed for tests and introspection.
    def open_destinations
      @mutex.synchronize { 1 + @retired.size }
    end

    def write(message)
      if (dest = pins.last)
        dest.io.write(message)
      else
        dest = @mutex.synchronize do
          raise IOError, "closed stream" if @closed
          @current.refs += 1
          @current
        end
        begin
          dest.io.write(message)
        ensure
          release(dest)
        end
      end
    end

    def <<(message)
      write(message)
      self
    end

    def flush
      io = current_io
      io.flush if io.respond_to?(:flush)
      self
    end

    def sync=(bool)
      @mutex.synchronize do
        @sync = bool
        apply_sync(@current)
      end
      bool
    end

    def sync
      io = current_io
      io.respond_to?(:sync) ? io.sync : true
    end

    def fileno
      current_io.fileno
    end

    # Closes the sink and every destination it still holds, including
    # ones waiting for pins to be released.
    def close
      ios = @mutex.synchronize do
        next if @closed

        @closed = true
        [@current.io, *@retired.map(&:io)]
      end
      return unless ios

      ios.each { |io| close_io(io) }
      nil
    end

    private

    def pins
      Thread.current.thread_variable_get(@pin_key) ||
        Thread.current.thread_variable_set(@pin_key, [])
    end

    def current_io
      @mutex.synchronize { @current.io }
    end

    def apply_sync(dest)
      dest.io.sync = @sync if !@sync.nil? && dest.io.respond_to?(:sync=)
    rescue IOError
      # destination is being closed by its owner
    end

    def release(dest)
      drained = @mutex.synchronize do
        dest.refs -= 1
        if dest.retired? && dest.refs == 0
          @retired.delete(dest)
          dest.io
        end
      end
      close_io(drained)
      nil
    end

    def close_io(io)
      io.close if io && !io.closed?
    rescue IOError, SystemCallError
      nil
    end
  end
end
