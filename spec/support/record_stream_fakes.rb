# Test doubles and harness helpers for MessagePack::RecordStream acceptance
# checks.  These are deliberately plain Ruby IO doubles (no real sockets):
# they model a destination that can only accept a finite number of bytes per
# write call, plus scripted latency and permanent failures.

require "stringio"
require "thread"

module RecordStreamFakes
  # Finite-capacity standard-IO double.
  #
  # * +chunk_cap+ limits how many bytes a single +#write+ call accepts, so the
  #   writer must loop to deliver a frame (object-internal short writes).
  # * +write_delay+ slows each acceptance call (a destination that returns late).
  # * +fail_after_bytes+ accepts exactly that many bytes across all calls and
  #   then raises +fail_error+ on the next write (permanent write failure).  The
  #   failing call itself accepts nothing, so the accepted prefix is exactly the
  #   bytes recorded in +received+ and the writer's byte ledger stays exact.
  class CapacityIO
    attr_reader :received, :write_calls, :accepted_bytes, :failures, :write_sizes

    def initialize(chunk_cap: 4096, write_delay: 0.0, fail_after_bytes: nil,
                   fail_error: Errno::EIO, fail_message: "injected permanent write failure")
      @chunk_cap = chunk_cap.to_i
      raise ArgumentError, "chunk_cap must be positive" if @chunk_cap <= 0
      @write_delay = write_delay
      @fail_after_bytes = fail_after_bytes
      @fail_error = fail_error
      @fail_message = fail_message
      @received = String.new.b
      @write_calls = 0
      @accepted_bytes = 0
      @failures = 0
      @write_sizes = []
      @closed = false
      @mutex = Mutex.new
    end

    def write(str)
      payload = str.to_s.b
      @mutex.synchronize do
        @write_calls += 1
        sleep(@write_delay) if @write_delay && @write_delay > 0

        if @fail_after_bytes && @accepted_bytes >= @fail_after_bytes
          @failures += 1
          raise @fail_error.new(@fail_message)
        end

        take = [payload.bytesize, @chunk_cap].min
        if @fail_after_bytes
          remaining = @fail_after_bytes - @accepted_bytes
          take = [take, remaining].min if remaining < take
        end

        accepted = payload.byteslice(0, take)
        @received << accepted
        @accepted_bytes += accepted.bytesize
        @write_sizes << take

        if @fail_after_bytes && @accepted_bytes >= @fail_after_bytes
          # The quota is exhausted; the next write call is the permanent error.
          # (The prefix accepted here is a legitimate short acceptance.)
          nil
        end
        take
      end
    end

    def read(_length)
      raise NotImplementedError, "CapacityIO is a write-side double; use #reader_source"
    end

    def close
      @closed = true
    end

    def closed?
      @closed
    end

    # A fresh read source over every byte the double accepted so far.
    def reader_source
      StringIO.new(@received.dup)
    end
  end

  # Read-side source that releases captured bytes in small chunks with a delay,
  # modelling a peer that consumes / confirms late after the writer succeeded.
  class LaggingByteSource
    attr_reader :reads

    def initialize(bytes, chunk_size: 256, delay: 0.002)
      @source = StringIO.new(bytes.b)
      @chunk_size = chunk_size
      @delay = delay
      @reads = 0
    end

    def read(length)
      @reads += 1
      sleep(@delay) if @delay && @delay > 0
      @source.read([length, @chunk_size].min)
    end

    def close
      @source.close
    end
  end

  # Wraps a real IO read end and returns only small chunks with a delay,
  # forcing the real RecordStream::Reader to loop against a slow real pipe peer.
  class SlowReadWrapper
    attr_reader :reads

    def initialize(io, chunk_size: 4096, delay: 0.002)
      @io = io
      @chunk_size = chunk_size
      @delay = delay
      @reads = 0
    end

    def read(length)
      @reads += 1
      sleep(@delay) if @delay && @delay > 0
      @io.read([length, @chunk_size].min)
    end

    def close
      @io.close if @io.respond_to?(:close)
    end
  end

  # Wraps a real pipe write end and reports short counts to the writer while the
  # bytes still go through the genuine kernel pipe.
  class ShortWriteWriteWrapper
    attr_reader :calls, :accepted_bytes

    def initialize(io, max_write: 1024)
      @io = io
      @max_write = max_write
      @calls = 0
      @accepted_bytes = 0
    end

    def write(str)
      payload = str.to_s.b
      take = [payload.bytesize, @max_write].min
      @io.write(payload.byteslice(0, take))
      @calls += 1
      @accepted_bytes += take
      take
    end

    def close
      @io.close if @io.respond_to?(:close)
    end

    def closed?
      @io.respond_to?(:closed?) && @io.closed?
    end
  end

  # Collects records from a RecordStream::Reader in a background thread and
  # captures either the delivered records or the terminal error.
  class ReaderProbe
    attr_reader :records, :error, :thread, :reader

    def initialize(source, reader_class: MessagePack::RecordStream::Reader, **reader_opts)
      @source = source
      @reader = reader_class.new(source, **reader_opts)
      @records = []
      @error = nil
      @mutex = Mutex.new
      @done = Queue.new
    end

    def start
      @thread = Thread.new do
        begin
          @reader.each { |record| @mutex.synchronize { @records << record } }
        rescue StandardError => e
          @mutex.synchronize { @error = e }
        ensure
          @done << true
        end
      end
      self
    end

    def join(timeout = 30)
      unless @done.pop(timeout: timeout)
        @thread.kill if @thread.alive?
        raise "reader probe did not finish within #{timeout}s"
      end
      self
    end

    def records_snapshot
      @mutex.synchronize { @records.dup }
    end
  end

  module_function

  def deterministic_payload(size, seed_byte = 0x41)
    raise ArgumentError, "size must be nonnegative" if size < 0
    (seed_byte.chr * size).b
  end

  # Run +block+ in a thread and wait up to +timeout+ seconds; return the
  # block's value or raise Timeout::Error-ish RuntimeError.
  def run_threaded(timeout: 30, &block)
    result = Queue.new
    thread = Thread.new do
      begin
        result << [:ok, block.call]
      rescue Exception => e
        result << [:error, e]
      end
    end
    item = result.pop(timeout: timeout)
    if item.nil?
      thread.kill if thread.alive?
      raise "threaded operation timed out after #{timeout}s"
    end
    thread.join(1)
    raise item[1] if item[0] == :error
    item[1]
  end
end
