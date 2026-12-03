# frozen_string_literal: true

class CSV
  # Tracks how much of the source a single CSV instance may pull.
  #
  # Every read that reaches the real input (row separator probing, quote
  # sampling and record chunk filling) is charged here, so look-ahead cannot
  # be hidden from the caller.  Replayed probe samples are not charged twice.
  #
  # The budget belongs to one CSV instance.  A later {CSV.preview} call
  # creates a new budget; it never inherits the previous allowance.
  class ReadBudget
    # The total number of bytes this instance may read, or +nil+.
    attr_reader :limit

    # Bytes actually returned by the underlying input.
    attr_reader :bytes_read

    # Number of reads that returned data.
    attr_reader :read_count

    # Number of read attempts, including EOF probes that returned +nil+.
    attr_reader :read_attempts

    def initialize(limit)
      unless limit.nil? or (limit.is_a?(Integer) and limit >= 0)
        message = "max_read_bytes must be a non-negative Integer: "
        message += limit.inspect
        raise ArgumentError, message
      end
      @limit = limit
      @bytes_read = 0
      @read_count = 0
      @read_attempts = 0
    end

    def unlimited?
      @limit.nil?
    end

    def remaining
      return nil if unlimited?
      [@limit - @bytes_read, 0].max
    end

    # Starts a new reading pass from the configured limit.  Used by
    # CSV#rewind so a rewound instance does not inherit consumed bytes.
    def reset
      @bytes_read = 0
      @read_count = 0
      @read_attempts = 0
      self
    end

    def exhausted?
      !unlimited? and @bytes_read >= @limit
    end

    # Returns how many bytes may be requested from the source.  Never
    # exceeds the remaining allowance.
    def grant(requested = nil)
      return requested if unlimited?
      left = remaining
      return left if requested.nil?
      [requested, left].min
    end

    # Records one attempted source read.  +value+ is the returned \String
    # or +nil+ for an EOF probe.
    def record(value)
      @read_attempts += 1
      if value and !value.empty?
        @read_count += 1
        @bytes_read += value.bytesize
      end
      value
    end

    def to_h
      {
        limit: @limit,
        bytes_read: @bytes_read,
        read_count: @read_count,
        read_attempts: @read_attempts,
        exhausted: exhausted?,
      }
    end
  end

  # Raised when parsing needs another source read but the configured
  # +max_read_bytes+ allowance is used up.  Records already yielded before
  # the stop have been delivered; the next record has not been handed over.
  class ReadLimitError < StandardError
    # Bytes actually read from the source before the stop.
    attr_reader :bytes_read

    # The configured limit.
    attr_reader :read_limit

    # The one-based logical line being parsed when the read was refused,
    # when known.
    attr_reader :lineno

    def initialize(bytes_read, read_limit, lineno = nil)
      @bytes_read = bytes_read
      @read_limit = read_limit
      @lineno = lineno
      message = "Read budget exhausted: #{bytes_read} bytes read"
      message += " (limit #{read_limit})"
      message += " at line #{lineno}" if lineno
      super(message)
    end
  end

  # An input proxy that applies one {ReadBudget} to every underlying read.
  #
  # The proxy implements the small IO surface CSV uses (+gets+, +read+,
  # +eof?+ and encoding/position queries) and forwards everything else to
  # the wrapped input.  Because a \String, a \File and a chunked \IO all
  # pass through the same +gets+ here, the budget criterion is the same for
  # ordinary streams and file reads.
  class ReadLimitedInput
    # The wrapped input.
    attr_reader :input

    # The read budget applied to it.
    attr_reader :budget

    def initialize(input, budget)
      @input = input
      @budget = budget
    end


    def gets(*args)
      separator, requested = gets_arguments(args)
      allowance = budget.grant(requested)
      if allowance == 0
        return eof_probe if eof?
        raise ReadLimitError.new(budget.bytes_read, budget.limit, nil)
      end

      value = begin
        @input.gets(separator, allowance)
      rescue ArgumentError
        # Some IO-like objects only accept a separator; the budget still
        # charges exactly what they return.
        @input.gets(separator)
      end
      budget.record(value)
    end

    def read(length = nil, outbuf = nil)
      allowance = budget.grant(length)
      if allowance == 0
        if eof?
          budget.record(nil)
          return length.nil? ? "".b : nil
        end
        raise ReadLimitError.new(budget.bytes_read, budget.limit, nil)
      end

      value = begin
        if outbuf
          @input.read(allowance, outbuf)
        else
          @input.read(allowance)
        end
      rescue ArgumentError
        @input.read
      end
      value = "".b if value.nil? and length.nil? and eof?
      budget.record(value)
    end

    def eof?
      @input.respond_to?(:eof?) ? @input.eof? : false
    end

    def close
      @input.close if @input.respond_to?(:close)
    end

    def closed?
      @input.respond_to?(:closed?) ? @input.closed? : false
    end

    def respond_to_missing?(name, include_private = false)
      @input.respond_to?(name, include_private) or super
    end

    def method_missing(name, *args, &block)
      if @input.respond_to?(name)
        @input.__send__(name, *args, &block)
      else
        super
      end
    end

    private

    def gets_arguments(args)
      case args.length
      when 0
        [$/ , nil]
      when 1
        [args[0], nil]
      else
        [args[0], args[1]]
      end
    end

    def eof_probe
      budget.record(nil)
      nil
    end
  end
end
