# frozen_string_literal: true

require "pathname"

require_relative "read_limit"

class CSV
  # Raised when a preview stopped because the read budget ran out.  The
  # {PreviewResult} that produced it is attached, so the records delivered
  # before the stop are still available.
  class PreviewLimitError < StandardError
    # The preview outcome, including the delivered rows and the real source
    # read counts.
    attr_reader :result

    def initialize(result)
      @result = result
      message = "Read budget exhausted before the next record: "
      message += "#{result.read_bytes} bytes read"
      message += " (limit #{result.read_limit})"
      super(message)
    end
  end

  # Outcome of one {CSV.preview} call.
  #
  # Three facts are kept separate:
  # - +rows+: complete logical records actually handed to the caller;
  # - +read_bytes+ / +read_count+: bytes and reads actually taken from the
  #   underlying source, including separator probing and quote sampling;
  # - +complete?+: whether the preview reached the end of the source.
  #
  # A budget stop delivers only whole logical records.  A quoted field that
  # spans physical lines is emitted only after its closing quote has been
  # read, so a stop inside that record leaves it undelivered.
  class PreviewResult
    # Delivered complete records (arrays or CSV::Rows).
    attr_reader :rows

    # Bytes returned by the underlying source during this preview.
    attr_reader :read_bytes

    # Read calls that returned data.
    attr_reader :read_count

    # Read attempts, including EOF probes.
    attr_reader :read_attempts

    # The configured byte limit, or +nil+.
    attr_reader :read_limit

    # The per-field size limit, or +nil+.
    attr_reader :max_field_size

    # The underlying source class, before the budget proxy.
    attr_reader :source_class

    # A CSV::PreviewLimitError when the budget stopped the preview.
    attr_reader :error

    def initialize(rows:, budget:, max_field_size:, source_class:)
      @rows = rows
      @read_bytes = budget.bytes_read
      @read_count = budget.read_count
      @read_attempts = budget.read_attempts
      @read_limit = budget.limit
      @max_field_size = max_field_size
      @source_class = source_class
      @error = nil
      @complete = false
    end

    def complete?
      @complete
    end

    # Marks that EOF was reached.  Internal.
    def complete!
      @complete = true
      self
    end

    # Marks that the budget stopped the preview.  Internal.
    def fail!(error)
      @error = error
      @complete = false
      self
    end

    def limited?
      !@read_limit.nil?
    end

    def limited_out?
      !@error.nil?
    end

    # Delivered records as arrays, so results are comparable across runs.
    def to_a
      @rows.map do |row|
        row.is_a?(CSV::Row) ? row.fields : row
      end
    end

    # A JSON-friendly snapshot for a review page or test receipt.
    def to_h
      {
        rows: to_a,
        row_count: @rows.size,
        read_bytes: @read_bytes,
        read_count: @read_count,
        read_attempts: @read_attempts,
        read_limit: @read_limit,
        max_field_size: @max_field_size,
        source_class: @source_class,
        complete: complete?,
        limited_out: limited_out?,
        error: @error&.message,
      }
    end
  end

  # Drives {CSV.preview}.  Each run opens its own source, parser and
  # {ReadBudget}; nothing is shared with a later preview.
  class Preview
    def initialize(source, max_read_bytes:, max_field_size:, options:, &block)
      @source = source
      @max_read_bytes = max_read_bytes
      @max_field_size = max_field_size
      @options = options
      @block = block
    end

    def run
      io, owned = open_source
      budget = ReadBudget.new(@max_read_bytes)
      limited = ReadLimitedInput.new(io, budget)
      csv = nil
      result = nil
      source_class = io.respond_to?(:class) ? io.class : nil
      begin
        csv = CSV.new(limited,
                      max_field_size: @max_field_size,
                      **@options)
        rows = []
        error = nil
        begin
          csv.each do |row|
            rows << row
            @block&.call(row)
          end
        rescue ReadLimitError => read_error
          error = read_error
        end
        result = PreviewResult.new(rows: rows,
                                   budget: budget,
                                   max_field_size: @max_field_size,
                                   source_class: source_class)
        if error
          result.fail!(PreviewLimitError.new(result))
        else
          result.complete!
        end
      ensure
        limited.close if owned
      end
      if result and result.error
        raise result.error
      end

      result
    end

    private

    def open_source
      case @source
      when String
        # A String is CSV content unless it names an existing file, which
        # matches the ordinary CSV.parse vs CSV.read split.
        if File.file?(@source)
          [File.open(@source, "r"), true]
        else
          [StringIO.new(@source), false]
        end
      else
        if @source.respond_to?(:gets) or @source.respond_to?(:read)
          [@source, false]
        else
          [File.open(@source.to_path, "r"), true]
        end
      end
    end
  end
end
