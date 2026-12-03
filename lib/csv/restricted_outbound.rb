# frozen_string_literal: true

require "pathname"

class CSV
  # Raised when the approved disclosure columns cannot be resolved against the
  # completely parsed header record. The scope is decided from parsed fields,
  # never from raw byte positions, so a missing or renamed approved column is
  # rejected before any partner record is written.
  class RestrictedColumnError < ArgumentError; end

  # Raised by {RestrictedOutbound#publish} when a destination failure is not
  # captured into the {DeliveryReport} (see +:raise_on_delivery_error+).
  # The ledger is attached as {#report} so callers can still tell which logical
  # records were published, partially written, or never consumed.
  class DeliveryInterrupted < StandardError
    attr_reader :report, :delivery_error

    def initialize(report, delivery_error)
      @report = report
      @delivery_error = delivery_error
      super("Restricted outbound delivery stopped at logical record " \
            "##{report.partial_index}: #{delivery_error.class}: " \
            "#{delivery_error.message}")
    end
  end

  # Delivery state of one logical CSV record in a restricted outbound run.
  module DeliveryState
    # The complete projected record was encoded and accepted by the destination
    # (and flushed when requested). The record is a finished public product.
    PUBLISHED = :published

    # The destination failed while accepting the record. Some bytes may already
    # have reached the target, but the logical record was not delivered whole.
    PARTIAL = :partial

    # The record was never pulled from the parsed stream because the run stopped
    # at an earlier failure.
    PENDING = :pending
  end

  # Ledger entry for a single logical source record. Only the approved,
  # projected fields are retained: the restricted source fields never enter
  # the report.
  DeliveryEntry = Struct.new(
    :index,
    :state,
    :projected_fields,
    :encoded_line,
    :bytes_written,
    :error,
    keyword_init: true
  ) do
    def published?
      state == DeliveryState::PUBLISHED
    end

    def partial?
      state == DeliveryState::PARTIAL
    end

    def pending?
      state == DeliveryState::PENDING
    end

    def error_message
      error&.message
    end
  end

  # The delivery ledger returned by {RestrictedOutbound#publish}.
  #
  # It classifies every record the run reached. Records after the stop point are
  # not represented as entries because they were never consumed; use
  # {#classification} with the known total record count (for example a fixture
  # file) to obtain the explicit +pending+ index range.
  class DeliveryReport
    attr_reader :entries,
                :approved_columns,
                :approved_indices,
                :output_header,
                :error,
                :parse_error

    def initialize(approved_columns:, approved_indices:, output_header:)
      @approved_columns = approved_columns
      @approved_indices = approved_indices
      @output_header = output_header
      @entries = []
      @error = nil
      @parse_error = nil
      @completed = false
    end

    # @api private
    def add_entry(entry)
      @entries << entry
      entry
    end

    def published_entries
      entries.select(&:published?)
    end

    def partial_entry
      entries.find(&:partial?)
    end

    def pending_entries
      entries.select(&:pending?)
    end

    # Zero-based indices of fully delivered data records, in stream order.
    def published_indices
      published_entries.map(&:index)
    end

    # Zero-based index of the record that was partially written, or +nil+.
    def partial_index
      partial_entry&.index
    end

    # Number of data records the publisher pulled from the parsed stream.
    def attempted_count
      entries.size
    end

    # Zero-based index of the first logical record that was never consumed.
    def next_index
      entries.size
    end

    def stopped?
      !@error.nil? || !@parse_error.nil?
    end

    def completed?
      @completed
    end

    # @api private
    def mark_completed!
      @completed = true
    end

    # @api private
    def fail_delivery!(error)
      @error = error
    end

    # @api private
    def fail_parse!(error)
      @parse_error = error
    end

    # Three-bucket classification.
    #
    # With +total_records+ given (the known number of logical data records in a
    # finite source such as a fixture file), returns:
    #   { published: [0], partial: [1], pending: [2, 3] }
    # For an unbounded stream the +pending+ bucket is +nil+; {#next_index}
    # points at the first unconsumed record.
    def classification(total_records = nil)
      pending = if total_records
                  (next_index...total_records).to_a
                end
      {
        published: published_indices,
        partial: partial_entry ? [partial_entry.index] : [],
        pending: pending,
      }
    end

    # JSON-friendly snapshot of the ledger.
    def to_h
      {
        approved_columns: @approved_columns,
        approved_indices: @approved_indices,
        output_header: @output_header,
        completed: @completed,
        stopped: stopped?,
        next_index: next_index,
        classification: classification,
        entries: entries.map do |entry|
          {
            index: entry.index,
            state: entry.state,
            projected_fields: entry.projected_fields,
            bytes_written: entry.bytes_written,
            error_class: entry.error&.class&.name,
            error_message: entry.error&.message,
          }
        end,
        delivery_error: @error && {
          class: @error.class.name,
          message: @error.message,
        },
        parse_error: @parse_error && {
          class: @parse_error.class.name,
          message: @parse_error.message,
        },
      }
    end

    alias_method :summary, :to_h
  end

  # Streams a CSV source from an IO and forwards a per-record, column-restricted
  # export to a partner destination.
  #
  # The pipeline keeps the two progress boundaries separate:
  # * Parsing completes one logical record first. Quoted notes that span
  #   multiple physical lines (and arrive in arbitrary segments/chunks) are
  #   merged by the CSV parser before projection happens.
  # * Projection then selects only the approved columns from that complete
  #   record and re-encodes it with the standard CSV writer, preserving embedded
  #   line breaks, doubled quotes and nil/empty field distinctions.
  # * Delivery is attempted record by record. A destination failure marks the
  #   current record +partial+ and stops consumption; earlier records remain
  #   +published+ and later records stay unconsumed.
  #
  # Example:
  #   report = CSV.publish_restricted(
  #     File.open("support_notes.csv"),
  #     "partner_export.csv",
  #     columns: ["ticket_id", "customer_note"],
  #   )
  #   report.published_indices # => [0, 1, 2]
  #   report.completed?        # => true
  class RestrictedOutbound
    # Builds a publisher.
    #
    # +source+ is any object accepted by {CSV.new} for reading (an IO, a
    # StringIO, or a CSV String). Data is streamed; the whole file is never
    # loaded by this class.
    #
    # +columns+ is the non-empty allowlist of approved disclosure columns.
    # Elements are header names (String/Symbol, matched against the parsed
    # header) or zero-based column indices (negative indices count from the
    # end). The approved columns are emitted in the order given.
    #
    # Options:
    # * +headers+ (true) - the first parsed logical record is the column
    #   header and name-based approval is resolved from its completed fields.
    #   Set to +false+ for header-less CSV; then +columns+ must be indices.
    # * +csv_options+ ({}) - options forwarded to {CSV.new} for parsing
    #   (+col_sep+, +row_sep+, +quote_char+, +encoding+, +strip+, ...).
    # * +output_options+ ({}) - options forwarded to {CSV.generate_line} for
    #   re-encoding (+col_sep+, +row_sep+, +quote_char+, +force_quotes+,
    #   +quote_empty+, ...). Defaults reproduce standard CSV quoting.
    # * +write_header+ (true) - write the approved header row first.
    # * +flush_after_record+ (true) - flush the destination after each published
    #   record so a delivered record is durable before the next one starts.
    # * +raise_on_delivery_error+ (false) - when +true+, a destination failure
    #   is wrapped in {DeliveryInterrupted} (carrying the report) instead of
    #   being captured into the report and returned.
    def initialize(source,
                   columns:,
                   headers: true,
                   csv_options: {},
                   output_options: {},
                   write_header: true,
                   flush_after_record: true,
                   raise_on_delivery_error: false)
      if columns.nil? || Array(columns).empty?
        raise ArgumentError,
              "RestrictedOutbound requires at least one approved column"
      end

      @source = source
      @column_specs = Array(columns)
      @has_header = headers
      @csv_options = csv_options.dup
      @output_options = output_options.dup
      @write_header = write_header
      @flush_after_record = flush_after_record
      @raise_on_delivery_error = raise_on_delivery_error
    end

    # Runs the restricted outbound pipeline and returns a {DeliveryReport}.
    #
    # +destination+ may be:
    # * a String or Pathname path - the file is opened in binary write mode and
    #   closed by the publisher;
    # * an IO-like object responding to +write+ (and optionally +flush+/+close+)
    #   - it is used as-is and never closed by the publisher.
    def publish(destination)
      reader = CSV.new(@source, **reader_options)

      # Resolve the disclosure scope from the first complete parsed record
      # before touching the destination, so an invalid allowlist fails fast
      # without creating or truncating the output. In header-less mode the
      # first record is data and must not be consumed here.
      if @has_header
        header_fields = reader.shift
        indices = resolve_indices_from_header(header_fields)
        output_header = indices.map { |index| header_fields[index] }
      else
        indices = resolve_indices_without_header
        output_header = []
      end

      sink = WriteSink.wrap(destination)
      report = DeliveryReport.new(
        approved_columns: @column_specs.map(&:to_s),
        approved_indices: indices,
        output_header: output_header,
      )

      begin
        if @write_header && @has_header
          sink.write(CSV.generate_line(output_header, **@output_options))
        end

        record_index = 0
        loop do
          row = reader.shift
          break if row.nil?

          fields = row.is_a?(CSV::Row) ? row.fields : row
          projected = indices.map { |index| fields[index] }

          entry = DeliveryEntry.new(
            index: record_index,
            state: DeliveryState::PENDING,
            projected_fields: projected,
          )
          report.add_entry(entry)

          # Encode the complete logical record before touching the target.
          # A failure inside the target's write therefore cannot be mistaken
          # for a parse/projection failure and the encoded line is whole.
          encoded_line = CSV.generate_line(projected, **@output_options)

          begin
            written = sink.write(encoded_line)
            sink.flush if @flush_after_record
          rescue => delivery_error
            entry.state = DeliveryState::PARTIAL
            entry.encoded_line = encoded_line
            entry.error = delivery_error
            report.fail_delivery!(delivery_error)

            if @raise_on_delivery_error
              raise DeliveryInterrupted.new(report, delivery_error)
            end
            break
          end

          entry.state = DeliveryState::PUBLISHED
          entry.encoded_line = encoded_line
          entry.bytes_written =
            written.is_a?(Integer) ? written : encoded_line.bytesize
          record_index += 1
        end

        report.mark_completed! unless report.stopped?
        report
      ensure
        sink.close
      end
    end

    private

    def reader_options
      # This publisher owns header interpretation: the first record is read as
      # raw completed fields so name resolution and projection are index based.
      @csv_options.merge(headers: false, return_headers: false)
    end

    def resolve_indices_from_header(header)
      header = Array(header)
      @column_specs.map do |spec|
        case spec
        when Integer
          index = spec.negative? ? header.size + spec : spec
          if index.negative? || index >= header.size
            raise RestrictedColumnError,
                  "approved column index #{spec} is out of range for the " \
                  "parsed header #{header.map(&:to_s).inspect}"
          end
          index
        when String, Symbol
          name = spec.to_s
          index = header.index(name)
          if index.nil?
            raise RestrictedColumnError,
                  "approved column #{name.inspect} is not present in the " \
                  "completely parsed header #{header.map(&:to_s).inspect}"
          end
          index
        else
          raise ArgumentError,
                "approved columns must be header names (String/Symbol) or " \
                "indices (Integer), got #{spec.inspect}"
        end
      end
    end

    def resolve_indices_without_header
      @column_specs.map do |spec|
        if spec.is_a?(String) || spec.is_a?(Symbol)
          raise RestrictedColumnError,
                "header name #{spec.inspect} cannot be approved when " \
                "headers: false; use a zero-based column index"
        end
        unless spec.is_a?(Integer)
          raise ArgumentError,
                "approved columns must be Integer indices when headers: false, " \
                "got #{spec.inspect}"
        end
        spec
      end
    end

    # Minimal write boundary used by {RestrictedOutbound}. It normalizes path
    # destinations and accounts for bytes accepted by IO-like targets.
    class WriteSink
      attr_reader :io, :bytes_written

      def self.wrap(destination)
        case destination
        when String
          new(File.open(destination, "wb"), owned: true)
        when Pathname
          new(File.open(destination.to_s, "wb"), owned: true)
        else
          new(destination, owned: false)
        end
      end

      def initialize(io, owned:)
        @io = io
        @owned = owned
        @bytes_written = 0
      end

      def write(line)
        result =
          if @io.respond_to?(:write)
            @io.write(line)
          else
            @io << line
            line.bytesize
          end
        @bytes_written += result.to_i if result.is_a?(Integer)
        result
      end

      def flush
        @io.flush if @io.respond_to?(:flush)
      end

      def close
        return unless @owned
        @io.close if @io.respond_to?(:close)
      end
    end
  end
end
