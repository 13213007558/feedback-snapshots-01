# frozen_string_literal: true

require_relative "input_record_separator"
require_relative "row"

class CSV
  # Note: Don't use this class directly. This is an internal class.
  class Writer
    #
    # A CSV::Writer receives an output, prepares the header, format and output.
    # It allows us to write new rows in the object and rewind it.
    #
    # When +:receipt+ is enabled, a CSV::Writer::Receipt is kept for the lifetime
    # of the writer. It only reports structural facts about the data that was
    # written completely: the column names, how many complete records were
    # delivered and whether the last write completed. Field values never leave
    # the output, they stay in the generated CSV.
    #
    Receipt = Struct.new(:columns, :complete_records, :last_write_complete,
                         keyword_init: true) do
      def initialize(*)
        super
        self.columns ||= nil
        self.complete_records ||= 0
      end
    end

    attr_reader :lineno
    attr_reader :headers

    def initialize(output, options)
      @output = output
      @options = options
      @lineno = 0
      @fields_converter = nil
      @receipt_enabled = options[:receipt] == true
      if @receipt_enabled
        @receipt_columns = nil
        @complete_records = 0
        @last_write_complete = nil
      end
      @writing_header = false
      prepare
      if @options[:write_headers] and @headers
        @writing_header = true
        write_row(@headers)
        @writing_header = false
      end
      @fields_converter = @options[:fields_converter]
    end

    #
    # Returns a frozen snapshot of what the output side can confirm was written
    # completely. Returns +nil+ when the writer was created without +:receipt+.
    #
    def receipt
      return nil unless @receipt_enabled

      columns = @receipt_columns&.collect do |column|
        column.is_a?(String) ? column.dup.freeze : column
      end
      Receipt.new(columns: columns&.freeze,
                  complete_records: @complete_records,
                  last_write_complete: @last_write_complete).freeze
    end

    #
    # Adds a new row
    #
    def <<(row)
      case row
      when Row
        row = row.fields
      when Hash
        row = @headers.collect {|header| row[header]}
      end

      became_headers = @use_headers && @headers.nil?
      @headers ||= row if @use_headers
      @lineno += 1

      if @fields_converter
        row = @fields_converter.convert(row, nil, lineno)
      end

      write_row(row, became_headers)

      self
    end

    #
    # Winds back to the beginning
    #
    def rewind
      @lineno = 0
      @headers = nil if @options[:headers].nil?
    end

    private
    def write_row(row, became_headers = false)
      header_row = @writing_header || became_headers
      i = -1
      converted_row = row.collect do |field|
        i += 1
        quote(field, i)
      end
      line = converted_row.join(@column_separator) + @row_separator
      if @output_encoding
        line = line.encode(@output_encoding)
      end

      begin
        @output << line
      rescue StandardError
        fail_write
        raise unless @receipt_enabled
      else
        commit_write(header_row, row)
      end

      line
    end

    def commit_write(header_row, row)
      return unless @receipt_enabled

      if header_row
        @receipt_columns = row.collect do |column|
          column.is_a?(String) ? column.dup.freeze : column
        end
      else
        @complete_records += 1
      end
      @last_write_complete = true
    end

    def fail_write
      return unless @receipt_enabled

      @last_write_complete = false
    end

    def prepare
      @encoding = @options[:encoding]

      prepare_header
      prepare_format
      prepare_output
    end

    def prepare_header
      headers = @options[:headers]
      case headers
      when Array
        @headers = headers
        @use_headers = true
      when String
        @headers = CSV.parse_line(headers,
                                  col_sep: @options[:column_separator],
                                  row_sep: @options[:row_separator],
                                  quote_char: @options[:quote_character])
        @use_headers = true
      when true
        @headers = nil
        @use_headers = true
      else
        @headers = nil
        @use_headers = false
      end
      return unless @headers

      converter = @options[:header_fields_converter]
      @headers = converter.convert(@headers, nil, 0, [])
      @headers.each do |header|
        header.freeze if header.is_a?(String)
      end
    end

    def prepare_force_quotes_fields(force_quotes)
      @force_quotes_fields = {}
      force_quotes.each do |name_or_index|
        case name_or_index
        when Integer
          index = name_or_index
          @force_quotes_fields[index] = true
        when String, Symbol
          name = name_or_index.to_s
          if @headers.nil?
            message = ":headers is required when you use field name " +
                      "in :force_quotes: " +
                      "#{name_or_index.inspect}: #{force_quotes.inspect}"
            raise ArgumentError, message
          end
          index = @headers.index(name)
          next if index.nil?
          @force_quotes_fields[index] = true
        else
          message = ":force_quotes element must be " +
                    "field index or field name: " +
                    "#{name_or_index.inspect}: #{force_quotes.inspect}"
          raise ArgumentError, message
        end
      end
    end

    def prepare_format
      @column_separator = @options[:column_separator].to_s.encode(@encoding)
      row_separator = @options[:row_separator]
      if row_separator == :auto
        @row_separator = InputRecordSeparator.value.encode(@encoding)
      else
        @row_separator = row_separator.to_s.encode(@encoding)
      end
      @quote_character = @options[:quote_character]
      force_quotes = @options[:force_quotes]
      if force_quotes.is_a?(Array)
        prepare_force_quotes_fields(force_quotes)
        @force_quotes = false
      elsif force_quotes
        @force_quotes_fields = nil
        @force_quotes = true
      else
        @force_quotes_fields = nil
        @force_quotes = false
      end
      unless @force_quotes
        @quotable_pattern =
          Regexp.new("[\r\n".encode(@encoding) +
                     Regexp.escape(@column_separator) +
                     Regexp.escape(@quote_character.encode(@encoding)) +
                     "]".encode(@encoding))
      end
      @quote_empty = @options.fetch(:quote_empty, true)
    end

    def prepare_output
      @output_encoding = nil
      return unless @output.is_a?(StringIO)

      output_encoding = @output.internal_encoding || @output.external_encoding
      if @encoding != output_encoding
        if @options[:force_encoding]
          @output_encoding = output_encoding
        else
          compatible_encoding = Encoding.compatible?(@encoding, output_encoding)
          if compatible_encoding
            @output.set_encoding(compatible_encoding)
            @output.seek(0, IO::SEEK_END)
          end
        end
      end
    end

    def quote_field(field)
      field = String(field)
      encoded_quote_character = @quote_character.encode(field.encoding)
      encoded_quote_character +
        field.gsub(encoded_quote_character,
                   encoded_quote_character * 2) +
        encoded_quote_character
    end

    def quote(field, i)
      if @force_quotes
        quote_field(field)
      elsif @force_quotes_fields and @force_quotes_fields[i]
        quote_field(field)
      else
        if field.nil?  # represent +nil+ fields as empty unquoted fields
          ""
        else
          field = String(field)  # Stringify fields
          # represent empty fields as empty quoted fields
          if (@quote_empty and field.empty?) or (field.valid_encoding? and @quotable_pattern.match?(field))
            quote_field(field)
          else
            field  # unquoted field
          end
        end
      end
    end
  end
end
