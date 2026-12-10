# -*- encoding: utf-8; frozen_string_literal: true -*-

require 'hexapdf/content/processor'

module HexaPDF
  module Content

    # Raised when the content streams of a page contain a truncated or otherwise invalid drawing
    # record.
    #
    # The error carries the precise identity of the affected page and content stream segment as
    # well as the byte offset so that the problem can be located inside the PDF. It is a subclass
    # of HexaPDF::MalformedPDFError so existing error handling keeps working.
    class ParseError < HexaPDF::MalformedPDFError

      # The zero-based index of the affected page in the page tree, if known.
      attr_reader :page_index

      # The object number and generation of the affected page object.
      attr_reader :page_oid, :page_gen

      # The zero-based index of the affected content stream segment in the page's /Contents array.
      attr_reader :segment_index

      # The object number and generation of the affected content stream object.
      attr_reader :segment_oid, :segment_gen

      # The byte offset of the problem inside the logical concatenation of the page's content
      # streams.
      attr_reader :offset

      # The byte offset of the problem inside the affected segment's decoded data.
      attr_reader :segment_offset

      # The underlying parser error, if any.
      attr_reader :cause_error

      # Creates a new parse error with location information.
      def initialize(message, page_index: nil, page_oid: nil, page_gen: nil,
                     segment_index: nil, segment_oid: nil, segment_gen: nil,
                     offset: nil, segment_offset: nil, cause_error: nil)
        super(message, pos: offset)
        @page_index = page_index
        @page_oid = page_oid
        @page_gen = page_gen
        @segment_index = segment_index
        @segment_oid = segment_oid
        @segment_gen = segment_gen
        @offset = offset
        @segment_offset = segment_offset
        @cause_error = cause_error
      end

      # A human readable description of the page/segment location.
      def location_description
        parts = []
        if @page_oid
          parts << "page #{@page_index.nil? ? '?' : @page_index + 1} " \
                   "(object #{@page_oid},#{@page_gen || 0})"
        elsif @page_index
          parts << "page #{@page_index + 1}"
        end
        if @segment_oid
          parts << "content segment #{@segment_index.nil? ? '?' : @segment_index + 1} " \
                   "(object #{@segment_oid},#{@segment_gen || 0})"
        elsif @segment_index
          parts << "content segment #{@segment_index + 1}"
        end
        if @segment_offset || @offset
          parts << "offset #{@segment_offset || @offset}"
        end
        parts.join('; ')
      end

      # :nodoc:
      def message
        location = location_description
        location.empty? ? super : "#{super} [located at #{location}]"
      end

    end

    # Immutable information about one content stream segment of a page.
    class SegmentInfo

      # The zero-based index of the segment in the page's /Contents array.
      attr_reader :index

      # The object number and generation of the content stream, or +nil+ for direct streams.
      attr_reader :oid, :gen

      # The start offset of the segment's decoded data in the logical concatenated content string.
      attr_reader :offset

      # The number of bytes of decoded segment data.
      attr_reader :length

      # Creates a new segment information object.
      def initialize(index:, oid: nil, gen: nil, offset:, length:)
        @index = index
        @oid = oid
        @gen = gen
        @offset = offset
        @length = length
      end

      # Returns whether the given +position+ (in the logical concatenation) lies inside this
      # segment's data.
      def include_position?(position)
        position >= @offset && position < @offset + @length
      end

      # Returns a hash representation useful for logging and verification.
      def to_h
        {index: @index, oid: @oid, gen: @gen, offset: @offset, length: @length}
      end

    end

    # One ordered drawing record extracted from a page's content streams.
    #
    # A record corresponds to exactly one content operator together with its operands. Operators
    # that produce no visible output (like +q+, +Q+, +w+, +n+ or +gs+) are recorded just like
    # painting operators; the optional #state snapshot captures the graphics state in effect after
    # the operator was applied.
    class DrawingRecord

      # The zero-based ordinal of the record within its page.
      attr_reader :index

      # The PDF operator name as a symbol (e.g. +:w+, +:re+, +:'W*'+).
      attr_reader :operator

      # The Processor message name for the operator (e.g. +:set_line_width+), or +nil+ for an
      # unknown operator.
      attr_reader :message

      # A frozen copy of the operator operands.
      attr_reader :operands

      # A compact snapshot of the graphics state after applying the operator, or +nil+ when state
      # snapshots were disabled.
      attr_reader :state

      # Page attribution.
      attr_reader :page_index, :page_oid, :page_gen

      # Segment attribution and source positions.
      attr_reader :segment_index, :segment_oid, :segment_gen, :offset, :segment_offset

      # Whether the operator is a known PDF content operator.
      attr_reader :known

      # Creates a new drawing record.
      def initialize(index:, operator:, operands:, page_index:, page_oid:, page_gen:,
                     segment_index:, segment_oid:, segment_gen:, offset:, segment_offset:,
                     message: nil, state: nil, known: true)
        @index = index
        @operator = operator.to_sym
        @message = message
        @operands = operands.dup.freeze
        @state = state
        @page_index = page_index
        @page_oid = page_oid
        @page_gen = page_gen
        @segment_index = segment_index
        @segment_oid = segment_oid
        @segment_gen = segment_gen
        @offset = offset
        @segment_offset = segment_offset
        @known = known
      end

      # Returns a hash representation of the record, suitable for serialization or comparison
      # against an expected drawing log.
      def to_h
        {
          index: @index,
          operator: @operator,
          message: @message,
          operands: @operands.map { |operand| deep_copy(operand) },
          state: @state,
          page: {index: @page_index, oid: @page_oid, gen: @page_gen},
          segment: {index: @segment_index, oid: @segment_oid, gen: @segment_gen},
          offset: @offset,
          segment_offset: @segment_offset,
          known: @known,
        }
      end

      # :nodoc:
      def inspect
        "#<#{self.class.name} page=#{@page_index.inspect} segment=#{@segment_index.inspect} " \
          "#{@operator.inspect} #{@operands.inspect}>"
      end

      private

      def deep_copy(value)
        case value
        when Array then value.map { |item| deep_copy(item) }
        when Hash then value.each_with_object({}) { |(key, val), hash| hash[key] = deep_copy(val) }
        else value
        end
      end

    end

    # The audited result for one page.
    #
    # A PageAudit always contains the drawing records that were confirmed before any problem was
    # encountered. Use #complete? to check whether the whole page content was parsed without
    # truncation or malformed data and #error to obtain the locatable ParseError otherwise.
    class PageAudit

      # The audited page object.
      attr_reader :page

      # The zero-based page index used for attribution (may be +nil+).
      attr_reader :page_index

      # The ordered DrawingRecord objects confirmed for the page.
      attr_reader :records

      # +:complete+ when all content was parsed, +:error+ when a problem was encountered.
      attr_reader :status

      # The Content::ParseError describing the first problem, or +nil+ for a complete audit.
      attr_reader :error

      # The SegmentInfo objects of the page's content streams in processing order.
      attr_reader :segments

      # Creates a new page audit result.
      def initialize(page:, page_index:, records:, status:, error: nil, segments: [])
        @page = page
        @page_index = page_index
        @records = records.freeze
        @status = status
        @error = error
        @segments = segments.freeze
      end

      # Returns +true+ if the complete page content was parsed successfully.
      def complete?
        @status == :complete
      end

      # Returns +true+ if a truncated or malformed content record was encountered.
      def failed?
        @status == :error
      end

      # Yields each confirmed DrawingRecord in order.
      def each_record(&block)
        @records.each(&block)
      end

      # Returns a hash summary of the audit result.
      def to_h
        {
          page_index: @page_index,
          page_oid: @page&.oid,
          page_gen: @page&.gen,
          status: @status,
          record_count: @records.length,
          segments: @segments.map(&:to_h),
          error: @error ? {class: @error.class.name, message: @error.message,
                           page_index: @error.page_index, page_oid: @error.page_oid,
                           segment_index: @error.segment_index, segment_oid: @error.segment_oid,
                           offset: @error.offset, segment_offset: @error.segment_offset} : nil,
          records: @records.map(&:to_h),
        }
      end

    end

    # Audits page content streams into ordered, attributed drawing records.
    #
    # A page may have several content streams (the /Contents array). They are treated as one
    # logical content stream in processing order, exactly as PDF specifies, while every record and
    # every error is attributed back to its originating segment. A fresh Processor with a default
    # graphics state is used for each page so that parameters left by a previously audited page can
    # never leak into another page; shared resource dictionaries are only read.
    #
    # The auditor deliberately does not recurse into Form XObjects when recording page-level
    # operators; the +Do+ record still carries the referenced XObject name.
    class Auditor

      # Audits a single page and returns a PageAudit. Parse problems are captured in the result
      # (PageAudit#failed?) instead of being raised so that the confirmed prefix records and the
      # precise location remain available.
      #
      # +page_index+ can be given to override the page's tree index used for attribution.
      # When +strict+ is +true+ (the default), unknown operator names are also reported as errors.
      # When +state+ is +true+ (the default), each record carries a graphics-state snapshot.
      def self.audit_page(page, page_index: nil, strict: true, state: true)
        new(page, page_index: page_index, strict: strict, state: state).audit
      end

      # Audits all pages of +document+ in page-tree order and returns an array of PageAudit
      # objects. A damaged page only affects its own result; all other pages are audited
      # independently.
      def self.audit_document(document, strict: true, state: true)
        document.pages.each_with_index.map do |page, index|
          audit_page(page, page_index: index, strict: strict, state: state)
        end
      end

      # Streams DrawingRecord objects for +page+ to the given block. Unlike #audit_page, a parse
      # problem raises a Content::ParseError carrying the page/segment location.
      #
      # State snapshots are disabled by default in streaming mode to keep large documents
      # memory-efficient; enable them with +state: true+.
      def self.each_record(page, page_index: nil, strict: true, state: false, &block)
        new(page, page_index: page_index, strict: strict, state: state).each_record(&block)
      end

      # Creates a new auditor for one page.
      def initialize(page, page_index: nil, strict: true, state: true)
        @page = page
        @page_index = page_index
        @strict = strict
        @want_state = state
        @resolved_page_index = page_index || resolve_page_index
      end

      # Performs the audit and returns a PageAudit.
      def audit
        records = []
        error = nil
        segments = []
        begin
          logical, segments = build_logical_content
          parse_logical(logical, segments) { |record| records << record }
        rescue StandardError => e
          error = contextual_error(e, segments)
        end
        PageAudit.new(page: @page, page_index: @resolved_page_index, records: records,
                      status: error.nil? ? :complete : :error, error: error,
                      segments: segments)
      end

      # Streams records to the block and raises a located ParseError on damage.
      def each_record(&block)
        segments = []
        logical, segments = build_logical_content
        parse_logical(logical, segments, &block)
      rescue StandardError => e
        raise contextual_error(e, segments)
      end

      private

      # A Processor that records every dispatched operator with a state snapshot.
      class RecordProcessor < HexaPDF::Content::Processor

        def initialize(resources, parser, &record_callback)
          super(resources)
          @parser = parser
          @record_callback = record_callback
        end

        def process(operator, operands = [])
          super(operator, operands)
          @record_callback.call(operator, operands, @parser.operator_position, self)
        end

        # Page-level audit records the +Do+ operator itself; Form XObject contents are not
        # recursively parsed so that record attribution stays on the audited page's segments.
        def paint_xobject(_name)
        end

      end

      def resolve_page_index
        @page.index
      rescue StandardError
        nil
      end

      def page_oid
        @page.oid
      rescue StandardError
        nil
      end

      def page_gen
        @page.gen
      rescue StandardError
        nil
      end

      # Concatenates the decoded segment data into one binary logical string and builds the
      # segment map used for attribution. The separator handling matches
      # HexaPDF::Type::Page#contents so that audit results agree with normal content processing.
      def build_logical_content
        logical = "".b
        segments = []
        Array(@page[:Contents]).each_with_index do |stream, index|
          logical << " " if index.positive? && !logical.empty?

          seg_oid = stream.respond_to?(:oid) ? stream.oid : nil
          seg_gen = stream.respond_to?(:gen) ? stream.gen : nil
          start_offset = logical.bytesize
          data = begin
            if stream.respond_to?(:stream)
              stream.stream
            elsif stream.kind_of?(String)
              stream
            elsif stream.respond_to?(:to_s)
              stream.to_s
            else
              "".b
            end
          rescue StandardError => decode_error
            raise ParseError.new(
              "Could not decode content segment #{index + 1}: #{decode_error.message}",
              page_index: @resolved_page_index, page_oid: page_oid, page_gen: page_gen,
              segment_index: index, segment_oid: seg_oid, segment_gen: seg_gen,
              cause_error: decode_error
            )
          end
          data = data.b
          logical << data

          segments << SegmentInfo.new(
            index: index,
            oid: seg_oid,
            gen: seg_gen,
            offset: start_offset,
            length: data.bytesize
          )
        end
        [logical, segments]
      end

      def parse_logical(logical, segments)
        parser = HexaPDF::Content::Parser.new
        record_index = 0
        resources = @page[:Resources] || {}
        processor = RecordProcessor.new(resources, parser) do |operator, operands, position, recorder|
          segment, segment_offset = locate_segment(segments, position)
          record = DrawingRecord.new(
            index: record_index,
            operator: operator,
            message: Processor::OPERATOR_MESSAGE_NAME_MAP[operator],
            operands: operands,
            state: @want_state ? snapshot_state(recorder.graphics_state, recorder.graphics_object) : nil,
            page_index: @resolved_page_index,
            page_oid: page_oid,
            page_gen: page_gen,
            segment_index: segment&.index,
            segment_oid: segment&.oid,
            segment_gen: segment&.gen,
            offset: position,
            segment_offset: segment_offset,
            known: Processor::OPERATOR_MESSAGE_NAME_MAP.key?(operator)
          )
          record_index += 1
          yield record
        end
        parser.parse(logical, processor, strict: @strict)
      end

      def locate_segment(segments, position)
        return [nil, nil] if position.nil?
        segment = segments.find { |candidate| candidate.include_position?(position) }
        segment ||= segments.last
        return [segment, position - segment.offset] if segment
        [nil, position]
      end

      def contextual_error(error, segments)
        return error if error.is_a?(ParseError)
        raw_position = error.respond_to?(:pos) ? error.pos : nil
        segment, segment_offset = locate_segment(segments, raw_position)
        message = error.message.sub(/\APDF malformed around position \d+: /, '')
        ParseError.new(
          message,
          page_index: @resolved_page_index,
          page_oid: page_oid,
          page_gen: page_gen,
          segment_index: segment&.index,
          segment_oid: segment&.oid,
          segment_gen: segment&.gen,
          offset: raw_position,
          segment_offset: segment_offset,
          cause_error: error
        )
      end

      def snapshot_state(graphics_state, graphics_object)
        dash = graphics_state.line_dash_pattern
        {
          line_width: graphics_state.line_width,
          line_cap: named_value_name(graphics_state.line_cap_style),
          line_cap_value: graphics_state.line_cap_style&.value,
          line_join: named_value_name(graphics_state.line_join_style),
          line_join_value: graphics_state.line_join_style&.value,
          miter_limit: graphics_state.miter_limit,
          dash_array: dash ? dash.array.dup : nil,
          dash_phase: dash ? dash.phase : nil,
          ctm: graphics_state.ctm.to_a.dup,
          fill_color: color_snapshot(graphics_state.fill_color),
          stroke_color: color_snapshot(graphics_state.stroke_color),
          graphics_object: graphics_object,
        }
      end

      def named_value_name(value)
        value.respond_to?(:name) ? value.name : value
      end

      def color_snapshot(color)
        return nil unless color
        components = color.respond_to?(:components) ? color.components : nil
        color_space = color.respond_to?(:color_space) ? color.color_space : nil
        space_name = if color_space.respond_to?(:name)
                       color_space.name
                     else
                       color_space.class.name
                     end
        components = components&.map do |component|
          component.respond_to?(:to_f) ? component.to_f : component
        end
        {space: space_name, components: components}
      end

    end

  end
end
