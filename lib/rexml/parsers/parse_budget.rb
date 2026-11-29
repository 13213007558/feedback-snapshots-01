# frozen_string_literal: true

module REXML
  module Parsers
    # Tracks a per-document budget for elements and character data.
    #
    # A single ParseBudget can be shared by the tree parser and the event based
    # parsers. Both paths account through BaseParser, so the same document
    # produces the same counts and stops at the same byte boundary in either
    # mode.
    #
    # Limits are inclusive: an element limit of N permits exactly N elements,
    # and a text limit of N permits exactly N bytes of character data. A nil
    # limit means "unlimited". Character data covers regular text and CDATA
    # content, including whitespace-only text and any text that a tree parser
    # may later drop because of its whitespace settings. Attribute values are
    # not character data and are not counted.
    #
    # An event that would cross a limit is accounted for but not delivered: the
    # tree parser does not add the element or text node, and event based
    # parsers do not notify their listener for that event. The budget records
    # the failure and rejects any further events until #reset is called, so a
    # parser cannot continue past an exhausted budget.
    #
    #   budget = REXML::Parsers::ParseBudget.new(element_limit: 10,
    #                                             text_limit: 100)
    #   document = REXML::Document.new(xml, parse_budget: budget)
    #   budget.element_count # => 10
    #   budget.text_bytes    # => 100
    #
    # Character data is counted from the raw text event, before entity
    # expansion but after character references such as <tt>&#65;</tt> are
    # decoded. Both paths read the same event, so the tree and event counts
    # agree byte for byte. Whitespace-only text is included because the event
    # path sees it; tree whitespace settings therefore do not change the
    # accounting. Attribute values are not character data and are not
    # counted.
    #
    #   begin
    #     REXML::Document.parse_stream(xml, listener, parse_budget: budget)
    #   rescue REXML::Parsers::BudgetExceeded => error
    #     error.kind              # => :element or :text
    #     error.count             # => attempted count (limit + overflow)
    #     error.accepted_count    # => count that fit within the limit
    #     error.limit             # => configured limit
    #     error.position          # => byte offset where the rejected event starts
    #     error.end_position      # => byte offset just past the rejected event
    #   end
    class ParseBudget
      # Raised when a document crosses an element or character-data limit.
      #
      # This is deliberately not a REXML::ParseException. A caller can rescue
      # BudgetExceeded for a policy decision and ParseException for malformed
      # XML without conflating the two.
      class Exceeded < RuntimeError
        attr_reader :budget
        attr_reader :kind
        attr_reader :limit
        attr_reader :count
        attr_reader :accepted_count
        attr_reader :element_count
        attr_reader :accepted_element_count
        attr_reader :text_bytes
        attr_reader :accepted_text_bytes

        # Byte offset where the rejected event starts. For an element this is
        # the "<" of the start tag. For text this is the byte that crossed the
        # limit, which may be inside a longer run of character data. Offsets
        # are in the source buffer and remain correct across encoding switches
        # and buffer compaction.
        attr_reader :position

        # Byte offset just past the rejected event in the same scan text as
        # #position.
        attr_reader :end_position

        # 1-based line of #position when the boundary is inside the retained
        # buffer; nil otherwise. #position is always available.
        attr_reader :line
        attr_reader :source

        def initialize(budget, kind, limit, count, accepted_count,
                       element_count:, accepted_element_count:,
                       text_bytes:, accepted_text_bytes:,
                       position:, end_position:, source:)
          @budget = budget
          @kind = kind
          @limit = limit
          @count = count
          @accepted_count = accepted_count
          @element_count = element_count
          @accepted_element_count = accepted_element_count
          @text_bytes = text_bytes
          @accepted_text_bytes = accepted_text_bytes
          @position = position
          @end_position = end_position
          @source = source
          @line = detect_line(source, position)
          super(build_message)
        end

        # Returns true when the element budget was exhausted.
        def element_limit_exceeded?
          @kind == :element
        end
        alias element? element_limit_exceeded?

        # Returns true when the character-data budget was exhausted.
        def text_limit_exceeded?
          @kind == :text
        end
        alias text? text_limit_exceeded?

        # Returns the number of elements or bytes over the limit.
        def overflow
          @count - @limit
        end

        # Returns a hash with the public accounting snapshot.
        def to_h
          {
            kind: @kind,
            limit: @limit,
            count: @count,
            accepted_count: @accepted_count,
            overflow: overflow,
            element_count: @element_count,
            accepted_element_count: @accepted_element_count,
            text_bytes: @text_bytes,
            accepted_text_bytes: @accepted_text_bytes,
            position: @position,
            end_position: @end_position,
            line: @line,
          }
        end

        private
        def build_message
          noun = element_limit_exceeded? ? "elements" : "text bytes"
          message = "parse budget exceeded: #{noun} #{@count} > limit #{@limit}"
          message += " at byte #{@position}" if @position
          message += " (line #{@line})" if @line
          message
        end

        def detect_line(source, position)
          return nil unless position
          if source.respond_to?(:line_at)
            # Trust line_at; don't fall back to a possibly wrong line.
            return source.line_at(position)
          end
          current_line = source.current_line if source.respond_to?(:current_line)
          current_line && current_line[2]
        rescue StandardError
          nil
        end
      end

      OPTION_KEYS = [
        :element_limit,
        :text_limit,
        :max_elements,
        :max_text_bytes,
        :elements,
        :text,
        :element_budget,
        :text_budget,
        :budget,
      ].freeze

      attr_reader :element_limit
      attr_reader :text_limit

      # Sets the element limit without clearing the current counts.
      def element_limit=( limit )
        @element_limit = normalize_limit(limit, "element_limit")
      end

      # Sets the text limit without clearing the current counts.
      def text_limit=( limit )
        @text_limit = normalize_limit(limit, "text_limit")
      end

      # Returns the limits and current accounting as a plain Hash.
      def to_h
        {
          element_limit: @element_limit,
          text_limit: @text_limit,
          element_count: @element_count,
          accepted_element_count: @accepted_element_count,
          text_bytes: @text_bytes,
          accepted_text_bytes: @accepted_text_bytes,
          element_remaining: element_remaining,
          text_remaining: text_remaining,
          exceeded: exceeded?,
        }
      end

      # Number of start tags seen, including one that crossed the limit.
      attr_reader :element_count
      # Number of start tags that fit within the limit.
      attr_reader :accepted_element_count

      # Character-data bytes seen, including one run that crossed the limit.
      attr_reader :text_bytes
      # Character-data bytes that fit within the limit.
      attr_reader :accepted_text_bytes

      attr_reader :failure

      def initialize(options = nil, **keywords)
        values = {}
        if options
          unless options.kind_of?(Hash)
            raise ArgumentError, "options must be a Hash: #{options.inspect}"
          end
          values.update(options)
        end
        values.update(keywords)

        unknown = values.keys - OPTION_KEYS
        unless unknown.empty?
          raise ArgumentError, "unknown budget option(s): #{unknown.join(', ')}"
        end

        element_limit = values[:element_limit]
        element_limit = values[:max_elements] if element_limit.nil?
        element_limit = values[:elements] if element_limit.nil?
        element_limit = values[:element_budget] if element_limit.nil?

        text_limit = values[:text_limit]
        text_limit = values[:max_text_bytes] if text_limit.nil?
        text_limit = values[:text] if text_limit.nil?
        text_limit = values[:text_budget] if text_limit.nil?

        if element_limit.nil? && text_limit.nil? && values[:budget]
          nested = values[:budget]
          case nested
          when Hash
            values = nested.merge(values.reject { |key, _| key == :budget })
            element_limit = values[:element_limit]
            text_limit = values[:text_limit]
          when ParseBudget
            element_limit = nested.element_limit
            text_limit = nested.text_limit
          else
            raise ArgumentError,
                  "budget must be a Hash or a ParseBudget: #{nested.inspect}"
          end
        end

        @element_limit = normalize_limit(element_limit, "element_limit")
        @text_limit = normalize_limit(text_limit, "text_limit")
        reset
      end

      # Clears all counts and the failure state, allowing the same budget to be
      # used for a new document. BaseParser calls this when it starts a new
      # document.
      def reset
        @element_count = 0
        @accepted_element_count = 0
        @text_bytes = 0
        @accepted_text_bytes = 0
        @failure = nil
        self
      end

      # Returns true when both limits are unlimited.
      def unlimited?
        @element_limit.nil? && @text_limit.nil?
      end

      # Returns true when a limit has been crossed.
      def exceeded?
        !@failure.nil?
      end

      def element_limit_exceeded?
        exceeded? && @failure[:kind] == :element
      end

      def text_limit_exceeded?
        exceeded? && @failure[:kind] == :text
      end

      # Returns the number of elements that can still be accepted, or nil when
      # the element budget is unlimited.
      def element_remaining
        return nil if @element_limit.nil?
        [@element_limit - @accepted_element_count, 0].max
      end

      # Returns the number of character-data bytes that can still be accepted,
      # or nil when the text budget is unlimited.
      def text_remaining
        return nil if @text_limit.nil?
        [@text_limit - @accepted_text_bytes, 0].max
      end

      # Raises Exceeded when a limit has already been crossed.
      def ensure_within_limits!
        raise_exceeded if exceeded?
        self
      end

      # Records one start tag. Raises Exceeded when the element budget is
      # crossed. +position+ is the byte offset just past the start tag's
      # closing ">"; +start_position+ is the offset of its opening "<". The
      # reported boundary is +start_position+.
      def record_element(position: nil, start_position: nil, source: nil)
        ensure_within_limits!
        @element_count += 1
        if @element_limit && @element_count > @element_limit
          fail!(:element, @element_count, @accepted_element_count,
                start_position, position, source)
        else
          @accepted_element_count = @element_count
        end
        self
      end

      # Records character data in bytes. Raises Exceeded when the text budget
      # is crossed. +position+ is the byte offset at which the character data
      # run starts; +end_position+ is the offset just past its last byte. The
      # failure boundary is the exact byte that crossed the limit.
      def record_text(bytes, position: nil, end_position: nil, source: nil)
        ensure_within_limits!
        unless bytes.kind_of?(Integer) && bytes >= 0
          raise ArgumentError, "bytes must be a non-negative Integer: #{bytes.inspect}"
        end
        remaining = @text_limit && @text_limit - @text_bytes
        @text_bytes += bytes
        if @text_limit && @text_bytes > @text_limit
          boundary = position
          boundary += remaining if boundary && remaining && remaining >= 0
          fail!(:text, @text_bytes, @accepted_text_bytes,
                boundary, end_position, source)
        else
          @accepted_text_bytes = @text_bytes
        end
        self
      end

      private
      def normalize_limit(limit, name)
        return nil if limit.nil?
        unless limit.kind_of?(Integer) && limit >= 0
          raise ArgumentError, "#{name} must be a non-negative Integer or nil: #{limit.inspect}"
        end
        limit
      end

      def fail!(kind, count, accepted_count, position, end_position, source)
        @failure = {
          kind: kind,
          limit: kind == :element ? @element_limit : @text_limit,
          count: count,
          accepted_count: accepted_count,
          element_count: @element_count,
          accepted_element_count: @accepted_element_count,
          text_bytes: @text_bytes,
          accepted_text_bytes: @accepted_text_bytes,
          position: position,
          end_position: end_position,
          source: source,
        }.freeze
        raise_exceeded
      end

      def raise_exceeded
        failure = @failure
        raise Exceeded.new(self,
                           failure[:kind],
                           failure[:limit],
                           failure[:count],
                           failure[:accepted_count],
                           element_count: failure[:element_count],
                           accepted_element_count: failure[:accepted_element_count],
                           text_bytes: failure[:text_bytes],
                           accepted_text_bytes: failure[:accepted_text_bytes],
                           position: failure[:position],
                           end_position: failure[:end_position],
                           source: failure[:source])
      end
    end

    # Convenience constant for callers that prefer a shorter exception name.
    BudgetExceeded = ParseBudget::Exceeded
  end

  # Convenience aliases at the REXML level.
  ParseBudget = Parsers::ParseBudget
  BudgetExceeded = Parsers::ParseBudget::Exceeded
end
