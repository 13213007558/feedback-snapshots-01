# frozen_string_literal: false

require "test/unit"
require_relative "helper"
require "rexml/document"
require "rexml/parsers/parse_budget"
require "rexml/parsers/pullparser"
require "rexml/parsers/sax2parser"
require "rexml/streamlistener"
require "stringio"

module REXMLTests
  class TestParseBudget < Test::Unit::TestCase
    include Helper::Fixture

    FINDER_ELEMENT_COUNT = 33
    FINDER_TEXT_BYTES = 596

    class RecordingListener
      include REXML::StreamListener

      attr_reader :started_elements, :texts

      def initialize
        @started_elements = []
        @texts = []
      end

      def tag_start(name, attributes)
        @started_elements << name
      end

      def text(text)
        @texts << text
      end

      def text_bytes
        @texts.sum(&:bytesize)
      end
    end

    def setup
      @xml = File.binread(fixture_path("contents.xml"))
    end

    def new_budget(element_limit, text_limit)
      REXML::Parsers::ParseBudget.new(element_limit: element_limit,
                                      text_limit: text_limit)
    end

    def parse_tree(budget)
      REXML::Document.new(@xml, parse_budget: budget)
    end

    def parse_events(budget, listener = RecordingListener.new)
      REXML::Document.parse_stream(@xml, listener, parse_budget: budget)
      listener
    end

    sub_test_case("a document that exactly fits") do
      def test_tree
        budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        document = parse_tree(budget)

        assert_equal("Book", document.root.name)
        assert_equal(FINDER_ELEMENT_COUNT, budget.element_count)
        assert_equal(FINDER_TEXT_BYTES, budget.text_bytes)
        assert_false(budget.exceeded?)
        assert_equal(0, budget.element_remaining)
        assert_equal(0, budget.text_remaining)
      end

      def test_events
        budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        listener = parse_events(budget)

        assert_equal(FINDER_ELEMENT_COUNT, listener.started_elements.size)
        assert_equal(FINDER_TEXT_BYTES, listener.text_bytes)
        assert_equal(FINDER_ELEMENT_COUNT, budget.element_count)
        assert_equal(FINDER_TEXT_BYTES, budget.text_bytes)
        assert_false(budget.exceeded?)
      end

      def test_both_entry_points_agree
        tree_budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        parse_tree(tree_budget)

        event_budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        listener = parse_events(event_budget)

        assert_equal(tree_budget.element_count, event_budget.element_count)
        assert_equal(tree_budget.text_bytes, event_budget.text_bytes)
        assert_equal(tree_budget.accepted_element_count,
                     listener.started_elements.size)
      end
    end

    sub_test_case("an element budget that is too small") do
      def test_tree
        budget = new_budget(FINDER_ELEMENT_COUNT - 1, FINDER_TEXT_BYTES)
        error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_tree(budget)
        end

        assert_equal(:element, error.kind)
        assert_equal(FINDER_ELEMENT_COUNT - 1, error.limit)
        assert_equal(FINDER_ELEMENT_COUNT, error.count)
        assert_equal(FINDER_ELEMENT_COUNT - 1, error.accepted_count)
        assert_equal(1, error.overflow)
        assert_equal(FINDER_ELEMENT_COUNT - 1, error.accepted_element_count)
        assert_true(error.element_limit_exceeded?)
        assert_false(error.text_limit_exceeded?)
        assert_equal(@xml.byteslice(error.position, 1), "<")
        assert_equal(@xml.byteslice(error.end_position - 1, 1), ">")
      end

      def test_events
        budget = new_budget(FINDER_ELEMENT_COUNT - 1, FINDER_TEXT_BYTES)
        listener = RecordingListener.new
        error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_events(budget, listener)
        end

        assert_equal(:element, error.kind)
        assert_equal(FINDER_ELEMENT_COUNT - 1,
                     listener.started_elements.size)
        assert_equal(FINDER_ELEMENT_COUNT - 1,
                     budget.accepted_element_count)
        assert_equal(FINDER_ELEMENT_COUNT, budget.element_count)
        assert_true(budget.exceeded?)
      end

      def test_boundary_matches_between_entry_points
        tree_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_tree(new_budget(FINDER_ELEMENT_COUNT - 1, FINDER_TEXT_BYTES))
        end
        event_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_events(new_budget(FINDER_ELEMENT_COUNT - 1, FINDER_TEXT_BYTES))
        end

        assert_equal(tree_error.position, event_error.position)
        assert_equal(tree_error.end_position, event_error.end_position)
        assert_equal(tree_error.line, event_error.line)
        assert_equal(tree_error.to_h.reject { |key, _| key == :source },
                     event_error.to_h.reject { |key, _| key == :source })
      end
    end

    sub_test_case("a text budget that is too small") do
      def test_tree
        budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES - 1)
        error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_tree(budget)
        end

        assert_equal(:text, error.kind)
        assert_equal(FINDER_TEXT_BYTES - 1, error.limit)
        assert_equal(FINDER_TEXT_BYTES, error.count)
        assert_equal(1, error.overflow)
        assert_equal(FINDER_ELEMENT_COUNT, error.accepted_element_count)
        assert_true(error.text_limit_exceeded?)
        assert_false(error.element_limit_exceeded?)
      end

      def test_events
        budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES - 1)
        listener = RecordingListener.new
        error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_events(budget, listener)
        end

        assert_equal(:text, error.kind)
        assert_equal(FINDER_TEXT_BYTES - 1, listener.text_bytes)
        assert_equal(FINDER_TEXT_BYTES - 1, budget.accepted_text_bytes)
        assert_equal(FINDER_TEXT_BYTES, budget.text_bytes)
      end

      def test_boundary_matches_between_entry_points
        tree_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_tree(new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES - 1))
        end
        event_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_events(new_budget(FINDER_ELEMENT_COUNT,
                                  FINDER_TEXT_BYTES - 1))
        end

        assert_equal(tree_error.position, event_error.position)
        assert_equal(tree_error.end_position, event_error.end_position)
        assert_equal(tree_error.line, event_error.line)
      end
    end

    sub_test_case("starting a new document") do
      def test_tree_reuses_budget_with_zeroed_counts
        budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        parse_tree(budget)

        second = REXML::Document.new("<policy><entry/></policy>",
                                     parse_budget: budget)
        assert_equal("policy", second.root.name)
        assert_equal(2, budget.element_count)
        assert_equal(0, budget.text_bytes)
        assert_false(budget.exceeded?)
      end

      def test_events_reuse_budget_with_zeroed_counts
        budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        parse_events(budget)

        listener = RecordingListener.new
        REXML::Document.parse_stream("<policy><entry/></policy>",
                                     listener,
                                     parse_budget: budget)
        assert_equal(["policy", "entry"], listener.started_elements.first(2))
        assert_equal(2, budget.element_count)
        assert_false(budget.exceeded?)
      end

      def test_recovery_after_failure
        budget = new_budget(FINDER_ELEMENT_COUNT - 1, FINDER_TEXT_BYTES)
        assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_tree(budget)
        end
        assert_true(budget.exceeded?)

        listener = RecordingListener.new
        REXML::Document.parse_stream("<policy/>", listener,
                                     parse_budget: budget)
        assert_equal(["policy"], listener.started_elements)
        assert_false(budget.exceeded?)
        assert_equal(1, budget.element_count)
      end

      def test_separate_budgets_are_independent
        first = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        parse_tree(first)
        second = new_budget(1, 1)
        REXML::Document.new("<a/>", parse_budget: second)

        assert_equal(FINDER_ELEMENT_COUNT, first.element_count)
        assert_equal(1, second.element_count)
        assert_false(first.exceeded?)
        assert_false(second.exceeded?)
      end
    end

    sub_test_case("distinguishing budget exhaustion from syntax errors") do
      def test_syntax_error_is_not_budget_exhaustion
        budget = new_budget(100, 100)
        error = assert_raise(REXML::ParseException) do
          REXML::Document.new("<root><child></root>", parse_budget: budget)
        end
        assert_false(error.is_a?(REXML::Parsers::ParseBudget::Exceeded))
        assert_false(budget.exceeded?)
      end

      def test_budget_exhaustion_is_not_syntax_error
        budget = new_budget(0, 100)
        error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          REXML::Document.new("<root/>", parse_budget: budget)
        end
        assert_false(error.is_a?(REXML::ParseException))
      end

      def test_events_distinguish_the_two_failures
        budget = new_budget(100, 100)
        listener = RecordingListener.new
        assert_raise(REXML::ParseException) do
          REXML::Document.parse_stream("<root><child></root>",
                                       listener,
                                       parse_budget: budget)
        end
        assert_false(budget.exceeded?)

        exhausted = new_budget(0, 100)
        assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          REXML::Document.parse_stream("<root/>",
                                       RecordingListener.new,
                                       parse_budget: exhausted)
        end
      end
    end

    sub_test_case("other event entry points") do
      def test_pull_parser
        budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        parser = REXML::Parsers::PullParser.new(@xml, parse_budget: budget)
        element_count = 0
        text_bytes = 0
        while parser.has_next?
          event = parser.pull
          element_count += 1 if event.start_element?
          text_bytes += event[1].bytesize if event.text?
        end

        assert_equal(FINDER_ELEMENT_COUNT, element_count)
        assert_equal(FINDER_TEXT_BYTES, text_bytes)
        assert_equal(FINDER_ELEMENT_COUNT, budget.element_count)
        assert_equal(FINDER_TEXT_BYTES, budget.text_bytes)
      end

      def test_sax2_parser
        budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        parser = REXML::Parsers::SAX2Parser.new(@xml, parse_budget: budget)
        element_count = 0
        text_bytes = 0
        parser.listen(:start_element) do |uri, local, qname, attributes|
          element_count += 1
        end
        parser.listen(:characters) do |text|
          text_bytes += text.bytesize
        end
        parser.parse

        assert_equal(FINDER_ELEMENT_COUNT, element_count)
        assert_equal(FINDER_TEXT_BYTES, text_bytes)
        assert_equal(FINDER_ELEMENT_COUNT, budget.element_count)
        assert_equal(FINDER_TEXT_BYTES, budget.text_bytes)
      end

      def test_sax2_parser_stops_at_budget
        budget = new_budget(FINDER_ELEMENT_COUNT - 1, FINDER_TEXT_BYTES)
        parser = REXML::Parsers::SAX2Parser.new(@xml, parse_budget: budget)
        element_count = 0
        parser.listen(:start_element) do |uri, local, qname, attributes|
          element_count += 1
        end
        assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parser.parse
        end
        assert_equal(FINDER_ELEMENT_COUNT - 1, element_count)
      end
    end

    sub_test_case("configuration") do
      def test_nil_limit_is_unlimited
        budget = new_budget(nil, nil)
        document = parse_tree(budget)

        assert_equal("Book", document.root.name)
        assert_true(budget.unlimited?)
        assert_nil(budget.element_remaining)
        assert_nil(budget.text_remaining)
        assert_equal(FINDER_ELEMENT_COUNT, budget.element_count)
        assert_equal(FINDER_TEXT_BYTES, budget.text_bytes)
      end

      def test_zero_element_limit_rejects_the_first_element
        budget = new_budget(0, nil)
        error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_tree(budget)
        end
        assert_equal(:element, error.kind)
        assert_equal(0, error.accepted_count)
        assert_equal(1, error.count)
      end

      def test_zero_text_limit_rejects_the_first_character_data
        budget = new_budget(nil, 0)
        error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_tree(budget)
        end
        assert_equal(:text, error.kind)
        assert_equal(0, error.accepted_count)
        assert_operator(error.count, :>, 0)
      end

      def test_invalid_limit
        assert_raise(ArgumentError) do
          REXML::Parsers::ParseBudget.new(element_limit: -1)
        end
        assert_raise(ArgumentError) do
          REXML::Parsers::ParseBudget.new(text_limit: "10")
        end
      end

      def test_unknown_option
        assert_raise(ArgumentError) do
          REXML::Parsers::ParseBudget.new(element_count: 1)
        end
      end

      def test_hash_budget_for_tree
        document = REXML::Document.new("<a/>",
                                       parse_budget: {
                                         element_limit: 1,
                                         text_limit: 1,
                                       })
        assert_equal("a", document.root.name)
        assert_equal(1, document.parse_budget.element_count)
      end

      def test_reconfigure_limits
        budget = new_budget(1, 1)
        budget.reset
        budget.element_limit = 2
        budget.text_limit = 2
        document = REXML::Document.new("<a><b/></a>", parse_budget: budget)
        assert_equal("a", document.root.name)
        assert_equal(2, budget.element_count)
      end
    end

    sub_test_case("source forms") do
      def test_frozen_string_source
        xml = @xml.dup.freeze
        budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        document = REXML::Document.new(xml, parse_budget: budget)
        assert_equal("Book", document.root.name)
        assert_equal(FINDER_ELEMENT_COUNT, budget.element_count)
        assert_equal(FINDER_TEXT_BYTES, budget.text_bytes)
      end

      def test_io_source_matches_string_source
        string_budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        parse_tree(string_budget)

        io_budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        File.open(fixture_path("contents.xml"), "rb") do |io|
          REXML::Document.new(io, parse_budget: io_budget)
        end

        assert_equal(string_budget.element_count, io_budget.element_count)
        assert_equal(string_budget.text_bytes, io_budget.text_bytes)
      end

      def test_io_source_exhaustion_boundary_matches_string_source
        string_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_tree(new_budget(FINDER_ELEMENT_COUNT - 1, FINDER_TEXT_BYTES))
        end

        io_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          File.open(fixture_path("contents.xml"), "rb") do |io|
            REXML::Document.new(io,
                                parse_budget: new_budget(FINDER_ELEMENT_COUNT - 1,
                                                         FINDER_TEXT_BYTES))
          end
        end

        assert_equal(string_error.position, io_error.position)
        assert_equal(string_error.end_position, io_error.end_position)
        assert_equal(string_error.line, io_error.line)
      end

      def test_invalid_budget_type
        assert_raise(ArgumentError) do
          REXML::Document.new("<a/>", parse_budget: "100")
        end
        assert_raise(ArgumentError) do
          REXML::Document.parse_stream("<a/>", RecordingListener.new,
                                       parse_budget: 100)
        end
      end
    end

    sub_test_case("declared non-UTF-8 encoding") do
      def setup
        super
        @latin1_xml = (
          "<?xml version='1.0' encoding='ISO-8859-1'?>\n" \
          "<root>\n" \
          "  <image caption='#{("\xE8" + " " * 40).force_encoding("ISO-8859-1")}'/>\n" \
          "</root>\n"
        ).b
      end

      def test_boundary_points_at_start_tag
        budget = new_budget(1, 1_000)
        error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          REXML::Document.new(@latin1_xml, parse_budget: budget)
        end
        assert_equal(:element, error.kind)
        # Offsets are in the transcoded scan text, so locate the second start
        # tag by decoding the same way REXML does.
        decoded = @latin1_xml.dup.force_encoding("ISO-8859-1").encode("UTF-8")
        assert_equal("<", decoded.byteslice(error.position, 1))
        assert_operator(error.position, :>, 0)
      end

      def test_boundary_matches_between_entry_points
        tree_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          REXML::Document.new(@latin1_xml, parse_budget: new_budget(1, 1_000))
        end
        event_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_events_for(@latin1_xml, new_budget(1, 1_000))
        end
        assert_equal(tree_error.position, event_error.position)
        assert_equal(tree_error.to_h, event_error.to_h)
      end

      private
      def parse_events_for(xml, budget)
        listener = RecordingListener.new
        REXML::Document.parse_stream(xml, listener, parse_budget: budget)
        listener
      end
    end

    sub_test_case("hashes do not leak into document context") do
      def test_budget_keyword_is_removed_from_context
        document = REXML::Document.new("<a/>", {},
                                       parse_budget: {element_limit: 1})
        assert_equal({}, document.context)
      end

      def test_budget_option_in_context_hash
        document = REXML::Document.new("<a>x</a>",
                                       {"budget" => {element_limit: 1},
                                        "raw" => :all})
        assert_equal({"raw" => :all}, document.context)
        assert_equal(1, document.parse_budget.element_count)
      end

      def test_context_hash_without_budget_is_not_mutated
        context = {"raw" => :all}
        document = REXML::Document.new("<a>x</a>", context)
        assert_equal({"raw" => :all}, context)
        assert_equal({"raw" => :all}, document.context)
      end
    end

    sub_test_case("reliable boundaries beyond the scanner reset threshold") do
      def setup
        super
        padding = "x" * 110_000
        @large_xml = "<?xml version=\"1.0\"?>\n" \
                     "<root>\n" \
                     "<!--#{padding}-->\n" \
                     "<entry>Hello</entry>\n" \
                     "<entry>World</entry>\n" \
                     "</root>\n"
      end

      def test_element_boundary_matches_between_entry_points
        tree_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          REXML::Document.new(@large_xml,
                              parse_budget: new_budget(2, 1_000))
        end
        event_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_large_events(new_budget(2, 1_000))
        end

        assert_equal(tree_error.position, event_error.position)
        assert_equal(tree_error.end_position, event_error.end_position)
        assert_equal(tree_error.line, event_error.line)
        assert_equal("<", @large_xml.byteslice(tree_error.position, 1))
        assert_operator(tree_error.position, :>, 100_000)
      end

      def test_element_boundary_with_io_source
        tree_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          REXML::Document.new(StringIO.new(@large_xml),
                              parse_budget: new_budget(2, 1_000))
        end
        event_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          io = StringIO.new(@large_xml)
          listener = RecordingListener.new
          REXML::Document.parse_stream(io, listener,
                                       parse_budget: new_budget(2, 1_000))
        end

        assert_equal(tree_error.position, event_error.position)
        assert_equal(tree_error.end_position, event_error.end_position)
        assert_equal(tree_error.line, event_error.line)
      end

      def test_text_boundary_matches_between_entry_points
        tree_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          REXML::Document.new(@large_xml,
                              parse_budget: new_budget(3, 5))
        end
        event_error = assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_large_events(new_budget(3, 5))
        end

        assert_equal(tree_error.to_h, event_error.to_h)
        assert_equal(:text, tree_error.kind)
        assert_equal(3, tree_error.accepted_count)
        assert_equal(8, tree_error.count)
        assert_equal("l", @large_xml.byteslice(tree_error.position, 1))
      end

      private
      def parse_large_events(budget)
        listener = RecordingListener.new
        REXML::Document.parse_stream(@large_xml, listener,
                                     parse_budget: budget)
        listener
      end
    end

    sub_test_case("recovery and repeat calls") do
      def test_same_budget_object_across_tree_and_event
        budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)

        event_listener = parse_events(budget)
        assert_equal(FINDER_ELEMENT_COUNT, event_listener.started_elements.size)
        assert_equal(FINDER_ELEMENT_COUNT, budget.element_count)

        document = parse_tree(budget)
        assert_equal("Book", document.root.name)
        assert_equal(FINDER_ELEMENT_COUNT, budget.element_count)
        assert_equal(FINDER_TEXT_BYTES, budget.text_bytes)
        assert_false(budget.exceeded?)
      end

      def test_failure_state_clears_on_next_parse
        budget = new_budget(FINDER_ELEMENT_COUNT - 1, FINDER_TEXT_BYTES)
        assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          parse_tree(budget)
        end
        assert_true(budget.exceeded?)
        assert_true(budget.element_limit_exceeded?)

        budget.element_limit = FINDER_ELEMENT_COUNT
        parse_tree(budget)
        assert_false(budget.exceeded?)
        assert_equal(FINDER_ELEMENT_COUNT, budget.element_count)
      end

      def test_stale_failure_is_not_reported_for_new_document
        budget = new_budget(2, 100)
        assert_raise(REXML::Parsers::ParseBudget::Exceeded) do
          REXML::Document.new("<a><b/><c/></a>", parse_budget: budget)
        end

        listener = RecordingListener.new
        REXML::Document.parse_stream("<root/>", listener,
                                     parse_budget: budget)
        assert_equal(["root"], listener.started_elements)
        assert_equal(1, budget.element_count)
      end

      def test_budget_to_h_reports_remaining
        budget = new_budget(5, 10)
        REXML::Document.new("<a><b/></a>", parse_budget: budget)
        assert_equal({
                       element_limit: 5,
                       text_limit: 10,
                       element_count: 2,
                       accepted_element_count: 2,
                       text_bytes: 0,
                       accepted_text_bytes: 0,
                       element_remaining: 3,
                       text_remaining: 10,
                       exceeded: false,
                     },
                     budget.to_h)
      end
    end

    sub_test_case("entry point argument forms") do
      def test_document_positional_budget
        budget = new_budget(2, 2)
        document = REXML::Document.new("<a><b/></a>", budget)
        assert_equal("a", document.root.name)
        assert_same(budget, document.parse_budget)
        assert_equal(2, budget.element_count)
      end

      def test_document_budget_keyword
        budget = new_budget(2, 2)
        REXML::Document.new("<a><b/></a>", budget: budget)
        assert_equal(2, budget.element_count)
      end

      def test_parse_stream_positional_budget
        budget = new_budget(2, 2)
        listener = RecordingListener.new
        REXML::Document.parse_stream("<a><b>hi</b></a>", listener, budget)
        assert_equal(2, budget.element_count)
        assert_equal(2, budget.text_bytes)
      end

      def test_parse_stream_budget_keyword
        budget = new_budget(2, 2)
        listener = RecordingListener.new
        REXML::Document.parse_stream("<a><b>hi</b></a>", listener,
                                     budget: budget)
        assert_equal(2, budget.element_count)
      end

      def test_parse_budget_setter_resets_counts
        budget = new_budget(100, 100)
        REXML::Document.new("<a/>", parse_budget: budget)
        assert_equal(1, budget.element_count)

        REXML::Document.new("<a/>", parse_budget: budget)
        assert_equal(1, budget.element_count)
      end

      def test_parse_stream_rejects_unknown_option
        assert_raise(ArgumentError) do
          REXML::Document.parse_stream("<a/>", RecordingListener.new,
                                       unknown: true)
        end
      end
    end

    sub_test_case("option aliases") do
      def test_element_and_text_budget_names
        budget = REXML::Parsers::ParseBudget.new(element_budget: 2,
                                                 text_budget: 4)
        assert_equal(2, budget.element_limit)
        assert_equal(4, budget.text_limit)
      end

      def test_nested_budget_hash
        budget = REXML::Parsers::ParseBudget.new(budget: {
                                                   element_limit: 3,
                                                   text_limit: 5,
                                                 })
        assert_equal(3, budget.element_limit)
        assert_equal(5, budget.text_limit)
      end

      def test_nested_budget_object
        source = new_budget(3, 5)
        budget = REXML::Parsers::ParseBudget.new(budget: source)
        assert_equal(3, budget.element_limit)
        assert_equal(5, budget.text_limit)
      end
    end

    sub_test_case("counts that do not depend on tree whitespace settings") do
      def test_tree_and_events_agree_when_whitespace_nodes_are_ignored
        tree_budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        REXML::Document.new(@xml,
                            {"ignore_whitespace_nodes" => :all},
                            parse_budget: tree_budget)

        event_budget = new_budget(FINDER_ELEMENT_COUNT, FINDER_TEXT_BYTES)
        parse_events(event_budget)

        assert_equal(event_budget.text_bytes, tree_budget.text_bytes)
        assert_equal(event_budget.element_count, tree_budget.element_count)
      end
    end
  end
end
