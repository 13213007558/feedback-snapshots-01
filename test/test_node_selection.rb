# frozen_string_literal: false

require "rexml/formatters/transitive"

module REXMLTests
  class NodeSelectionTest < Test::Unit::TestCase
    FIXTURE_XML = <<~XML
      <?xml version="1.0" encoding="UTF-8"?>
      <!-- outside comment -->
      <?docpub seq="1"?>
      <?internal-note owner="editor"?>
      <article id="a1">
        <!-- inside comment -->
        <p>相邻正文  双空格
      换行<?docpub id="mixed"?>中间<![CDATA[cdata  保留]]>尾部<?internal-note id="inline"?>结束</p>
      </article>
    XML

    def setup
      @document = REXML::Document.new(FIXTURE_XML)
      @selection = REXML::NodeSelection.new(%w[docpub])
    end

    def test_selection_is_a_node_policy_with_target_allowlist
      assert_true(@selection.keep?(REXML::Instruction.new("docpub")))
      assert_false(@selection.keep?(REXML::Instruction.new("other")))
      assert_true(@selection.keep?(REXML::Comment.new("comment")))
      assert_true(@selection.keep?(REXML::XMLDecl.default))
    end

    def test_document_write_accepts_selection_option
      output = +""
      @document.write(:output => output, :selection => @selection)
      reparsed = REXML::Document.new(output)

      assert_equal([:xmldecl, :comment, :pi, :element],
                   top_level_structural_types(reparsed))
      assert_equal(%w[docpub docpub], pi_targets(reparsed))
      assert_include(output, "<!-- outside comment -->")
      assert_include(output, "<!-- inside comment -->")
      assert_include(output, "<![CDATA[cdata  保留]]>")
      assert_not_include(output, "internal-note")
      assert_equal(2, output.scan("<?docpub").length)
    end

    def test_block_predicate_and_proc_selection
      output = +""
      @document.write(:output => output) do |node|
        !node.is_a?(REXML::Comment)
      end
      reparsed = REXML::Document.new(output)
      assert_equal(0, comments(reparsed).length)
      assert_equal(%w[docpub internal-note docpub internal-note],
                   pi_targets(reparsed))

      proc_output = +""
      proc_selection = REXML::NodeSelection.coerce(
        ->(node) { !node.is_a?(REXML::Instruction) || node.target == "docpub" }
      )
      @document.write(:output => proc_output, :selection => proc_selection)
      assert_equal(%w[docpub docpub], pi_targets(REXML::Document.new(proc_output)))
    end

    def test_coerce_accepts_policy_duck_type_and_rejects_other
      duck = Object.new
      def duck.keep?(_node)
        true
      end
      assert_same(duck, REXML::NodeSelection.coerce(duck))
      assert_nil(REXML::NodeSelection.coerce(nil))
      assert_instance_of(REXML::NodeSelection,
                         REXML::NodeSelection.coerce(->(_node) { true }))
      assert_raise(ArgumentError) do
        REXML::NodeSelection.coerce(123)
      end
      assert_raise(ArgumentError) do
        @document.write(:output => +"", :selection => 123)
      end
    end

    def test_nil_selection_keeps_historical_output
      via_write = +""
      @document.write(:output => via_write)
      via_formatter = +""
      REXML::Formatters::Default.new.write(@document, via_formatter)
      assert_equal(via_formatter, via_write)
      assert_equal(%w[docpub internal-note docpub internal-note],
                   pi_targets(REXML::Document.new(via_write)))
    end

    def test_same_selection_is_consistent_across_formatters
      outputs = {
        default: format_with(REXML::Formatters::Default.new),
        pretty: format_with(REXML::Formatters::Pretty.new(2)),
        compact: begin
          formatter = REXML::Formatters::Pretty.new(2)
          formatter.compact = true
          format_with(formatter)
        end,
        transitive: format_with(REXML::Formatters::Transitive.new(2)),
        document_indent: begin
          buffer = +""
          @document.write(:output => buffer, :indent => 2,
                          :selection => @selection)
          buffer
        end,
      }

      reference = structural_signature(REXML::Document.new(outputs[:default]))
      outputs.each do |name, output|
        parsed = REXML::Document.new(output)
        assert_equal(reference, structural_signature(parsed),
                     "selection signature must match for #{name}")
        assert_equal(%w[docpub docpub], pi_targets(parsed),
                     "only registered PIs survive with #{name}")
      end
    end

    def test_selection_preserves_mixed_text_whitespace_exactly
      output = +""
      @document.write(:output => output, :selection => @selection)
      paragraph = find_element(REXML::Document.new(output), "p")
      body = paragraph.children
                     .select { |child| child.is_a?(REXML::Text) }
                     .map(&:to_s)
                     .join
      assert_equal("相邻正文  双空格\n换行中间" \
                   "cdata  保留" \
                   "尾部结束", body)
      assert_include(output, "相邻正文  双空格")
      assert_include(output, "cdata  保留")
    end

    def test_io_failure_between_nodes_leaves_tree_editable
      broken = BrokenOutput.new
      assert_raise(Errno::EIO) do
        @document.write(:output => broken, :selection => @selection)
      end
      assert_true(broken.failed)
      assert_equal(2, count_pi_target(@document, "docpub"))
      assert_equal("article", @document.root.expanded_name)

      @document.root.add_element("after-io-failure", {"status" => "ok"})
      @document.root.add(REXML::Comment.new("edited after failure"))

      first = +""
      second = +""
      @document.write(:output => first, :selection => @selection)
      @document.write(:output => second, :selection => @selection)
      assert_equal(first, second)

      reparsed = REXML::Document.new(first)
      assert_not_nil(reparsed.root.elements["after-io-failure"])
      assert_equal("ok", reparsed.root.elements["after-io-failure"].attributes["status"])
      assert_include(first, "<!--edited after failure-->")
      assert_equal(%w[docpub docpub], pi_targets(reparsed))
    end

    private

    class BrokenOutput
      attr_reader :failed

      def initialize
        @failed = false
      end

      def <<(chunk)
        if chunk == "<article" && !@failed
          @failed = true
          raise Errno::EIO, "simulated IO failure between nodes"
        end
        self
      end
    end

    def format_with(formatter)
      buffer = +""
      formatter.selection = @selection
      formatter.write(@document, buffer)
      buffer
    end

    def walk_nodes(document, &block)
      walk = lambda do |parent|
        parent.children.each do |child|
          block.call(child)
          walk.call(child) if child.respond_to?(:children)
        end
      end
      walk.call(document)
    end

    def pi_targets(document)
      targets = []
      walk_nodes(document) do |node|
        targets << node.target if node.is_a?(REXML::Instruction)
      end
      targets
    end

    def count_pi_target(document, target)
      pi_targets(document).count(target)
    end

    def comments(document)
      result = []
      walk_nodes(document) { |node| result << node if node.is_a?(REXML::Comment) }
      result
    end

    def top_level_structural_types(document)
      document.children
              .reject { |child| child.is_a?(REXML::Text) }
              .map { |child| node_type_symbol(child) }
    end

    def node_type_symbol(node)
      case node
      when REXML::XMLDecl then :xmldecl
      when REXML::Comment then :comment
      when REXML::Instruction then :pi
      when REXML::CData then :cdata
      when REXML::Text then :text
      when REXML::Element then :element
      else node.class.name.to_sym
      end
    end

    def structural_signature(document)
      signature = []
      walk_nodes(document) do |node|
        next if node.is_a?(REXML::Text) && !node.is_a?(REXML::CData)
        signature << case node
                     when REXML::Instruction then [:pi, node.target]
                     when REXML::Comment then [:comment, node.string]
                     when REXML::Element then [:element, node.expanded_name]
                     when REXML::XMLDecl then [:xmldecl, node.version, node.encoding]
                     when REXML::CData then [:cdata, node.to_s]
                     else [node.class.name]
                     end
      end
      signature
    end

    def find_element(document, name)
      found = nil
      walk_nodes(document) do |node|
        found ||= node if node.is_a?(REXML::Element) && node.expanded_name == name
      end
      found
    end
  end
end
