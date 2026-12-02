#!/usr/bin/env ruby
# frozen_string_literal: true

# Acceptance scenario for task FB-20261203-WORK-57148:
# node-unit selection when writing the same REXML tree to an internal
# editor (full) and to a slim reader (only registered PI targets).
#
# Run with the project's locked Ruby 3.3 environment:
#   sh .feedback/ruby-env.sh ruby scripts/acceptance_node_selection.rb
# or directly against the working tree:
#   ruby -Ilib scripts/acceptance_node_selection.rb

require "fileutils"
require "rexml/document"
require "rexml/formatters/transitive"

module NodeSelectionAcceptance
  # Fixed format convention of the slim reader: only these PI targets
  # are allowed to propagate; every other node kind stays in order.
  PUBLISHED_PI_TARGETS = ["docpub"].freeze
  ROOT_OPEN_CHUNK = "<article"

  FIXTURE_XML = <<~XML
    <?xml version="1.0" encoding="UTF-8"?>
    <!-- 根外注释：位于声明之后、根元素之前，次序必须保留 -->
    <?docpub channel="wire" seq="1"?>
    <?internal-note owner="editor"?>
    <article id="a1" lang="zh">
    <!-- 根内注释：随根元素与剩余节点一起保留 -->
    <title>发布说明</title>
    <body>
    <p id="lead">相邻正文第一段  含两个空格
    保留换行的正文<?docpub id="mixed"?>PI 夹在混合文本之间<![CDATA[CDATA 片段 <x> & 末尾双空格  ]]>CDATA 之后的相邻正文<?internal-note id="inline"?>段尾文字</p>
    </body>
    </article>
  XML

  # An output sink that fails with an ordinary IO error exactly when the
  # root element node starts being written (i.e. between the document
  # level nodes and the root element).
  class BrokenOutput
    attr_reader :writes, :bytes_written, :failed

    def initialize(fail_on: ROOT_OPEN_CHUNK)
      @buffer = +""
      @fail_on = fail_on
      @writes = 0
      @bytes_written = 0
      @failed = false
    end

    def <<(chunk)
      @writes += 1
      if !@failed && chunk == @fail_on
        @failed = true
        raise Errno::EIO, "simulated ordinary I/O failure between nodes"
      end
      @buffer << chunk
      @bytes_written += chunk.bytesize
      self
    end

    def to_s
      @buffer.dup
    end
  end

  module_function

  def check(condition, message)
    raise "ASSERTION FAILED: #{message}" unless condition
    puts "  PASS  #{message}"
  end

  def node_descriptor(node)
    case node
    when REXML::XMLDecl
      [:xmldecl, node.version, node.encoding]
    when REXML::DocType
      [:doctype, node.name]
    when REXML::Comment
      [:comment, node.string]
    when REXML::Instruction
      [:pi, node.target, node.content]
    when REXML::CData
      [:cdata, node.to_s]
    when REXML::Text
      [:text, node.to_s]
    when REXML::Element
      attributes = {}
      node.attributes.each_attribute do |attr|
        attributes[attr.name] = attr.value
      end
      [:element, node.expanded_name, attributes]
    else
      [node.class.name]
    end
  end

  # Depth-first pre-order descriptor sequence of every node in the tree.
  def flat_sequence(document)
    sequence = []
    walk = lambda do |parent|
      parent.children.each do |child|
        sequence << node_descriptor(child)
        walk.call(child) if child.respond_to?(:children)
      end
    end
    walk.call(document)
    sequence
  end

  # Sequence of delimited nodes (everything except plain Text), where
  # formatter-inserted indentation whitespace is irrelevant.
  def structural_sequence(document)
    flat_sequence(document).reject { |descriptor| descriptor[0] == :text }
  end

  def top_level_structural(document)
    document.children
            .map { |child| node_descriptor(child) }
            .reject { |descriptor| descriptor[0] == :text }
  end

  # Exact concatenated character data (Text + CData) of an element.
  def character_content(element)
    element.children
           .select { |child| child.is_a?(REXML::Text) }
           .map { |child| child.to_s }
           .join
  end

  def find_element(document, name)
    found = nil
    walk = lambda do |parent|
      parent.children.each do |child|
        if child.is_a?(REXML::Element)
          found ||= child if child.expanded_name == name
          walk.call(child)
        end
      end
    end
    walk.call(document)
    found
  end

  def parse_bytes(path)
    REXML::Document.new(File.read(path))
  end

  def write_artifact(path, content)
    File.open(path, "w:UTF-8") { |file| file.write(content) }
  end

  def whitespace_prose(string)
    string.gsub(/\s+/, " ").strip
  end

  # Removes every whitespace character so that formatter-inserted
  # indentation/newlines or whitespace squeezing cannot affect the
  # comparison of the actual body characters and their order.
  def squash_whitespace(string)
    string.gsub(/\s+/, "")
  end

  def run(out_dir)
    FileUtils.mkdir_p(out_dir)
    puts "== 1. Build the local REXML tree =="
    source = REXML::Document.new(FIXTURE_XML)
    selection = REXML::NodeSelection.new(PUBLISHED_PI_TARGETS)

    source_top = top_level_structural(source)
    puts "  source top-level structural nodes:"
    source_top.each { |descriptor| puts "    #{descriptor.inspect}" }
    check(source_top.map(&:first) ==
            [:xmldecl, :comment, :pi, :pi, :element],
          "source tree has declaration, outside comment, two outside PIs and root")
    outside_pi_targets = source_top.select { |d| d[0] == :pi }.map { |d| d[1] }
    check(outside_pi_targets == ["docpub", "internal-note"],
          "root-outside PIs include the same-target docpub and an unregistered PI")

    paragraph = find_element(source, "p")
    check(paragraph.children.any? { |c| c.is_a?(REXML::Instruction) && c.target == "docpub" },
          "the second docpub PI is nested inside the mixed paragraph")
    check(paragraph.children.any? { |c| c.is_a?(REXML::CData) },
          "the mixed paragraph contains a CDATA section")

    reference_body = character_content(paragraph)
    check(reference_body.include?("相邻正文第一段  含两个空格"),
          "fixture keeps a double space inside adjacent body text")
    check(reference_body.include?("保留换行的正文"),
          "fixture keeps a newline inside adjacent body text")
    check(reference_body.include?("CDATA 片段 <x> & 末尾双空格  "),
          "CDATA content (including trailing spaces) is part of the reference body")

    source_sequence_before = flat_sequence(source)
    expected_structural = structural_sequence(source).reject do |descriptor|
      descriptor[0] == :pi && !PUBLISHED_PI_TARGETS.include?(descriptor[1])
    end

    puts "== 2. One write fails with an ordinary IO error between nodes =="
    broken = BrokenOutput.new
    failure = nil
    begin
      source.write(:output => broken, :selection => selection)
    rescue Errno::EIO => error
      failure = error
    end
    check(failure.is_a?(Errno::EIO),
          "selective write to a broken sink raises Errno::EIO")
    check(broken.failed, "the broken sink observed the root-element boundary chunk")
    check(broken.to_s.include?("<?docpub") && !broken.to_s.include?("<article"),
          "partial output contains nodes written before the root boundary")
    puts "  broken sink: #{broken.writes} chunks, #{broken.bytes_written} bytes before failure"
    puts "  error: #{failure.class}: #{failure.message}" if failure

    check(flat_sequence(source) == source_sequence_before,
          "the failed write did not mutate the source tree")
    check(source.root.expanded_name == "article",
          "source root element is still present and named article")
    remaining_docpub = flat_sequence(source).count { |d| d[0] == :pi && d[1] == "docpub" }
    check(remaining_docpub == 2,
          "both same-target docpub PIs are still in the tree after the IO failure")

    puts "== 3. Write full and slim versions from the same tree =="
    full_output = +""
    slim_output = +""
    source.write(:output => full_output)
    source.write(:output => slim_output, :selection => selection)

    full_path = File.join(out_dir, "full-default.xml")
    slim_path = File.join(out_dir, "slim-default.xml")
    write_artifact(full_path, full_output)
    write_artifact(slim_path, slim_output)
    puts "  full -> #{full_path} (#{full_output.bytesize} bytes)"
    puts "  slim -> #{slim_path} (#{slim_output.bytesize} bytes)"

    puts "  --- slim default output ---"
    puts slim_output

    puts "== 4. Switch formatter; selection rule must stay identical =="
    pretty_output = +""
    pretty = REXML::Formatters::Pretty.new(2)
    pretty.selection = selection
    pretty.write(source, pretty_output)
    pretty_path = File.join(out_dir, "slim-pretty.xml")
    write_artifact(pretty_path, pretty_output)

    compact_output = +""
    compact = REXML::Formatters::Pretty.new(2)
    compact.compact = true
    compact.selection = selection
    compact.write(source, compact_output)
    compact_path = File.join(out_dir, "slim-pretty-compact.xml")
    write_artifact(compact_path, compact_output)

    transitive_output = +""
    transitive = REXML::Formatters::Transitive.new(2)
    transitive.selection = selection
    transitive.write(source, transitive_output)
    transitive_path = File.join(out_dir, "slim-transitive.xml")
    write_artifact(transitive_path, transitive_output)

    # The Document#write entry picks the Pretty formatter for indent > -1
    # and must attach the same selection there too.
    indented_via_document = +""
    source.write(:output => indented_via_document, :indent => 2,
                 :selection => selection)
    indented_path = File.join(out_dir, "slim-document-indent.xml")
    write_artifact(indented_path, indented_via_document)

    puts "  --- slim pretty/compact output ---"
    puts compact_output

    puts "== 5. Re-open every artifact with the standard parser and compare =="
    full_doc = parse_bytes(full_path)
    slim_doc = parse_bytes(slim_path)
    pretty_doc = parse_bytes(pretty_path)
    compact_doc = parse_bytes(compact_path)
    transitive_doc = parse_bytes(transitive_path)
    indented_doc = parse_bytes(indented_path)

    check(flat_sequence(full_doc) == source_sequence_before,
          "full output re-parses to exactly the source node types, order and contents")

    [
      ["slim/default", slim_doc],
      ["slim/pretty", pretty_doc],
      ["slim/pretty-compact", compact_doc],
      ["slim/transitive", transitive_doc],
      ["slim/document-indent", indented_doc],
    ].each do |label, document|
      actual = structural_sequence(document)
      check(actual == expected_structural,
            "#{label}: parsed node types and order match the node-level selection")
      pi_targets = actual.select { |d| d[0] == :pi }.map { |d| d[1] }
      check(pi_targets == ["docpub", "docpub"],
            "#{label}: only the two registered docpub PIs remain, in order")
      check(actual.any? { |d| d[0] == :xmldecl },
            "#{label}: XML declaration is retained")
      check(actual.any? { |d| d[0] == :comment && d[1].include?("根外注释") },
            "#{label}: outside-root comment is retained in order")
      check(actual.any? { |d| d[0] == :cdata },
            "#{label}: CDATA node is retained")
    end

    slim_top = top_level_structural(slim_doc)
    check(slim_top.map(&:first) == [:xmldecl, :comment, :pi, :element],
          "slim/default top-level order is declaration, comment, published PI, root")
    slim_top_pi = slim_top.find { |d| d[0] == :pi }
    check(slim_top_pi && slim_top_pi[1] == "docpub" &&
          slim_top.index(slim_top_pi) == 2,
          "the root-outside docpub PI keeps its position before the root element")

    slim_paragraph = find_element(slim_doc, "p")
    slim_p_body = character_content(slim_paragraph)
    check(slim_p_body == reference_body,
          "slim/default preserves adjacent body text byte-for-byte " \
          "(double spaces, newline and CDATA spaces unchanged)")
    check(slim_output.include?("相邻正文第一段  含两个空格"),
          "slim bytes do not compress the meaningful double space")
    check(slim_output.include?("CDATA 片段 <x> & 末尾双空格  ]]>"),
          "slim bytes preserve CDATA content and its trailing spaces")
    check(!slim_output.include?("internal-note"),
          "slim bytes contain no unregistered PI target")
    check(slim_output.scan("<?docpub").length == 2,
          "slim bytes contain exactly the two same-target docpub PIs")

    compact_body = character_content(find_element(compact_doc, "p"))
    check(squash_whitespace(compact_body) == squash_whitespace(reference_body),
          "compact formatter preserves every adjacent body character and order " \
          "despite whitespace compression/indentation")
    check(whitespace_prose(compact_body).include?("相邻正文第一段") &&
          whitespace_prose(compact_body).include?("段尾文字"),
          "compact formatter keeps the prose segments readable and in order")
    compact_pi_order = structural_sequence(compact_doc).select { |d| d[0] == :pi }.map { |d| d[1] }
    default_pi_order = structural_sequence(slim_doc).select { |d| d[0] == :pi }.map { |d| d[1] }
    check(compact_pi_order == default_pi_order,
          "default and compact formatters yield the same selected PI sequence")

    puts "== 6. The same tree stays editable after the IO failure =="
    outside_comment = source.children.find { |child|
      child.is_a?(REXML::Comment) && child.string.include?("根外注释")
    }
    outside_comment.string = "根外注释：发布树（故障后已编辑）"
    source.root.add_element("post-failure", {"status" => "recorded"})
    source.root.add(REXML::Comment.new("故障恢复后新增注释"))
    source.root.add(REXML::Instruction.new("docpub", +'seq="2"'))
    source.root.add(REXML::Instruction.new("internal-note", +'owner="after-failure"'))

    edited_full = +""
    edited_slim_one = +""
    edited_slim_two = +""
    source.write(:output => edited_full)
    source.write(:output => edited_slim_one, :selection => selection)
    source.write(:output => edited_slim_two, :selection => selection)

    check(edited_slim_one == edited_slim_two,
          "repeated selective writes are identical (no state leakage or tree mutation)")

    edited_slim_doc = REXML::Document.new(edited_slim_one)
    edited_full_doc = REXML::Document.new(edited_full)
    check(find_element(edited_slim_doc, "post-failure") != nil,
          "edits made after the IO failure appear in a new slim write")
    check(edited_slim_doc.root.elements["post-failure"].attributes["status"] == "recorded",
          "new element attributes survive the selective write")
    check(edited_slim_output_contains_comment?(edited_slim_one, "故障恢复后新增注释"),
          "new comment survives the selective write")
    edited_slim_pis = structural_sequence(edited_slim_doc)
                      .select { |d| d[0] == :pi }.map { |d| d[1] }
    check(edited_slim_pis.count("docpub") == 3 &&
          edited_slim_pis.all? { |target| target == "docpub" },
          "new registered docpub PI is selected and every internal-note PI is filtered")
    edited_full_pi_count = flat_sequence(edited_full_doc).count { |d| d[0] == :pi }
    check(edited_full_pi_count == 6,
          "the full write contains all six PIs after the edit " \
          "(3 docpub and 3 internal-note)")

    puts
    puts "ALL ACCEPTANCE CHECKS PASSED"
    puts "Artifacts written under: #{out_dir}"
    0
  rescue => error
    puts
    puts "ACCEPTANCE FAILED: #{error.class}: #{error.message}"
    puts error.backtrace.first(15).map { |line| "  #{line}" }
    1
  end

  def edited_slim_output_contains_comment?(output, text)
    output.include?("<!--#{text}-->")
  end
end

if __FILE__ == $PROGRAM_NAME
  out_dir = ENV["ACCEPTANCE_OUT_DIR"] ||
            File.expand_path("../tmp/acceptance-57148", __dir__)
  exit(NodeSelectionAcceptance.run(out_dir))
end
