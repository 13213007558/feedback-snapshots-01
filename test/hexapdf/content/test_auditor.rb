# -*- encoding: utf-8; frozen_string_literal: true -*-

require 'test_helper'
require 'hexapdf/document'
require 'hexapdf/content/auditor'
require 'stringio'

describe HexaPDF::Content::Auditor do

  # Builds the B053-style fixture:
  #   page 1: healthy drawing spread over three content segments with no-output operators
  #   page 2: damaged at a half drawing command in its second segment; shares resources
  #   page 3: healthy page sharing the same resources dictionary and not resetting line width
  def build_fixture
    doc = HexaPDF::Document.new
    ext_gstate = doc.add({Type: :ExtGState, ca: 0.5, CA: 0.5})
    shared_resources = doc.add({ExtGState: {GS1: ext_gstate}}, type: :XXResources)

    page1 = doc.pages.add
    page1[:Resources] = shared_resources
    segment1 = doc.add({}, stream: "q\n2 w\n0 1 0 RG\n")
    segment2 = doc.add({}, stream: "[5 3] 0 d\n10 10 50 50 re\n")
    segment3 = doc.add({}, stream: "/GS1 gs\nn\nS\nQ\n")
    page1[:Contents] = [segment1, segment2, segment3]

    page2 = doc.pages.add
    page2[:Resources] = shared_resources
    good_segment = doc.add({}, stream: "q\n9 w\n0 0 1 rg\n30 30 40 40 re S\n")
    damaged_segment = doc.add({}, stream: "20 20 60")
    page2[:Contents] = [good_segment, damaged_segment]

    page3 = doc.pages.add
    page3[:Resources] = shared_resources
    page3.contents = "q\n1 0 0 rg\n5 5 20 20 re S\nQ\n"

    io = StringIO.new("".b)
    doc.write(io)
    io.rewind
    reopened = HexaPDF::Document.new(io: io)
    {
      doc: reopened,
      pages: reopened.pages.to_a,
      shared_resources_oid: shared_resources.oid,
      damaged_segment_oid: damaged_segment.oid,
      good_segment_oid: good_segment.oid,
    }
  end

  describe "Auditor.audit_document" do
    before do
      @fixture = build_fixture
      @audits = HexaPDF::Content::Auditor.audit_document(@fixture[:doc])
      @page1, @page2, @page3 = @audits
    end

    it "audits every page with the correct completion status" do
      assert_equal(3, @audits.length)
      assert_equal(:complete, @page1.status)
      assert_equal(:error, @page2.status)
      assert_equal(:complete, @page3.status)
      assert(@page1.complete?)
      assert(@page2.failed?)
      assert(@page3.complete?)
    end

    it "records the page-one operators in original order with segment attribution" do
      assert_equal(%i[q w RG d re gs n S Q], @page1.records.map(&:operator))
      assert_equal([0, 0, 0, 1, 1, 2, 2, 2, 2], @page1.records.map(&:segment_index))
      assert_equal([0, 4, 12], @page1.records.values_at(0, 1, 2).map(&:offset))
      assert_equal(3, @page1.segments.length)
      segment_oids = @page1.segments.map(&:oid)
      assert_equal(3, segment_oids.uniq.length)
      assert(segment_oids.all? { |oid| oid.is_a?(Integer) && oid.positive? })
      assert_equal([0, 16, 42], @page1.segments.map(&:offset))
    end

    it "keeps legitimate no-output operators with explicit graphics state" do
      by_operator = @page1.records.group_by(&:operator)
      assert_includes(by_operator.keys, :q)
      assert_includes(by_operator.keys, :Q)
      assert_includes(by_operator.keys, :n)
      assert_includes(by_operator.keys, :w)
      assert_includes(by_operator.keys, :d)
      assert_includes(by_operator.keys, :gs)

      width_record = @page1.records.find { |record| record.operator == :w }
      assert_equal([2], width_record.operands)
      assert_equal(2.0, width_record.state[:line_width])
      assert_equal(:butt, width_record.state[:line_cap])

      dash_record = @page1.records.find { |record| record.operator == :d }
      assert_equal([[5, 3], 0], dash_record.operands)
      assert_equal([5, 3], dash_record.state[:dash_array])
      assert_equal(0, dash_record.state[:dash_phase])

      restore_record = @page1.records.find { |record| record.operator == :Q }
      assert_equal(1.0, restore_record.state[:line_width])
    end

    it "reports the truncated drawing command as a locatable page-scoped error" do
      error = @page2.error
      assert_kind_of(HexaPDF::Content::ParseError, error)
      assert_kind_of(HexaPDF::MalformedPDFError, error)
      assert_equal(1, error.page_index)
      assert_equal(@fixture[:pages][1].oid, error.page_oid)
      assert_equal(1, error.segment_index)
      assert_equal(@fixture[:damaged_segment_oid], error.segment_oid)
      assert_match(/middle of a drawing command/, error.message)
      assert_match(/content segment 2/, error.message)
      assert_match(/object #{@fixture[:damaged_segment_oid]},0/, error.message)
      assert_equal(8, error.segment_offset)
    end

    it "preserves the confirmed prefix records of the damaged page in order" do
      assert_equal(%i[q w rg re S], @page2.records.map(&:operator))
      width_record = @page2.records.find { |record| record.operator == :w }
      assert_equal(9, width_record.state[:line_width])
      stroke_record = @page2.records.find { |record| record.operator == :S }
      assert_equal(9, stroke_record.state[:line_width])
    end

    it "isolates pages sharing the same resources from previous-page graphics parameters" do
      stroke_record = @page3.records.find { |record| record.operator == :S }
      assert_equal(1.0, stroke_record.state[:line_width])
      assert_equal([1.0, 0.0, 0.0], stroke_record.state[:fill_color][:components])
      assert_equal(:none, stroke_record.state[:graphics_object])
      assert_equal(@fixture[:shared_resources_oid],
                  @fixture[:doc].deref(@fixture[:pages][2][:Resources]).oid)
      assert_equal(@fixture[:shared_resources_oid],
                  @fixture[:doc].deref(@fixture[:pages][1][:Resources]).oid)
    end

    it "gives identical healthy-page records for single-page, jump and full-document access" do
      page3_single = HexaPDF::Content::Auditor.audit_page(@fixture[:pages][2], page_index: 2)
      page1_jump = HexaPDF::Content::Auditor.audit_page(@fixture[:pages][0], page_index: 0)
      signature = ->(audit) do
        audit.records.map { |record| [record.operator, record.operands, record.segment_index, record.offset] }
      end
      assert_equal(signature.call(@page3), signature.call(page3_single))
      assert_equal(signature.call(@page1), signature.call(page1_jump))

      reverse_order = [2, 0, 1].map do |index|
        HexaPDF::Content::Auditor.audit_page(@fixture[:pages][index], page_index: index)
      end
      assert_equal(signature.call(@page3), signature.call(reverse_order[0]))
      assert_equal(signature.call(@page1), signature.call(reverse_order[1]))
      assert_equal(:error, reverse_order[2].status)
    end

    it "supports the Page#audit_contents convenience method" do
      audit = @fixture[:pages][0].audit_contents
      assert_kind_of(HexaPDF::Content::PageAudit, audit)
      assert_equal(0, audit.page_index)
      assert_equal(@page1.records.map(&:operator), audit.records.map(&:operator))
    end
  end

  describe "Auditor.each_record" do
    it "streams records and raises a located error for a damaged page" do
      fixture = build_fixture
      streamed = []
      HexaPDF::Content::Auditor.each_record(fixture[:pages][0], page_index: 0) do |record|
        streamed << record.operator
      end
      assert_equal(%i[q w RG d re gs n S Q], streamed)

      error = assert_raises(HexaPDF::Content::ParseError) do
        HexaPDF::Content::Auditor.each_record(fixture[:pages][1], page_index: 1) { |_record| }
      end
      assert_equal(1, error.page_index)
      assert_equal(1, error.segment_index)
      assert_equal(fixture[:damaged_segment_oid], error.segment_oid)
    end

    it "streams without state snapshots by default and with them when requested" do
      page = build_fixture[:pages][2]
      default_record = nil
      HexaPDF::Content::Auditor.each_record(page, page_index: 2) do |record|
        default_record = record if record.operator == :S
      end
      assert_nil(default_record.state)

      with_state = nil
      HexaPDF::Content::Auditor.each_record(page, page_index: 2, state: true) do |record|
        with_state = record if record.operator == :S
      end
      assert_equal(1.0, with_state.state[:line_width])
    end
  end

  describe "legal empty and no-output-only content" do
    def audit_content(content, segments: nil)
      doc = HexaPDF::Document.new
      page = doc.pages.add
      if segments
        streams = segments.map { |data| doc.add({}, stream: data) }
        page[:Contents] = streams
      else
        page.contents = content
      end
      io = StringIO.new("".b)
      doc.write(io)
      io.rewind
      reopened = HexaPDF::Document.new(io: io)
      HexaPDF::Content::Auditor.audit_page(reopened.pages[0], page_index: 0)
    end

    it "accepts an empty content stream as a complete audit with no records" do
      audit = audit_content(nil, segments: [""])
      assert(audit.complete?)
      assert_equal([], audit.records)
    end

    it "records a complete save/restore pair" do
      audit = audit_content("q Q\n")
      assert(audit.complete?)
      assert_equal(%i[q Q], audit.records.map(&:operator))
    end

    it "records a standalone end-path operator without painting" do
      audit = audit_content("n\n")
      assert(audit.complete?)
      assert_equal([:n], audit.records.map(&:operator))
      assert_equal(:none, audit.records.first.state[:graphics_object])
    end

    it "joins healthy multi-segment content at segment boundaries" do
      audit = audit_content(nil, segments: ["q\n2 w\n", "10 10 20 20 re\n", "S\nQ\n"])
      assert(audit.complete?, audit.error&.message)
      assert_equal(%i[q w re S Q], audit.records.map(&:operator))
      assert_equal([0, 0, 1, 2, 2], audit.records.map(&:segment_index))
    end
  end

  describe "standard Page#process_contents interaction" do
    it "raises the parser truncation error for the damaged page but processes healthy pages" do
      fixture = build_fixture
      recorder = Class.new(HexaPDF::Content::Processor) do
        attr_reader :messages

        def initialize
          super
          @messages = []
        end

        def respond_to_missing?(*)
          true
        end

        def method_missing(message, *_operands)
          @messages << message
        end
      end

      healthy_recorder = recorder.new
      fixture[:pages][0].process_contents(healthy_recorder)
      assert_includes(healthy_recorder.messages, :stroke_path)
      assert_includes(healthy_recorder.messages, :end_path)

      assert_raises(HexaPDF::MalformedPDFError) do
        fixture[:pages][1].process_contents(recorder.new)
      end

      page3_recorder = recorder.new
      fixture[:pages][2].process_contents(page3_recorder)
      assert_includes(page3_recorder.messages, :stroke_path)
    end

    it "resets graphics state at each page boundary even when one processor is reused" do
      fixture = build_fixture
      processor = HexaPDF::Content::Processor.new

      fixture[:pages][0].process_contents(processor)
      assert_equal(1.0, processor.graphics_state.line_width)

      assert_raises(HexaPDF::MalformedPDFError) do
        fixture[:pages][1].process_contents(processor)
      end
      assert_equal(9, processor.graphics_state.line_width)

      # The next page starts from default graphics state instead of inheriting the damaged
      # page's leftover line width, even though the same processor instance is reused.
      fixture[:pages][2].process_contents(processor)
      assert_equal(1.0, processor.graphics_state.line_width)
      assert_equal(:none, processor.graphics_object)
    end
  end

  describe "Processor#reset_graphics_state!" do
    it "restores the default graphics state" do
      processor = HexaPDF::Content::Processor.new
      processor.process(:w, [7.5])
      processor.graphics_object = :path
      assert_equal(7.5, processor.graphics_state.line_width)
      processor.reset_graphics_state!
      assert_equal(1.0, processor.graphics_state.line_width)
      assert_equal(:none, processor.graphics_object)
    end
  end

end
