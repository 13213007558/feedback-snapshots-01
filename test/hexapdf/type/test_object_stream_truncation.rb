# -*- encoding: utf-8; frozen_string_literal: true -*-

require 'test_helper'
require 'hexapdf/document'
require 'hexapdf/object_audit'
require 'stringio'

describe HexaPDF::Type::ObjectStream do

  # Builds a small three-page artwork PDF whose object stream (oid 9) contains
  # the page tree (oid 2), two healthy pages (oids 3, 4) and the last page
  # (oid 5) whose tail is cut by +cut+ bytes. The cross-reference is an
  # uncompressed cross-reference stream with contiguous object numbers.
  def build_truncated_artwork_pdf(cut:)
    pages = [
      "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 6 0 R " \
        "/Artwork (page-one-healthy) >>",
      "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 7 0 R " \
        "/Artwork (page-two-healthy) >>",
      "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 8 0 R " \
        "/Artwork (page-three-missing-tail) >>",
    ]
    page_tree = "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>"
    bodies = [page_tree, pages[0], pages[1], pages[2]]
    compressed_oids = [2, 3, 4, 5]

    header = +''
    body = +''
    offsets = []
    bodies.each_with_index do |entry, index|
      offsets << body.bytesize
      header << "#{compressed_oids[index]} #{offsets.last} "
      body << entry << ' '
    end
    first = header.bytesize
    stream_content = (header + body).b
    stream_content = stream_content.byteslice(0, stream_content.bytesize - cut) if cut.positive?

    contents = [
      "BT /F1 24 Tf 50 350 Td (Page 1) Tj ET".b,
      "BT /F1 24 Tf 50 350 Td (Page 2) Tj ET".b,
      "BT /F1 24 Tf 50 350 Td (Page 3) Tj ET".b,
    ]

    pdf = +"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".b
    positions = {}
    emit = lambda do |oid, object_body|
      positions[oid] = pdf.bytesize
      pdf << "#{oid} 0 obj\n".b << object_body << "\nendobj\n".b
    end

    emit.call(1, "<< /Type /Catalog /Pages 2 0 R >>".b)
    contents.each_with_index do |content, index|
      emit.call(6 + index, "<< /Length #{content.bytesize} >>\nstream\n".b +
                             content + "\nendstream")
    end
    stream_dict = "<< /Type /ObjStm /N 4 /First #{first} " \
                  "/Length #{stream_content.bytesize} >>"
    emit.call(9, stream_dict + "\nstream\n".b + stream_content + "\nendstream")

    xref_offset = pdf.bytesize
    records = [[0, 0, 65535],
               [1, positions[1], 0],
               [2, 9, 0], [2, 9, 1], [2, 9, 2], [2, 9, 3],
               [1, positions[6], 0], [1, positions[7], 0],
               [1, positions[8], 0], [1, positions[9], 0],
               [1, xref_offset, 0]]
    xref_data = +''.b
    records.each {|type, field2, field3| xref_data << [type].pack('C') << [field2].pack('N') <<
                                          [field3].pack('n') }
    xref_dict = "<< /Type /XRef /Size 11 /W [1 4 2] /Root 1 0 R " \
                "/Length #{xref_data.bytesize} >>"
    emit.call(10, xref_dict + "\nstream\n".b + xref_data + "\nendstream")

    pdf << "startxref\n#{xref_offset}\n%%EOF\n".b
    pdf
  end

  def open_artwork(cut)
    HexaPDF::Document.new(io: StringIO.new(build_truncated_artwork_pdf(cut: cut)))
  end

  it "reports the same complete inventory in sequential and random access" do
    pdf = build_truncated_artwork_pdf(cut: 12)
    signatures = []

    [
      lambda {|doc| (1..10).each {|oid| doc.object(oid) } },
      lambda {|doc| [10, 9, 5, 3, 1, 8, 4, 2, 7, 6].each {|oid| doc.object(oid) } },
      lambda {|doc| doc.pages[0]; doc.pages[1]; doc.object(5) },
    ].each do |access|
      doc = HexaPDF::Document.new(io: StringIO.new(pdf))
      access.call(doc)
      report = HexaPDF::ObjectAuditor.audit_document(doc)
      signatures << report.inventory_digest
      assert_equal((1..10).to_a, report.oids)
    end

    assert_equal(1, signatures.uniq.size, "inventory signature must be access-order independent")
  end

  it "keeps healthy same-stream objects reachable with their own numbers and " \
     "never creates a duplicate-number fake object" do
    doc = open_artwork(12)

    assert_equal('page-one-healthy', doc.object(3)[:Artwork])
    assert_equal('page-two-healthy', doc.object(4)[:Artwork])

    broken = doc.object(5)
    assert_equal(5, broken.oid)
    assert_equal(0, broken.gen)
    assert(broken.null?, 'the missing-tail entry is represented by an oid-correct null')

    wrappers = (1..10).map {|oid| doc.object(oid) }
    oid_counts = wrappers.each_with_object(Hash.new(0)) do |object, hash|
      hash[object.oid] += 1
    end
    assert_equal(1, oid_counts[5], 'broken oid is not aliased by another wrapper')
    assert_equal(1, oid_counts[4], 'healthy sibling oid is not replaced')
    assert_equal((1..10).to_a.sort, oid_counts.keys.sort)
  end

  it "does not trigger whole-file reconstruction for a local entry failure" do
    doc = open_artwork(12)
    assert_equal(false, doc.revisions.parser.reconstructed?)
    doc.object(5)
    assert_equal(false, doc.revisions.parser.reconstructed?,
                 'entry-local truncation must not perturb parser-wide reconstruction state')
  end

  it "audits the damaged entry in its own object-stream range while keeping " \
     "healthy siblings readable" do
    report = HexaPDF::ObjectAuditor.audit_document(open_artwork(12))
    assert_equal(10, report.entries.size)
    damaged = report.damaged_entries
    assert_equal(1, damaged.size)
    bad = damaged.first
    assert_equal(5, bad.oid)
    assert_equal(:compressed, bad.kind)
    assert_equal(9, bad.objstm_oid)
    assert_equal(3, bad.index)
    assert_equal(5, bad.header_oid)
    assert(bad.consistent?)
    assert_equal([bad.offset, bad.end_offset], bad.byte_range)
    assert_operator(bad.offset, :>=, 0)
    assert_operator(bad.end_offset, :>, bad.offset)
    assert_match(/entry 3 \(object number 5/, bad.error_message)
    assert_match(/byte range \[#{bad.offset}, #{bad.end_offset}\)/, bad.error_message)
    assert_equal('HexaPDF::MalformedPDFError', bad.error_class)

    readable = report.readable_entries
    assert_equal([2, 3, 4], readable.select {|e| e.kind == :compressed }.map(&:oid))
    page1 = readable.find {|entry| entry.oid == 3 }
    assert_includes(page1.summary, 'Type=Page')
    refute_nil(page1.digest)
    assert(report.complete? == false)
  end

  it "produces the same audit signature when the damaged file is reopened" do
    pdf = build_truncated_artwork_pdf(cut: 12)
    first = HexaPDF::ObjectAuditor.audit_document(
      HexaPDF::Document.new(io: StringIO.new(pdf))).inventory_digest
    second = HexaPDF::ObjectAuditor.audit_document(
      HexaPDF::Document.new(io: StringIO.new(pdf))).inventory_digest
    assert_equal(first, second)
  end

  it "lets first-page access succeed and reports the truncated last page " \
     "with a localized page-tree error" do
    doc = open_artwork(12)
    first_page = doc.pages[0]
    assert_equal(3, first_page.oid)

    error = assert_raises(HexaPDF::MalformedPDFError) { doc.pages[2] }
    assert_match(/Page tree node \(2,0\)/, error.message)
    assert_match(/Kids entry at index 2/, error.message)
    assert_match(/object 5,0/, error.message)
  end

  it "accepts a fully intact object stream without damage" do
    report = HexaPDF::ObjectAuditor.audit_document(open_artwork(0))
    assert(report.complete?)
    assert_equal(0, report.damaged_entries.size)
    assert_equal(3, report.readable_entries.count {|e| e.kind == :compressed && e.oid >= 3 })
    assert_equal(3, doc_pages_count(open_artwork(0)))
  end

  def doc_pages_count(doc)
    doc.pages.count
  end

end
