# -*- encoding: utf-8; frozen_string_literal: true -*-
#
# B051 evidence probe: truncated object-stream tail with healthy sibling
# objects in the same ObjStm. Verifies the terminal acceptance clauses:
#
#   * sequential and random opening confirm the SAME complete object inventory;
#   * a damaged entry's diagnosis lands in its own object range (ObjStm oid,
#     stream index, claimed oid and byte range);
#   * independently readable siblings stay retrievable with their own numbers;
#   * no duplicate-number/fake object is generated;
#   * 500 small artwork PDFs are checked within 6 seconds.
#
# Run from the repository root:
#   .venv/bin/ruby -Ilib scripts/b051_object_stream_audit_probe.rb

ROOT = File.expand_path('..', __dir__)
$LOAD_PATH.unshift(File.join(ROOT, 'lib')) unless $LOAD_PATH.include?(File.join(ROOT, 'lib'))

require 'hexapdf'
require 'hexapdf/object_audit'
require 'stringio'
require 'fileutils'
require 'tmpdir'
require 'zlib'

$failures = []
$checks = 0

def check(condition, message)
  $checks += 1
  puts "#{condition ? 'PASS' : 'FAIL'} #{message}"
  $failures << message unless condition
end

# Builds one small three-page artwork PDF with a single ObjStm holding the page
# tree, two healthy pages, optional extra healthy dictionaries and finally the
# tail-damaged last page. oid allocation is contiguous and the cross-reference
# is an uncompressed cross-reference stream with W=[1,4,2].
def build_artwork_pdf(path, cut:, variant:, rng:)
  extra_healthy = rng.rand(0..3)

  page1 = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 10 0 R " \
          "/Artwork (page-one-healthy-#{rng.rand(1000..9999)}) >>"
  page2 = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 11 0 R " \
          "/Artwork (page-two-healthy-#{rng.rand(1000..9999)}) >>"
  extra_bodies = extra_healthy.times.map do |i|
    "<< /Type /Extra /Index #{i} /Marker (healthy-sibling-#{i}-#{rng.rand(1000..9999)}) >>"
  end
  broken_page = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 12 0 R " \
                "/Artwork (page-three-missing-tail-#{rng.rand(1000..9999)}) >>"

  bodies = ["<< /Type /Pages /Kids [3 0 R 4 0 R LASTPAGE 0 R] /Count 3 >>",
            page1, page2] + extra_bodies + [broken_page]
  n_comp = bodies.size

  catalog_oid = 1
  comp_oids = (2..(1 + n_comp)).to_a
  last_page_oid = comp_oids.last
  bodies[0] = bodies[0].sub('LASTPAGE', last_page_oid.to_s)
  damaged_index = n_comp - 1
  damaged_oid = last_page_oid

  content_oids = [(2 + n_comp), (3 + n_comp), (4 + n_comp)]
  stm_oid = 5 + n_comp
  xref_oid = 6 + n_comp
  max_oid = xref_oid

  header = +''
  body_blob = +''
  offsets = []
  bodies.each_with_index do |entry, index|
    offsets << body_blob.bytesize
    header << "#{comp_oids[index]} #{offsets.last} "
    body_blob << entry << ' '
  end
  first = header.bytesize
  decoded = (header + body_blob).b
  decoded = decoded.byteslice(0, decoded.bytesize - cut) if cut.positive?

  contents = [
    "BT /F1 24 Tf 50 350 Td (Artwork page 1) Tj ET".b,
    "BT /F1 24 Tf 50 350 Td (Artwork page 2) Tj ET".b,
    "BT /F1 24 Tf 50 350 Td (Artwork page 3) Tj ET".b,
  ]

  pdf = +"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".b
  positions = {}
  emit = lambda do |oid, object_body|
    positions[oid] = pdf.bytesize
    pdf << "#{oid} 0 obj\n".b << object_body << "\nendobj\n".b
  end

  emit.call(catalog_oid, "<< /Type /Catalog /Pages 2 0 R >>".b)
  contents.each_with_index do |content, index|
    emit.call(content_oids[index],
              "<< /Length #{content.bytesize} >>\nstream\n".b + content + "\nendstream")
  end

  if variant == :flate
    payload = Zlib::Deflate.deflate(decoded, Zlib::DEFAULT_COMPRESSION)
    stm_dict = "<< /Type /ObjStm /N #{n_comp} /First #{first} " \
               "/Length #{payload.bytesize} /Filter /FlateDecode >>"
    emit.call(stm_oid, stm_dict + "\nstream\n".b + payload + "\nendstream")
  else
    stm_dict = "<< /Type /ObjStm /N #{n_comp} /First #{first} " \
               "/Length #{decoded.bytesize} >>"
    emit.call(stm_oid, stm_dict + "\nstream\n".b + decoded + "\nendstream")
  end

  xref_offset = pdf.bytesize
  records_by_oid = {}
  records_by_oid[0] = [0, 0, 65535]
  records_by_oid[catalog_oid] = [1, positions[catalog_oid], 0]
  comp_oids.each_with_index {|oid, index| records_by_oid[oid] = [2, stm_oid, index] }
  content_oids.each {|oid| records_by_oid[oid] = [1, positions[oid], 0] }
  records_by_oid[stm_oid] = [1, positions[stm_oid], 0]
  records_by_oid[xref_oid] = [1, xref_offset, 0]
  raise "oid gap in fixture: #{records_by_oid.keys.sort.inspect}" unless
    records_by_oid.keys.sort == (0..max_oid).to_a

  xref_data = +''.b
  (0..max_oid).each do |oid|
    type, field2, field3 = records_by_oid[oid]
    xref_data << [type].pack('C') << [field2].pack('N') << [field3].pack('n')
  end
  xref_dict = "<< /Type /XRef /Size #{max_oid + 1} /W [1 4 2] /Root #{catalog_oid} 0 R " \
               "/Length #{xref_data.bytesize} >>"
  emit.call(xref_oid, xref_dict + "\nstream\n".b + xref_data + "\nendstream")
  pdf << "startxref\n#{xref_offset}\n%%EOF\n".b

  File.binwrite(path, pdf)
  # HexaPDF removes the oid-0 free head while loading a cross-reference stream,
  # so the audited complete inventory is the used object numbers 1..max_oid.
  {path: path, expected_oids: (1..max_oid).to_a, damaged_oid: damaged_oid,
   damaged_index: damaged_index, healthy_page_oids: [3, 4],
   stm_oid: stm_oid, cut: cut, variant: variant}
end

# Opens the file, performs the given access strategy and returns
# [report, page_error, document].
def verify_with_order(path, mode, rng)
  doc = HexaPDF::Document.open(path)
  page_error = nil
  if mode == :random
    doc.revisions.current.xref_section.oids.shuffle(random: rng).each {|oid| doc.object(oid) }
    begin
      doc.pages[0]
      doc.pages[2]
    rescue HexaPDF::MalformedPDFError => error
      page_error = error
    end
  else
    doc.revisions.current.xref_section.oids.sort.each {|oid| doc.object(oid) }
    doc.pages[0] rescue nil
  end
  [HexaPDF::ObjectAuditor.audit_document(doc), page_error, doc]
end

Dir.mktmpdir('b051-evidence-', ENV.fetch('TMPDIR', Dir.tmpdir)) do |dir|
  # Clause 0: a production HexaPDF optimized file audits cleanly.
  real_path = File.join(dir, 'real-optimized.pdf')
  real_doc = HexaPDF::Document.new
  3.times do |index|
    page = real_doc.pages.add
    canvas = page.canvas(type: :page)
    canvas.fill_color([index * 70, 120, 200]).rectangle(40, 40, 300, 500).fill
    canvas.fill_color(255, 255, 255).font('Helvetica', size: 40).
      text("Artwork #{index + 1}", at: [70, 320])
  end
  real_doc.write(real_path, optimize: true, validate: false)
  real_report = HexaPDF::ObjectAuditor.audit_document(HexaPDF::Document.open(real_path))
  check(real_report.complete?,
        "production optimized PDF (Flate ObjStm + XRef stream) audits complete " \
        "(#{real_report.readable_entries.size}/#{real_report.entries.size} readable)")

  # Deterministic matrix across cut sizes and encodings.
  matrix_failures = 0
  [0, 2, 4, 6, 8, 12, 16, 24, 32].each do |cut|
    [:raw, :flate].each do |variant|
      path = File.join(dir, "matrix-#{cut}-#{variant}.pdf")
      meta = build_artwork_pdf(path, cut: cut, variant: variant,
                                rng: Random.new(cut * 10 + variant.size))
      seq, _, = verify_with_order(path, :sequential, Random.new(1))
      rnd, _, = verify_with_order(path, :random, Random.new(7))
      if cut.zero?
        shape_ok = seq.complete? && seq.damaged_entries.empty?
      else
        bad = seq.damaged_entries
        shape_ok = bad.size == 1 && bad.first.oid == meta[:damaged_oid] &&
                   bad.first.index == meta[:damaged_index] &&
                   bad.first.objstm_oid == meta[:stm_oid] &&
                   bad.first.error_message&.include?("object number #{meta[:damaged_oid]}")
      end
      ok = seq.inventory_digest == rnd.inventory_digest &&
           seq.oids == meta[:expected_oids] && shape_ok
      unless ok
        matrix_failures += 1
        puts "  matrix mismatch cut=#{cut} variant=#{variant} " \
             "seq=#{seq.inventory_digest[0, 12]} rnd=#{rnd.inventory_digest[0, 12]} " \
             "damaged=#{seq.damaged_entries.map {|e| [e.oid, e.index] }.inspect} " \
             "expected=#{[meta[:damaged_oid], meta[:damaged_index]]}"
      end
    end
  end
  check(matrix_failures.zero?,
        'all truncation/encoding matrix cases yield identical order-independent inventories')

  # 500-file batch with both opening strategies.
  count = 500
  batch_dir = File.join(dir, 'batch')
  FileUtils.mkdir_p(batch_dir)
  rng = Random.new(20261210)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  batch_problems = []
  count.times do |index|
    cut = [0, 0, 2, 4, 6, 8, 12, 16, 24, 32][rng.rand(10)]
    variant = rng.rand(2).zero? ? :raw : :flate
    path = File.join(batch_dir, "art-#{format('%04d', index)}.pdf")
    meta = build_artwork_pdf(path, cut: cut, variant: variant, rng: rng)

    seq, _seq_page, seq_doc = verify_with_order(path, :sequential, rng)
    rnd, page_error, = verify_with_order(path, :random, rng)

    unless seq.inventory_digest == rnd.inventory_digest
      batch_problems << "##{index} digest differs by order cut=#{cut} #{variant}"
      next
    end
    unless seq.oids == meta[:expected_oids]
      batch_problems << "##{index} oid list #{seq.oids.inspect} != #{meta[:expected_oids].inspect}"
    end

    damaged = seq.damaged_entries
    if cut.zero?
      unless seq.complete? && damaged.empty?
        batch_problems << "##{index} healthy file reported damage: #{damaged.map(&:oid).inspect}"
      end
      next
    end

    bad = damaged.find {|entry| entry.oid == meta[:damaged_oid] }
    if bad.nil? || damaged.size != 1
      batch_problems << "##{index} expected exactly damaged oid #{meta[:damaged_oid]}, " \
                        "got #{damaged.map(&:oid).inspect}"
      next
    end
    unless bad.objstm_oid == meta[:stm_oid] && bad.index == meta[:damaged_index] &&
           bad.header_oid == meta[:damaged_oid] &&
           bad.error_message&.include?("object number #{meta[:damaged_oid]}") &&
           bad.error_message&.include?("byte range [#{bad.offset}, #{bad.end_offset})")
      batch_problems << "##{index} bad diagnosis not localized: #{bad.to_h.inspect[0, 400]}"
    end
    unless page_error.is_a?(HexaPDF::MalformedPDFError) &&
           page_error.message.include?("object #{meta[:damaged_oid]},0")
      batch_problems << "##{index} random page jump did not localize the last page error"
    end

    # Healthy siblings stay retrievable through the normal document path.
    meta[:healthy_page_oids].each do |oid|
      object = seq_doc.object(oid)
      unless object&.oid == oid && !object.null? && object[:Artwork].to_s.start_with?('page-')
        batch_problems << "##{index} healthy sibling oid=#{oid} not retrievable: #{object.inspect[0, 120]}"
      end
    end
    broken = seq_doc.object(meta[:damaged_oid])
    unless broken&.oid == meta[:damaged_oid] && broken.null?
      batch_problems << "##{index} damaged oid did not resolve to an oid-correct null"
    end
    loaded_oids = seq.entries.reject(&:free?).map {|entry| seq_doc.object(entry.oid)&.oid }
    if loaded_oids.compact.any? {|oid| loaded_oids.count(oid) > 1 }
      batch_problems << "##{index} duplicate wrapper object number produced"
    end
  end
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

  check(batch_problems.empty?,
        "500 artwork PDFs: sequential/random inventories identical, diagnostics localized, " \
        "healthy siblings readable, no duplicate oid (#{batch_problems.size} problems)")
  batch_problems.first(10).each {|problem| puts "    #{problem}" }
  check(elapsed < 6.0,
        "500 artwork PDFs verified in #{format('%.2f', elapsed)}s (budget 6.0s; both orders)")

  puts
  puts "Checks: #{$checks} total, #{$failures.size} failed"
  if $failures.empty?
    puts 'ALL B051 ACCEPTANCE CHECKS PASSED'
    exit 0
  else
    puts 'B051 PROBE FAILURES:'
    $failures.each {|message| puts "  - #{message}" }
    exit 1
  end
end
