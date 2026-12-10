# -*- encoding: utf-8; frozen_string_literal: true -*-
#
# B051 performance workload for the 500-small-artwork acceptance clause.
#
# Modes:
#   ruby b051_perf.rb --generate DIR [COUNT]   generate healthy PDFs into DIR
#   ruby b051_perf.rb --workload DIR [COUNT]   open+audit+load every PDF
#   ruby b051_perf.rb --idle                   load libraries and exit
#
# Timing is printed as KEY=VALUE; RSS is measured by scripts/run_b051_perf.py
# via os.wait4 ru_maxrss (the sandbox blocks `ps` and this Ruby build lacks
# Process.getrusage).

ROOT = File.expand_path('..', __dir__)
$LOAD_PATH.unshift(File.join(ROOT, 'lib')) unless $LOAD_PATH.include?(File.join(ROOT, 'lib'))

require 'hexapdf'
require 'hexapdf/object_audit'
require 'fileutils'

def write_healthy_pdf(path, seed)
  rng = Random.new(seed)
  pages = [
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 6 0 R " \
      "/Artwork (healthy-one-#{rng.rand(1000..9999)}) >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 7 0 R " \
      "/Artwork (healthy-two-#{rng.rand(1000..9999)}) >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] /Contents 8 0 R " \
      "/Artwork (healthy-three-#{rng.rand(1000..9999)}) >>",
  ]
  bodies = ["<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>"] + pages
  oids = [2, 3, 4, 5]
  header = +''
  body = +''
  offsets = []
  bodies.each_with_index do |entry, index|
    offsets << body.bytesize
    header << "#{oids[index]} #{offsets.last} "
    body << entry << ' '
  end
  first = header.bytesize
  stm = (header + body).b
  contents = [
    "BT /F1 24 Tf 50 350 Td (Art 1) Tj ET".b,
    "BT /F1 24 Tf 50 350 Td (Art 2) Tj ET".b,
    "BT /F1 24 Tf 50 350 Td (Art 3) Tj ET".b,
  ]

  pdf = +"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".b
  pos = {}
  emit = lambda do |oid, data|
    pos[oid] = pdf.bytesize
    pdf << "#{oid} 0 obj\n".b << data << "\nendobj\n".b
  end
  emit.call(1, "<< /Type /Catalog /Pages 2 0 R >>".b)
  contents.each_with_index {|c, i| emit.call(6 + i, "<< /Length #{c.bytesize} >>\nstream\n".b + c + "\nendstream") }
  emit.call(9, "<< /Type /ObjStm /N 4 /First #{first} /Length #{stm.bytesize} >>\nstream\n".b + stm + "\nendstream")

  xref_pos = pdf.bytesize
  records = [[0, 0, 65535], [1, pos[1], 0], [2, 9, 0], [2, 9, 1], [2, 9, 2], [2, 9, 3],
             [1, pos[6], 0], [1, pos[7], 0], [1, pos[8], 0], [1, pos[9], 0],
             [1, xref_pos, 0]]
  xref = +''.b
  records.each {|t, f2, f3| xref << [t].pack('C') << [f2].pack('N') << [f3].pack('n') }
  emit.call(10, "<< /Type /XRef /Size 11 /W [1 4 2] /Root 1 0 R /Length #{xref.bytesize} >>\nstream\n".b + xref + "\nendstream")
  pdf << "startxref\n#{xref_pos}\n%%EOF\n".b
  File.binwrite(path, pdf)
end

mode = ARGV[0]
case mode
when '--idle'
  puts 'B051_PERF mode=idle'
when '--generate'
  dir = ARGV[1]
  count = Integer(ARGV[2] || ENV.fetch('B051_COUNT', '500'))
  FileUtils.mkdir_p(dir)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  count.times {|i| write_healthy_pdf(File.join(dir, "healthy-#{format('%04d', i)}.pdf"), 1000 + i) }
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  puts "B051_PERF mode=generate count=#{count} generate_seconds=#{format('%.3f', elapsed)}"
when '--workload'
  dir = ARGV[1]
  count = Integer(ARGV[2] || ENV.fetch('B051_COUNT', '500'))
  files = Dir.glob(File.join(dir, 'healthy-*.pdf')).sort.first(count)
  raise "no PDFs found in #{dir}" if files.empty?

  digest_acc = 0
  loaded = 0
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  files.each do |path|
    doc = HexaPDF::Document.open(path)
    report = HexaPDF::ObjectAuditor.audit_document(doc)
    raise "unexpected damage in healthy #{path}: #{report.damaged_entries.map(&:oid).inspect}" unless
      report.complete?
    report.oids.each {|oid| doc.object(oid); loaded += 1 }
    digest_acc ^= report.inventory_digest[0, 16].to_i(16)
  ensure
    doc = nil
  end
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  puts "B051_PERF mode=workload count=#{files.size} verify_seconds=#{format('%.3f', elapsed)} " \
       "objects_loaded=#{loaded} digest_acc=#{digest_acc}"
  exit(1) if elapsed >= 6.0
else
  warn "unknown mode #{mode.inspect}"
  exit(2)
end
