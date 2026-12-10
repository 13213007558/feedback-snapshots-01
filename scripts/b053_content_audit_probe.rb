# -*- encoding: utf-8; frozen_string_literal: true -*-
#
# B053 evidence probe: multi-segment content streams, truncated half command at a segment
# boundary, cross-page resource sharing/isolation and legal no-output operators.
#
# Run from the repository root:
#   .venv/bin/ruby -Ilib scripts/b053_content_audit_probe.rb
#
# Prints PASS/FAIL lines and exits non-zero if any acceptance clause is not met.

ROOT = File.expand_path('..', __dir__)
$LOAD_PATH.unshift(File.join(ROOT, 'lib')) unless $LOAD_PATH.include?(File.join(ROOT, 'lib'))

require 'hexapdf'
require 'hexapdf/content/auditor'
require 'json'
require 'open3'
require 'fileutils'
require 'tmpdir'

Failures = []

def check(condition, message)
  puts "#{condition ? 'PASS' : 'FAIL'} #{message}"
  Failures << message unless condition
end

def build_fixture(dir)
  path = File.join(dir, 'b053-content-audit.pdf')
  doc = HexaPDF::Document.new
  ext_gstate = doc.add({Type: :ExtGState, ca: 0.5, CA: 0.5})
  shared_resources = doc.add({ExtGState: {GS1: ext_gstate}}, type: :XXResources)

  page1 = doc.pages.add
  page1[:Resources] = shared_resources
  seg1 = doc.add({}, stream: "q\n2 w\n0 1 0 RG\n")
  seg2 = doc.add({}, stream: "[5 3] 0 d\n10 10 50 50 re\n")
  seg3 = doc.add({}, stream: "/GS1 gs\nn\nS\nQ\n")
  page1[:Contents] = [seg1, seg2, seg3]

  page2 = doc.pages.add
  page2[:Resources] = shared_resources
  good = doc.add({}, stream: "q\n9 w\n0 0 1 rg\n30 30 40 40 re S\n")
  damaged = doc.add({}, stream: "20 20 60")
  page2[:Contents] = [good, damaged]

  page3 = doc.pages.add
  page3[:Resources] = shared_resources
  page3.contents = "q\n1 0 0 rg\n5 5 20 20 re S\nQ\n"

  doc.write(path)
  [path, {shared_oid: shared_resources.oid, damaged_oid: damaged.oid,
          good_oid: good.oid, seg_oids: [seg1.oid, seg2.oid, seg3.oid]}]
end

Dir.mktmpdir('b053-evidence-', ENV.fetch('TMPDIR', Dir.tmpdir)) do |dir|
  path, ids = build_fixture(dir)
  doc = HexaPDF::Document.open(path)
  pages = doc.pages.to_a
  check(pages.count == 3, "fixture reopens with three pages (got #{pages.count})")
  check(doc.deref(pages[0][:Resources]).oid == ids[:shared_oid] &&
        doc.deref(pages[1][:Resources]).oid == ids[:shared_oid] &&
        doc.deref(pages[2][:Resources]).oid == ids[:shared_oid],
        'all three pages reference the same shared resources object')

  audits = HexaPDF::Content::Auditor.audit_document(doc)
  p1, p2, p3 = audits

  # --- Healthy multi-segment page: order and page/segment attribution ---
  expected_p1 = %i[q w RG d re gs n S Q]
  check(p1.complete?, "page 1 (multi-segment healthy) audits complete: #{p1.error&.message}")
  check(p1.records.map(&:operator) == expected_p1,
        "page 1 record order matches original drawing log #{expected_p1.inspect}")
  check(p1.records.map(&:segment_index) == [0, 0, 0, 1, 1, 2, 2, 2, 2],
        'page 1 records are attributed to the correct content segments')
  check(p1.records.map(&:page_index).uniq == [0], 'page 1 records carry page attribution 0')
  check(p1.segments.map(&:oid) == ids[:seg_oids], 'page 1 segment objects identified')

  # --- Legal no-output commands keep explicit state ---
  noop_ops = %i[q Q w d gs n]
  check(noop_ops.all? { |op| p1.records.any? { |record| record.operator == op } },
        "all legal no-visible-output operators retained: #{noop_ops.inspect}")
  width = p1.records.find { |r| r.operator == :w }
  check(width.operands == [2] && width.state[:line_width] == 2.0 && width.state[:line_cap] == :butt,
        'state snapshot after w records line width/cap explicitly')
  dash = p1.records.find { |r| r.operator == :d }
  check(dash.operands == [[5, 3], 0] && dash.state[:dash_array] == [5, 3],
        'dash operator operands and state preserved')
  end_path = p1.records.find { |r| r.operator == :n }
  check(!end_path.nil? && end_path.state[:graphics_object] == :none,
        'standalone n (end path, no painting) is a record with explicit state')
  restore = p1.records.find { |r| r.operator == :Q }
  check(restore.state[:line_width] == 1.0, 'Q restores the default line width in the snapshot')

  # --- Damaged page: locatable in-page error, confirmed prefix preserved ---
  check(p2.failed? && p2.error.is_a?(HexaPDF::Content::ParseError),
        'damaged page yields a Content::ParseError result instead of silent success')
  err = p2.error
  check(err.page_index == 1 && err.page_oid == pages[1].oid,
        "error locates the affected page (index=1 oid=#{pages[1].oid})")
  check(err.segment_index == 1 && err.segment_oid == ids[:damaged_oid],
        "error locates the truncated segment (index=1 oid=#{ids[:damaged_oid]})")
  check(err.segment_offset == 8 && err.offset == 41,
        "error gives byte offsets (logical=#{err.offset}, segment=#{err.segment_offset})")
  check(err.message.include?('middle of a drawing command') && err.message.include?('page 2') &&
        err.message.include?("object #{ids[:damaged_oid]},0"),
        "error message is human-locatable: #{err.message}")
  check(p2.records.map(&:operator) == %i[q w rg re S],
        'confirmed records before the truncation are retained in order')
  check(p2.records.find { |r| r.operator == :w }.state[:line_width] == 9,
        'damaged page prefix state is captured (line width 9)')

  # --- Shared-resource isolation: later healthy page is not contaminated ---
  check(p3.complete?, "page 3 (shared resources, healthy) audits complete: #{p3.error&.message}")
  stroke3 = p3.records.find { |r| r.operator == :S }
  check(stroke3.state[:line_width] == 1.0,
        'page 3 uses the default line width 1 instead of the damaged page leftover 9')
  check(stroke3.state[:fill_color][:components] == [1.0, 0.0, 0.0],
        'page 3 own fill color (red) recorded correctly')

  # --- Single-page / jump / full-document consistency and order independence ---
  sig = ->(audit) { audit.records.map { |r| [r.operator, r.operands, r.segment_index, r.offset] } }
  single_p1 = HexaPDF::Content::Auditor.audit_page(pages[0], page_index: 0)
  single_p3 = HexaPDF::Content::Auditor.audit_page(pages[2], page_index: 2)
  check(sig.call(single_p1) == sig.call(p1), 'single-page access matches full-document page 1 records')
  check(sig.call(single_p3) == sig.call(p3), 'single-page access matches full-document page 3 records')
  jumped = [2, 0, 1].map { |i| HexaPDF::Content::Auditor.audit_page(pages[i], page_index: i) }
  check(sig.call(jumped[0]) == sig.call(p3) && sig.call(jumped[1]) == sig.call(p1) && jumped[2].failed?,
        'random page-jump access order yields identical healthy records and the same bad-page verdict')

  # --- Streaming API raises the located error and streams healthy records ---
  streamed = []
  HexaPDF::Content::Auditor.each_record(pages[0], page_index: 0) { |r| streamed << r.operator }
  check(streamed == expected_p1, 'Auditor.each_record streams page 1 records in order')
  raised = false
  begin
    HexaPDF::Content::Auditor.each_record(pages[1], page_index: 1) { |_r| }
  rescue HexaPDF::Content::ParseError => e
    raised = e.segment_oid == ids[:damaged_oid]
  end
  check(raised, 'Auditor.each_record raises the located ParseError for the damaged page')

  # --- Standard public path: strict parser raises on the bad page, neighbors keep working ---
  recorder_class = Class.new(HexaPDF::Content::Processor) do
    attr_reader :messages

    def initialize
      super
      @messages = []
    end

    def respond_to_missing?(*)
      true
    end

    def method_missing(message, *_args)
      @messages << message
    end
  end
  standard_p1 = recorder_class.new
  pages[0].process_contents(standard_p1)
  check(standard_p1.messages.include?(:stroke_path) && standard_p1.messages.include?(:end_path),
        'standard Page#process_contents still processes healthy multi-segment page')
  standard_raised = false
  begin
    pages[1].process_contents(recorder_class.new)
  rescue HexaPDF::MalformedPDFError
    standard_raised = true
  end
  check(standard_raised, 'standard Page#process_contents now rejects the truncated half command')
  standard_p3 = recorder_class.new
  pages[2].process_contents(standard_p3)
  check(standard_p3.messages.include?(:stroke_path),
        'standard Page#process_contents still processes the shared-resource neighbor after the bad page')

  # --- Legal empty / no-op-only streams are valid and explicit ---
  edge_doc = HexaPDF::Document.new
  empty_page = edge_doc.pages.add
  empty_page[:Contents] = edge_doc.add({}, stream: '')
  noop_page = edge_doc.pages.add
  noop_page.contents = 'q Q'
  lone_n_page = edge_doc.pages.add
  lone_n_page.contents = 'n'
  edge_io = StringIO.new(''.b)
  edge_doc.write(edge_io)
  edge_io.rewind
  edge_reopened = HexaPDF::Document.new(io: edge_io)
  edge_audits = HexaPDF::Content::Auditor.audit_document(edge_reopened)
  check(edge_audits[0].complete? && edge_audits[0].records.empty?, 'a complete empty content stream audits as complete with zero records')
  check(edge_audits[1].complete? && edge_audits[1].records.map(&:operator) == %i[q Q], 'a complete q/Q no-output pair is retained')
  check(edge_audits[2].complete? && edge_audits[2].records.first.operator == :n, 'a complete standalone n command is retained')

  # --- CLI terminal entry: text and JSON, exit semantics ---
  wrapper_ruby = File.join(ROOT, '.venv', 'bin', 'ruby')
  if File.executable?(wrapper_ruby)
    ruby = wrapper_ruby
    lib_arg = '-Ilib'
  else
    ruby = RbConfig.ruby
    lib_arg = "-I#{File.join(ROOT, 'lib')}"
  end
  hexapdf_bin = File.join(ROOT, 'bin', 'hexapdf')
  cli_run = lambda do |*args|
    Open3.capture3(ruby, lib_arg, hexapdf_bin, 'audit', path, *args, chdir: ROOT)
  end
  out, err, status = cli_run.call
  check(status.exitstatus == 1 && err.empty?,
        "`hexapdf audit` on mixed document exits 1 with no stderr (status=#{status.exitstatus} err=#{err[0, 120].inspect})")
  check(out.include?('page 1 (') && out.include?('page 2 (') && out.include?('page 3 (') &&
        out.include?('middle of a drawing command') && out.include?('segment 2'),
        'CLI text report lists all pages and the located segment error')
  out3, _err3, status3 = cli_run.call('--pages', '3')
  check(status3.success? && out3.include?('page 3: complete (5 drawing record(s))') &&
        out3.include?('p3 seg=1 off=24 S'),
        'CLI --pages 3 (healthy jump access) streams the five records and exits 0')
  json_out, json_err, json_status = cli_run.call('--format', 'json')
  check(json_status.exitstatus == 1 && json_err.empty?, 'CLI --format json exits 1 for the bad page without stderr')
  begin
    json_data = JSON.parse(json_out)
    check(json_data.size == 3 && json_data.map { |a| a['status'] } == %w[complete error complete] &&
          json_data[1]['error']['segment_oid'] == ids[:damaged_oid],
          'CLI JSON report carries per-page status and segment location')
  rescue JSON::ParserError => e
    check(false, "CLI JSON output parses: #{e.message}; head=#{json_out[0, 120].inspect}")
  end
end

puts "failed_checks=#{Failures.size}"
exit(Failures.empty? ? 0 : 1)
