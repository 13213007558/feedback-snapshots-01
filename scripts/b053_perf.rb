# -*- encoding: utf-8; frozen_string_literal: true -*-
#
# Performance/memory workloads for the B053 content-audit fix.
#
#   ruby -Ilib scripts/b053_perf.rb p95 [standard|audit]
#       Prints p95_ms=<milliseconds> for the selected parsing/audit path.
#   ruby -Ilib scripts/b053_perf.rb prepare <path> [mib]
#       Writes a healthy multi-segment PDF whose decoded artwork is about +mib+ MiB.
#   ruby -Ilib scripts/b053_perf.rb consume <path> [standard|audit-stream]
#       Opens the fixture and reads/parses the large page once (used under /usr/bin/time -l).
require 'hexapdf'
require 'zlib'

mode = ARGV.fetch(0)

# Minimal counting processor that still runs the default graphics-state operators, matching the
# cost of the normal HexaPDF content processing path.
class CountProcessor < HexaPDF::Content::Processor
  attr_reader :record_count, :checksum

  def initialize(resources = nil)
    super(resources)
    @record_count = 0
    @checksum = 0
  end

  def process(operator, operands = [])
    super
    @record_count += 1
    operands.each do |operand|
      @checksum = Zlib.crc32(operand.to_s, @checksum) if operand.kind_of?(Numeric)
    end
  end
end

# Duck-typed page/segment used by the in-memory audit P95 path.
FakeStream = Struct.new(:data, :oid, :gen) do
  def stream
    data
  end
end

FakePage = Struct.new(:segment_data, :resources, :oid, :gen, :page_index) do
  def [](key)
    return segment_data.each_with_index.map { |data, index| FakeStream.new(data, index + 1, 0) } if key == :Contents
    return resources if key == :Resources
    nil
  end

  def index
    page_index
  end
end

def artwork_line(rng, index)
  lw = 1 + rng.rand(8)
  r = rng.rand(256) / 255.0
  g = rng.rand(256) / 255.0
  b = rng.rand(256) / 255.0
  x = rng.rand(400)
  y = rng.rand(700)
  w = 10 + rng.rand(120)
  h = 10 + rng.rand(120)
  case index % 6
  when 0 then "q #{lw} w #{r.round(3)} #{g.round(3)} #{b.round(3)} RG #{x} #{y} #{w} #{h} re S Q\n"
  when 1 then "q #{lw} w #{x} #{y} #{w} #{h} re S Q\n"
  when 2 then "#{lw} w 1 0 0 rg #{x} #{y} #{w} #{h} re S\n"
  when 3 then "n\n"
  when 4 then "[#{1 + rng.rand(20)} #{1 + rng.rand(20)}] 0 d #{lw} w #{x} #{y} #{w} #{h} re S\n"
  else "q 0 1 0 RG #{x} #{y} #{w} #{h} re\nS\nQ\n"
  end
end

if mode == 'p95'
  path_mode = ARGV[1] || 'standard'
  rng = Random.new(77745)
  bench_document = HexaPDF::Document.new
  resources = bench_document.pages.add.resources
  fixtures = Array.new(30) do |index|
    content = String.new(encoding: Encoding::BINARY)
    (1800 + 220 * index).times { |line_index| content << artwork_line(rng, line_index) }
    content
  end

  consume = lambda do |content|
    case path_mode
    when 'standard'
      processor = CountProcessor.new(resources)
      HexaPDF::Content::Parser.parse(content, processor)
      [processor.record_count, processor.checksum]
    when 'audit'
      require 'hexapdf/content/auditor'
      page = FakePage.new([content], resources, 1, 0, 0)
      count = 0
      checksum = 0
      HexaPDF::Content::Auditor.each_record(page, page_index: 0, state: false) do |record|
        count += 1
        record.operands.each { |operand| checksum = Zlib.crc32(operand.to_s, checksum) if operand.kind_of?(Numeric) }
      end
      [count, checksum]
    else
      raise "unknown p95 mode #{path_mode}"
    end
  end

  expected = fixtures.map { |content| consume.call(content) }
  1.times { fixtures.each { |content| consume.call(content) } }
  samples = 6.times.flat_map do
    fixtures.each_with_index.map do |content, index|
      before = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      actual = consume.call(content)
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - before
      raise "wrong result for fixture #{index}: #{actual.inspect} != #{expected[index].inspect}" unless actual == expected[index]
      elapsed
    end
  end.sort
  p95 = samples.fetch((0.95 * samples.size).ceil - 1)
  puts "mode=#{path_mode} samples=#{samples.size} p95_ms=#{(p95 * 1000).round(6)} total_records=#{expected.map(&:first).sum}"

elsif mode == 'prepare'
  path = ARGV.fetch(1)
  mib = (ARGV[2] || '50').to_i
  target_bytes = mib * 1024 * 1024
  rng = Random.new(77745)
  doc = HexaPDF::Document.new
  page = doc.pages.add
  page[:Resources] = doc.wrap({}, type: :XXResources)
  segment_count = 8
  streams = []
  total_content = 0
  total_records = 0
  segment_target = target_bytes / segment_count
  segment_count.times do |segment_index|
    data = String.new(encoding: Encoding::BINARY)
    line_index = 0
    while data.bytesize < segment_target
      line = artwork_line(rng, line_index + segment_index * 100000)
      data << line
      total_records += line.count("\n")
      line_index += 1
    end
    total_content += data.bytesize
    streams << doc.add({}, stream: data)
  end
  page[:Contents] = streams
  doc.write(path)
  puts "path=#{path} file_bytes=#{File.size(path)} content_bytes=#{total_content} segments=#{segment_count} approximate_records=#{total_records}"

elsif mode == 'consume'
  path = ARGV.fetch(1)
  path_mode = ARGV[2] || 'standard'
  doc = HexaPDF::Document.open(path)
  page = doc.pages[0]
  GC.start
  case path_mode
  when 'standard'
    processor = CountProcessor.new
    page.process_contents(processor)
    puts "mode=standard records=#{processor.record_count} checksum=#{processor.checksum}"
  when 'audit-stream'
    require 'hexapdf/content/auditor'
    count = 0
    checksum = 0
    HexaPDF::Content::Auditor.each_record(page, page_index: 0, state: false) do |record|
      count += 1
      record.operands.each { |operand| checksum = Zlib.crc32(operand.to_s, checksum) if operand.kind_of?(Numeric) }
    end
    puts "mode=audit-stream records=#{count} checksum=#{checksum}"
  else
    raise "unknown consume mode #{path_mode}"
  end
else
  raise "unknown mode #{mode}"
end
