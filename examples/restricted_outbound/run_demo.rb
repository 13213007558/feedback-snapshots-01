#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end acceptance demo for CSV::RestrictedOutbound (the per-record,
# column-restricted outbound path added to the csv gem).
#
# Scenario (see examples/restricted_outbound/fixtures/support_notes.csv):
#   * A support CSV with normal multi-line quoted notes, doubled quotes,
#     empty unquoted fields (nil) and empty quoted fields ("") is delivered
#     straight from an IO.
#   * Only APPROVED_COLUMNS may go to the partner group; internal columns
#     (internal_note, agent) must never appear in the outbound file.
#   * The happy path writes a REAL file and reads it back to prove the
#     approved notes keep their line breaks, quotes and empty values.
#   * A segmented IO feeds the same bytes in tiny chunks to prove fields are
#     projected only after the complete logical record is parsed.
#   * The partner target is staged to abort while writing the SECOND logical
#     record. The delivery report classifies record 1 as published, record 2
#     as partially written and records 3+ as not yet consumed.
#   * The ordinary internal export (CSV::Table#to_csv) still returns every
#     original field unchanged.
#
# Run from the repository root:
#   sh .feedback/ruby-env.sh ruby -Ilib examples/restricted_outbound/run_demo.rb
# or with the local Ruby 3.3:
#   /opt/homebrew/opt/ruby@3.3/bin/ruby -Ilib examples/restricted_outbound/run_demo.rb

require "json"
require "fileutils"
require "digest"

LIB_DIR = File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift(LIB_DIR) unless $LOAD_PATH.include?(LIB_DIR)
require "csv"

$stdout.set_encoding(Encoding::UTF_8) if $stdout.respond_to?(:set_encoding)
$stdout.sync = true

DEMO_DIR = __dir__
FIXTURE_PATH = File.join(DEMO_DIR, "fixtures", "support_notes.csv")
OUT_DIR = File.join(DEMO_DIR, "out")
FileUtils.mkdir_p(OUT_DIR)

APPROVED_COLUMNS = %w[ticket_id channel customer_note follow_up_at].freeze
ALL_COLUMNS = %w[ticket_id channel customer_note internal_note agent follow_up_at].freeze
TOTAL_RECORDS = 4
SECOND_RECORD_ID = "T-57205-002"
THIRD_RECORD_ID = "T-57205-003"
FOURTH_RECORD_ID = "T-57205-004"
RESTRICTED_MARKERS = %w[【内部受限】 138-0000-1234 A-1024 B-2048 C-4096 D-8192].freeze

@check_count = 0
@failures = []

def check(condition, message)
  @check_count += 1
  if condition
    puts "  [PASS] #{message}"
  else
    @failures << message
    puts "  [FAIL] #{message}"
  end
end

def section(title)
  puts
  puts "=" * 78
  puts title
  puts "=" * 78
end

def sha256_of(path)
  Digest::SHA256.file(path).hexdigest
end

# Feeds CSV bytes in fixed-size segments, ignoring the parser's line/limit
# arguments. The CSV scanner reassembles quoted multi-physical-line fields
# across the segment boundaries.
class SegmentedInput
  def initialize(data, segment_size)
    @data = data.b
    @segment_size = segment_size
    @position = 0
    @segments = 0
  end

  def gets(_separator = nil, _limit = nil)
    return nil if @position >= @data.bytesize

    chunk = @data.byteslice(@position, @segment_size)
    @position += chunk.bytesize
    @segments += 1
    chunk
  end

  def eof?
    @position >= @data.bytesize
  end

  attr_reader :segments
end

# Simulates the partner group's destination target. It accepts every write
# until the logical record identified by +abort_when_includes+ (the second
# record) arrives; it then persists only a prefix of that record's encoded
# line and raises, exactly like a connection reset / disk failure mid-write.
class FlakyPartnerTarget
  class DeliveryAborted < StandardError; end

  attr_reader :calls, :prefix, :accepted_bytes, :path

  def initialize(path, abort_when_includes:, cut_tail_bytes:)
    @path = path
    @file = File.open(path, "wb")
    @abort_when_includes = abort_when_includes
    @cut_tail_bytes = cut_tail_bytes
    @calls = 0
    @prefix = +"".b
    @accepted_bytes = 0
  end

  def write(line)
    @calls += 1
    if line.include?(@abort_when_includes)
      cut = [line.bytesize - @cut_tail_bytes, 1].max
      @prefix = line.byteslice(0, cut)
      @file.write(@prefix)
      @accepted_bytes = @prefix.bytesize
      raise DeliveryAborted,
            "partner target aborted while writing logical record " \
            "#{@abort_when_includes} (write call ##{@calls})"
    end

    @file.write(line)
    line.bytesize
  end

  def flush
    @file.flush
  end

  def close
    @file.close unless @file.closed?
  end
end

def write_json(path, payload)
  File.open(path, "w:utf-8") do |file|
    file.write(JSON.pretty_generate(payload))
    file.write("\n")
  end
end

puts "CSV::RestrictedOutbound 端到端验收"
puts "Ruby #{RUBY_VERSION} (#{RUBY_PLATFORM}) | csv #{CSV::VERSION rescue "bundled"}"
puts "repository lib: #{LIB_DIR}"
puts "fixture: #{FIXTURE_PATH}"
puts "approved columns (disclosure scope): #{APPROVED_COLUMNS.join(", ")}"
puts "output directory: #{OUT_DIR}"

# ---------------------------------------------------------------------------
section("[1/5] 夹具解析：多行备注、引号、空字段")
# ---------------------------------------------------------------------------
source_table = CSV.read(FIXTURE_PATH, headers: true)
check(source_table.size == TOTAL_RECORDS,
      "fixture parses to #{TOTAL_RECORDS} logical records (got #{source_table.size})")
check(source_table.headers == ALL_COLUMNS,
      "fixture header is the full 6-column schema: #{source_table.headers.inspect}")

first_note = source_table[0]["customer_note"]
check(first_note.include?("\n") && first_note.include?('"'),
      "record 1 approved note keeps an embedded newline and doubled-quote content: #{first_note.inspect}")
check(source_table[1]["customer_note"].count("\n") == 2,
      "record 2 approved note spans three physical lines (two embedded newlines)")
check(source_table[1]["follow_up_at"].nil?,
      "record 2 empty unquoted field parses as nil (空值/null)")
check(source_table[2]["follow_up_at"] == "",
      "record 3 empty quoted field parses as empty string (空字符串)")
check(source_table[2]["internal_note"].nil?,
      "record 3 empty restricted field parses as nil")
check(source_table[3]["customer_note"].include?(",,") && source_table[3]["customer_note"].include?("\n"),
      "record 4 note contains literal empty-field markers and a newline")

# ---------------------------------------------------------------------------
section("[2/5] 正常逐条外发：真正写出文件并回读保真")
# ---------------------------------------------------------------------------
happy_path = File.join(OUT_DIR, "partner_export.csv")
File.delete(happy_path) if File.exist?(happy_path)

happy_source = File.open(FIXTURE_PATH, "r:UTF-8")
happy_report = CSV.publish_restricted(happy_source, happy_path,
                                      columns: APPROVED_COLUMNS)
happy_source.close

check(happy_report.completed?, "happy-path report is completed")
check(happy_report.published_indices == (0...TOTAL_RECORDS).to_a,
      "all #{TOTAL_RECORDS} records published: #{happy_report.published_indices.inspect}")
check(happy_report.output_header == APPROVED_COLUMNS,
      "output header contains exactly the approved columns in order")
check(File.file?(happy_path) && File.size(happy_path) > 0,
      "a real output file was written: #{happy_path} (#{File.size(happy_path)} bytes)")

readback = CSV.read(happy_path, headers: true)
check(readback.headers == APPROVED_COLUMNS,
      "read-back header is exactly #{APPROVED_COLUMNS.inspect}")
check(readback.size == TOTAL_RECORDS,
      "read-back yields #{TOTAL_RECORDS} logical records (multi-line fields merged)")

fidelity_ok = true
APPROVED_COLUMNS.each do |column|
  TOTAL_RECORDS.times do |index|
    unless readback[index][column] == source_table[index][column]
      fidelity_ok = false
      puts "    mismatch #{column} record #{index}: " \
           "source=#{source_table[index][column].inspect} readback=#{readback[index][column].inspect}"
    end
  end
end
check(fidelity_ok, "every approved field round-trips exactly (newlines, quotes, nil, empty string)")
check(readback[0]["customer_note"] == '客户反馈：导出按钮无响应。
客户原话："点了三次都没反应"，请合作组优先核对。',
      "record 1 note read back with real line break and unescaped quotes")
check(readback[1]["customer_note"] == "电话备注第一行：\n第二行含逗号, 以及引号\"测试\"。\n第三行：多行备注保持原样。",
      "record 2 three-line note with comma and quotes read back exactly")
check(readback[1]["follow_up_at"].nil?, "record 2 null empty value stays nil after readback")
check(readback[2]["follow_up_at"] == "", "record 3 quoted empty value stays \"\" after readback")

happy_raw = File.binread(happy_path).force_encoding(Encoding::UTF_8)
leak = RESTRICTED_MARKERS.find { |marker| happy_raw.include?(marker) }
check(leak.nil?, "no restricted content reaches the partner file (first leak: #{leak.inspect})")
check(!happy_raw.include?("internal_note") && !happy_raw.include?("agent"),
      "restricted column names are absent from the output header/body")

puts
puts "  --- written partner file (#{happy_path}) ---"
happy_raw.each_line { |line| puts "  | #{line.chomp}" }
puts "  --- read-back approved notes ---"
readback.each do |row|
  puts "  | #{row["ticket_id"]} #{row["channel"]} follow_up_at=#{row["follow_up_at"].inspect}"
  row["customer_note"].each_line { |note_line| puts "  |     note> #{note_line.chomp}" }
end

# ---------------------------------------------------------------------------
section("[3/5] 分段输入：9 字节片段喂入，跨块合并后再投影")
# ---------------------------------------------------------------------------
segmented_path = File.join(OUT_DIR, "partner_export_segmented.csv")
File.delete(segmented_path) if File.exist?(segmented_path)

segmented = SegmentedInput.new(File.binread(FIXTURE_PATH), 9)
segmented_report = CSV.publish_restricted(segmented, segmented_path,
                                         columns: APPROVED_COLUMNS)
segmented_readback = CSV.read(segmented_path, headers: true)

check(segmented_report.completed?,
      "segmented pipeline completed across #{segmented.segments} fixed-size segments")
check(segmented.segments > TOTAL_RECORDS,
      "input was genuinely split into many segments (#{segmented.segments})")

segmented_fidelity = APPROVED_COLUMNS.all? do |column|
  TOTAL_RECORDS.times.all? do |index|
    segmented_readback[index][column] == source_table[index][column]
  end
end
check(segmented_fidelity,
      "segmented read-back matches the parsed fixture field-for-field " \
      "(cross-chunk quoted multi-line notes merged before projection)")

# ---------------------------------------------------------------------------
section("[4/5] 内部导出：普通 CSV 路径照常拿到全部原始字段")
# ---------------------------------------------------------------------------
internal_path = File.join(OUT_DIR, "internal_full_export.csv")
internal_table = CSV.read(FIXTURE_PATH, headers: true)
File.open(internal_path, "w:utf-8") { |file| file.write(internal_table.to_csv) }

internal_back = CSV.read(internal_path, headers: true)
check(internal_back.headers == ALL_COLUMNS,
      "internal export keeps all #{ALL_COLUMNS.size} original columns: #{internal_back.headers.inspect}")
internal_fidelity = ALL_COLUMNS.all? do |column|
  TOTAL_RECORDS.times.all? { |index| internal_back[index][column] == source_table[index][column] }
end
check(internal_fidelity, "internal export round-trips every original field, including restricted notes")
check(internal_back[0]["internal_note"].include?("138-0000-1234"),
      "internal export still carries the restricted VIP/phone note")
check(internal_back[1]["internal_note"].include?("后续物理块"),
      "internal export keeps record 2's restricted multi-block note")
puts "  internal export columns: #{internal_back.headers.join(" | ")}"
puts "  internal record 1 internal_note: #{internal_back[0]["internal_note"]}"

# ---------------------------------------------------------------------------
section("[5/5] 目标在第二条记录中止：已发布 / 部分写出 / 尚未消费")
# ---------------------------------------------------------------------------
abort_path = File.join(OUT_DIR, "partner_export_aborted.csv")
File.delete(abort_path) if File.exist?(abort_path)

target = FlakyPartnerTarget.new(abort_path,
                                abort_when_includes: SECOND_RECORD_ID,
                                cut_tail_bytes: 30)
abort_source = File.open(FIXTURE_PATH, "r:UTF-8")
abort_report = CSV.publish_restricted(abort_source, target,
                                     columns: APPROVED_COLUMNS)
abort_source.close
target.close

classification = abort_report.classification(TOTAL_RECORDS)
state_label = {
  CSV::DeliveryState::PUBLISHED => "已发布 published",
  CSV::DeliveryState::PARTIAL   => "部分写出 partial",
  CSV::DeliveryState::PENDING   => "尚未消费 pending",
}
ticket_by_index = source_table.map { |row| row["ticket_id"] }
ledger_rows = TOTAL_RECORDS.times.map do |index|
  state =
    if abort_report.published_indices.include?(index)
      CSV::DeliveryState::PUBLISHED
    elsif abort_report.partial_index == index
      CSV::DeliveryState::PARTIAL
    else
      CSV::DeliveryState::PENDING
    end
  entry = abort_report.entries.find { |entry| entry.index == index }
  detail =
    case state
    when CSV::DeliveryState::PUBLISHED
      "完整编码行已写入并 flush，回读可见"
    when CSV::DeliveryState::PARTIAL
      "目标写入途中中止：#{abort_report.error.class}；" \
      "仅接受前缀 #{target.accepted_bytes} 字节；逻辑记录未完整交付"
    else
      "发布循环已停止，未从解析流取出该记录"
    end
  { index: index, ticket: ticket_by_index[index], state: state,
    label: state_label[state], detail: detail, entry: entry }
end

puts "  逻辑记录交付台账（按完整逻辑记录边界）："
ledger_rows.each do |row|
  puts "  ##{row[:index]} #{row[:ticket]}  -> #{row[:label]}"
  puts "       #{row[:detail]}"
end

check(!abort_report.completed? && abort_report.stopped?,
      "abort run is stopped and not completed")
check(classification[:published] == [0],
      "bucket 已发布/published = [0] (record #{ticket_by_index[0]})")
check(classification[:partial] == [1],
      "bucket 部分写出/partial = [1] (record #{SECOND_RECORD_ID})")
check(classification[:pending] == [2, 3],
      "bucket 尚未消费/pending = [2, 3] (#{THIRD_RECORD_ID}, #{FOURTH_RECORD_ID})")
check(abort_report.partial_entry&.state == CSV::DeliveryState::PARTIAL,
      "the ledger entry for record 2 is marked :partial")
check(abort_report.error.is_a?(FlakyPartnerTarget::DeliveryAborted),
      "report carries the destination abort error: #{abort_report.error.class}")
check(target.calls == 3,
      "target saw exactly 3 writes (approved header + record 1 + record 2); got #{target.calls}")

abort_raw = File.binread(abort_path)
record1_line = CSV.generate_line(APPROVED_COLUMNS.map { |column| source_table[0][column] })
record2_line = CSV.generate_line(APPROVED_COLUMNS.map { |column| source_table[1][column] })
check(abort_raw.include?(record1_line.b),
      "aborted file contains the COMPLETE record 1 line (truly delivered)")
check(abort_raw.include?(target.prefix.b),
      "aborted file contains only the accepted prefix of record 2 " \
      "(#{target.accepted_bytes} bytes)")
check(!abort_raw.include?(record2_line.b),
      "the complete record 2 encoded line is absent (partial is not a finished record)")
check(!abort_raw.include?(THIRD_RECORD_ID.b) && !abort_raw.include?(FOURTH_RECORD_ID.b),
      "records 3 and 4 were never written to the abort file")

abort_readback_error = nil
begin
  CSV.read(abort_path, headers: true)
rescue CSV::MalformedCSVError => error
  abort_readback_error = error
end
check(abort_readback_error.is_a?(CSV::MalformedCSVError),
      "strict read-back of the aborted file fails as expected " \
      "(#{abort_readback_error&.class}: #{abort_readback_error&.message&.slice(0, 60)})")

remaining_source = CSV.read(FIXTURE_PATH, headers: true)[2..]
check(remaining_source.map { |row| row["ticket_id"] } == [THIRD_RECORD_ID, FOURTH_RECORD_ID],
      "records 3 and 4 remain intact in the source IO/fixture and were never consumed")

evidence = {
  scenario: "csv-restricted-outbound-acceptance",
  generated_at: Time.now.utc.iso8601,
  ruby: RUBY_VERSION,
  csv_version: (CSV::VERSION rescue nil),
  fixture: "examples/restricted_outbound/fixtures/support_notes.csv",
  approved_columns: APPROVED_COLUMNS,
  total_logical_records: TOTAL_RECORDS,
  artifacts: {
    happy_export: { path: "examples/restricted_outbound/out/partner_export.csv",
                    sha256: sha256_of(happy_path) },
    segmented_export: { path: "examples/restricted_outbound/out/partner_export_segmented.csv",
                        sha256: sha256_of(segmented_path),
                        segments: segmented.segments, segment_size: 9 },
    internal_full_export: { path: "examples/restricted_outbound/out/internal_full_export.csv",
                            sha256: sha256_of(internal_path) },
    aborted_export: { path: "examples/restricted_outbound/out/partner_export_aborted.csv",
                      sha256: sha256_of(abort_path),
                      accepted_prefix_bytes: target.accepted_bytes },
  },
  happy_report: {
    completed: happy_report.completed?,
    published_indices: happy_report.published_indices,
    output_header: happy_report.output_header,
  },
  segmented_report: {
    completed: segmented_report.completed?,
    published_indices: segmented_report.published_indices,
  },
  abort_report: abort_report.to_h.tap do |snapshot|
    # Total record count is known for the fixture, so expose the explicit
    # pending index range alongside the ledger's next_index.
    snapshot[:classification] = classification
  end,
  ledger: ledger_rows.map do |row|
    { index: row[:index], ticket_id: row[:ticket], state: row[:state], label: row[:label] }
  end,
}
report_json_path = File.join(OUT_DIR, "delivery-report.json")
write_json(report_json_path, evidence)
puts "  delivery ledger written: #{report_json_path}"

# ---------------------------------------------------------------------------
section("结果汇总")
# ---------------------------------------------------------------------------
puts "  checks run: #{@check_count}"
puts "  failures:    #{@failures.size}"
puts "  artifacts in #{OUT_DIR}"
Dir.children(OUT_DIR).sort.each { |name| puts "    - #{name} (#{File.size(File.join(OUT_DIR, name))} bytes)" }

if @failures.empty?
  puts
  puts "ALL ACCEPTANCE CHECKS PASSED: 已发布=record1, 部分写出=record2, 尚未消费=record3/4; " \
       "真实文件回读保真; 内部分发字段完整。"
  exit 0
else
  puts
  puts "ACCEPTANCE DEMO FAILED:"
  @failures.each { |message| puts "  - #{message}" }
  exit 1
end
