#!/usr/bin/env ruby
# frozen_string_literal: true

# Acceptance demo for FB-20261204-WORK-57208
# 「审阅预览的字段与记录双额度」
#
# Runs one small legal CSV through a String, a StringIO, a real File and a
# 7-byte chunked IO, with the same per-field and per-read quotas. Prints the
# real source reads, the records delivered, the stop point, and the state of
# a second preview opened in the same process.
#
# Exits 0 when every check passes, 1 otherwise.

require "fileutils"
require "json"

require_relative "../../lib/csv"

module ReviewPreviewDemo
  TASK_ID = "FB-20261204-WORK-57208"
  FIXTURE_PATH = File.expand_path("fixtures/incoming.csv", __dir__)

  # A chunked, non-seekable IO that counts real gets calls.
  class SegmentedInput
    attr_reader :calls

    def initialize(data, segment_size)
      @data = data.b
      @segment_size = segment_size
      @position = 0
      @calls = 0
    end

    def gets(separator = nil, limit = nil)
      @calls += 1
      return nil if @position >= @data.bytesize

      size = [@segment_size, @data.bytesize - @position].min
      size = [size, limit].min if limit
      chunk = @data.byteslice(@position, size)
      @position += size
      chunk
    end

    def eof?
      @position >= @data.bytesize
    end
  end

  def self.run(out_dir)
    FileUtils.mkdir_p(out_dir)
    data = File.read(FIXTURE_PATH)
    checks = []
    artifacts = {}

    check = lambda do |condition, message|
      checks << [condition, message]
      puts "#{condition ? "  PASS" : "  FAIL"}  #{message}"
    end

    puts "== #{TASK_ID}: field length + total preview reads =="
    puts "Fixture (#{data.bytesize} bytes):"
    data.each_line { |line| puts "    | #{line.chomp}" }

    per_field = 8
    read_quota = 20

    # A. Field quota: the 9-character multi-line value exceeds 8 only after
    # the closing quote is read.
    puts "\n== A. Per-field quota =="
    error = nil
    begin
      CSV.preview(data, max_field_size: per_field)
    rescue CSV::MalformedCSVError => e
      error = e
    end
    check.(error.is_a?(CSV::MalformedCSVError),
           "max_field_size=#{per_field} rejects the 9-character multi-line field")
    check.(error && error.message.include?("9 > 8"),
           "the error reports the real field length: #{error&.message}")

    # B. Read quota for String, StringIO, File, chunked IO.
    puts "\n== B. Same read criterion for every source =="
    expected_rows = [["id", "name"], ["1", "alpha"]]
    sources = []

    sources << ["String", data]
    sources << ["StringIO", StringIO.new(data)]
    path = File.join(out_dir, "incoming.csv")
    FileUtils.cp(FIXTURE_PATH, path)
    file = File.open(path, "r")
    sources << ["File", file]
    segmented = SegmentedInput.new(data, 7)
    sources << ["SegmentedInput(7)", segmented]

    observations = {}
    sources.each do |label, source|
      begin
        result = CSV.preview(source, max_read_bytes: read_quota,
                             max_field_size: per_field)
        observations[label] = result.to_h
        puts "  #{label}: completed bytes=#{result.read_bytes} rows=#{result.to_a.inspect}"
      rescue CSV::PreviewLimitError => e
        result = e.result
        observations[label] = result.to_h
        puts "  #{label}: STOP at #{result.read_bytes} bytes " \
              "(reads=#{result.read_count}, attempts=#{result.read_attempts}) " \
              "rows=#{result.to_a.inspect}"
      end
    end
    file.close

    observations.each do |label, observation|
      check.(observation[:rows] == expected_rows,
             "#{label}: delivered exactly the first two logical records")
      check.(observation[:read_bytes] == read_quota,
             "#{label}: stopped at the configured #{read_quota}-byte quota")
      check.(observation[:complete] == false,
             "#{label}: did not claim to reach the end of the source")
      check.(observation[:error] && !observation[:row_count].zero?,
             "#{label}: a quota stop still reports the delivered records")
    end
    check.(segmented.calls == observations["SegmentedInput(7)"][:read_attempts],
           "segmented IO really made #{segmented.calls} gets calls for the same 20 bytes " \
           "(the String and File needed #{observations["String"][:read_count]} each)")

    # C. Budget between rows, exactly.
    puts "\n== C. Gap between two quotas =="
    full_bytes = data.bytesize
    begin
      result = CSV.preview(data, max_read_bytes: full_bytes)
      check.(result.complete? && result.to_a == [
               ["id", "name"], ["1", "alpha"],
               ["2", "two\nlines"], ["3", "gamma"],
             ],
             "exactly #{full_bytes} bytes completes all four records")
    rescue CSV::PreviewLimitError
      check.(false, "exactly #{full_bytes} bytes should fit the whole fixture")
    end

    # D. A second preview in the same process is independent.
    puts "\n== D. Another preview in the same process =="
    begin
      CSV.preview(data, max_read_bytes: read_quota)
    rescue CSV::PreviewLimitError => first
      check.(first.result.read_bytes == read_quota,
             "first preview consumed its own #{read_quota}-byte quota")
    end
    begin
      CSV.preview(data, max_read_bytes: read_quota)
    rescue CSV::PreviewLimitError => second
      check.(second.result.read_bytes == read_quota,
             "second preview started again at #{read_quota} bytes, not at the first preview's end")
      check.(second.result.to_a == expected_rows,
             "second preview delivered its own first two records")
    end
    second_full = CSV.preview(StringIO.new(data), max_read_bytes: full_bytes)
    check.(second_full.complete?,
           "a later, differently-budgeted preview can still read the whole fixture")

    # E. Ordinary CSV.new path raises the low-level error.
    puts "\n== E. Ordinary CSV.new path =="
    csv = CSV.new(StringIO.new(data), max_read_bytes: read_quota, row_sep: "\n",
                  max_field_size: 100)
    check.(csv.shift == ["id", "name"], "first shift succeeds")
    check.(csv.shift == ["1", "alpha"], "second shift succeeds")
    begin
      csv.shift
      check.(false, "third shift should exceed the quota")
    rescue CSV::ReadLimitError => e
      check.(e.bytes_read == read_quota,
             "ordinary path raises CSV::ReadLimitError at #{e.bytes_read} bytes")
    end

    artifacts[:observations] = observations
    artifacts[:field_error] = error&.message
    artifact_path = File.join(out_dir, "preview-observations.json")
    File.write(artifact_path, JSON.pretty_generate(artifacts))

    failed = checks.count { |ok, _| !ok }
    puts "\n#{checks.size - failed}/#{checks.size} checks passed"
    puts "  observations: #{artifact_path}"
    if failed.zero?
      puts "ALL ACCEPTANCE CHECKS PASSED"
      0
    else
      puts "ACCEPTANCE FAILED: #{failed} check(s)"
      1
    end
  rescue => error
    puts "\nACCEPTANCE FAILED: #{error.class}: #{error.message}"
    puts error.backtrace.first(15)
    1
  end
end

if __FILE__ == $PROGRAM_NAME
  out_dir = ENV["ACCEPTANCE_OUT_DIR"] ||
            File.expand_path("../../tmp/review-preview-57208", __dir__)
  exit(ReviewPreviewDemo.run(out_dir))
end
