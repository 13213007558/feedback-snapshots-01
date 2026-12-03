#!/usr/bin/env ruby
# frozen_string_literal: true

# CSV 导入位置可复跑诊断（任务 FB-20261204-WORK-57206 / UID 57206）
#
# 目的：导入失败时工单只有一个 CSV 行号，无法判断该位置是注释行、跨行值
# 的中间物理行，还是未完成的记录。本脚本沿仓库现有 CSV 解析
# （lib/csv/parser.rb）与输入记录分隔符处理（row_sep: :auto 采样、
# lib/csv/input_record_separator.rb）做一次可复跑诊断，把三类坐标对齐：
#
#   1. 业务记录：CSV 实际 yield 给调用方的记录（只记录序号/字段数）；
#   2. 真实物理行：来件字节流按换行切出的物理行号与字节区间；
#   3. 最后可确认位置：最后一条完整交给调用方的记录结束边界（字节偏移）。
#
# 同一份短来件分别从“可定位文件”（普通文件，可 seek/rewind）和
# “顺序流”（IO.pipe，不可重读）读取；各跑正常路径与第二条记录中的
# 普通读取中断路径。所有日志/报告只含序号、行号、偏移、计数与错误类别，
# 不包含任何字段内容。
#
# 复跑：
#   sh diagnostics/run.sh
#   或：/opt/homebrew/opt/ruby@3.3/bin/ruby -Ilib diagnostics/csv_position_diagnostic.rb
#   或：ruby -Ilib diagnostics/csv_position_diagnostic.rb
#
# 可选：
#   --input PATH            用真实来件文件替换内置短来件（仍跑同一矩阵）
#   --fault-offset N        手动指定读取中断的字节偏移
#   --window N              读取边界窗口（默认 24；0 表示不切窗，观察自然预读）
#   --out DIR               报告目录（默认 diagnostics/reports）
#   --help

require "json"
require "digest"
require "fileutils"
require "time"

REPO_ROOT = File.expand_path("..", __dir__)
unless $LOADED_FEATURES.any? { |feature| feature.end_with?("lib/csv.rb") }
  $LOAD_PATH.unshift(File.join(REPO_ROOT, "lib"))
end
require "csv"

module CsvPositionDiagnostic
  UID = "57206"
  VERSION = "1.0.0"
  SKIP_LINES_PATTERN = /\A#/
  DEFAULT_WINDOW = 24

  # 同一份短来件（9 个物理行；含 2 行顶部注释、1 行记录间注释、
  # 2 条跨两个物理行的引号值、1 个表头、3 条业务记录）。
  # 内容均为合成数据；脚本输出不会回显其中任何字段。
  CANONICAL_PAYLOAD = <<~CSV
    # csv-position-diagnostic uid=57206
    # comment lines are physical lines, never business records
    id,slot,memo
    B-0001,1,"record-one-open
    record-one-continued"
    # comment between records
    B-0002,2,"record-two-open
    record-two-continued"
    B-0003,3,record-three
  CSV

  CONTENT_TOKENS_FOR_REDACTION_AUDIT = %w[
    B-0001 B-0002 B-0003
    record-one-open record-one-continued
    record-two-open record-two-continued record-three
    comment-lines-are-physical
  ].freeze

  # 受控的“普通读取中断”：发生在读取边界，属于 IOError 家族，
  # 与 CSV 语法错误（CSV::MalformedCSVError）严格区分。
  class ReadInterrupted < IOError
    attr_reader :offset, :call_seq
    def initialize(offset, call_seq)
      super("ordinary read interruption at source byte offset #{offset} " \
            "(read call ##{call_seq}); no field content is logged")
      @offset = offset
      @call_seq = call_seq
    end
  end

  class LineLog
    attr_reader :lines
    def initialize
      @lines = []
    end

    def log(message)
      line = "#{Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ")} #{message}"
      @lines << line
      puts line
    end
  end

  # 独立于 CSV 解析的物理行/记录分组地图（仅做引号奇偶状态标注，
  # 用于把读取偏移映射回物理行；其分组结果会与真实解析交付结果交叉核对）。
  def self.analyze_payload(payload)
    lines = []
    offset = 0
    in_quote = false
    header_assigned = false

    payload.each_line do |raw_line|
      start_offset = offset
      byte_len = raw_line.bytesize
      end_exclusive = offset + byte_len
      quote_state_before = in_quote
      quote_count = raw_line.count('"')
      in_quote = in_quote ^ quote_count.odd?
      quote_state_after = in_quote

      body = raw_line.sub(/\r\n\z/, "").sub(/\n\z/, "").sub(/\r\z/, "")
      if SKIP_LINES_PATTERN.match?(body)
        role = "comment"
      elsif !header_assigned
        role = "header"
        header_assigned = true
      elsif quote_state_before
        role = "cross_line_continuation"
      elsif quote_state_after
        role = "cross_line_open"
      else
        role = "single_line_record"
      end

      lines << {
        no: lines.size + 1,
        start_offset: start_offset,
        end_offset_exclusive: end_exclusive,
        bytesize: byte_len,
        quote_state_before: quote_state_before,
        quote_state_after: quote_state_after,
        role: role
      }
      offset = end_exclusive
    end

    groups = []
    data_ordinal = 0
    lines.each do |line|
      case line[:role]
      when "comment"
        groups << { kind: "comment", ordinal: nil, line_nos: [line[:no]],
                    start_offset: line[:start_offset],
                    end_offset_exclusive: line[:end_offset_exclusive] }
      when "header"
        groups << { kind: "header", ordinal: nil, line_nos: [line[:no]],
                    start_offset: line[:start_offset],
                    end_offset_exclusive: line[:end_offset_exclusive] }
      when "cross_line_continuation"
        if groups.last && groups.last[:kind] == "data_record"
          group = groups.last
          group[:line_nos] << line[:no]
          group[:end_offset_exclusive] = line[:end_offset_exclusive]
        else
          data_ordinal += 1
          groups << { kind: "data_record", ordinal: data_ordinal,
                      line_nos: [line[:no]], start_offset: line[:start_offset],
                      end_offset_exclusive: line[:end_offset_exclusive] }
        end
      else
        data_ordinal += 1
        groups << { kind: "data_record", ordinal: data_ordinal,
                    line_nos: [line[:no]], start_offset: line[:start_offset],
                    end_offset_exclusive: line[:end_offset_exclusive] }
      end
    end

    data_groups = groups.select { |group| group[:kind] == "data_record" }
    second_record = data_groups[1]
    if second_record && second_record[:line_nos].size > 1
      fault_line_no = second_record[:line_nos].last
    elsif second_record
      fault_line_no = second_record[:line_nos].first
    else
      fault_line_no = lines.size
    end
    fault_offset = lines[fault_line_no - 1][:start_offset]

    {
      lines: lines,
      groups: groups,
      data_groups: data_groups,
      payload_bytes: payload.bytesize,
      payload_sha256: Digest::SHA256.hexdigest(payload),
      fault_offset: fault_offset,
      fault_line_no: fault_line_no,
      boundary_after_first_record: data_groups[0] ? data_groups[0][:end_offset_exclusive] : 0
    }
  end

  # 读取边界追踪器：包装真实 IO（普通 File 或 pipe reader），
  # 记录每次 gets/read 的请求、返回字节数与累计偏移；可按偏移注入
  # 一次普通读取中断。窗口切分仅用于让短来件的分块读取/预读行为
  # 在读取边界上可观测、可复现；CSV 解析选项与库代码均不改变。
  class TracedReader
    attr_reader :calls, :delivered_offset, :source_bytes, :label, :transport, :seekable

    def initialize(io, window:, fault_at: nil, label: "reader")
      @io = io
      @window = window && window > 0 ? window : nil
      @fault_at = fault_at
      @label = label
      @calls = []
      @delivered_offset = 0
      @source_bytes = 0
      @fault_fired = false
      underlying_path = io.respond_to?(:path) ? io.path : nil
      @transport = underlying_path && File.file?(underlying_path) ? "locatable_file" : "sequential_stream"
      @seekable = @transport == "locatable_file"
    end

    def path
      @io.respond_to?(:path) ? @io.path : nil
    end

    def eof?
      @io.eof?
    end
    alias eof eof?

    def pos
      @io.pos
    end

    def tell
      pos
    end

    def seek(*args)
      @io.seek(*args)
    end

    def rewind
      @io.rewind
      @delivered_offset = 0
      @source_bytes = 0
      @fault_fired = false
    end

    def close
      @io.close
    end

    # 故障后把顺序流中尚未读取的残留字节全部取出，用于实证残留片段
    # 是否还能作为安全恢复点。
    def drain_remaining
      @io.read
    end

    def seek_probe
      seek(0)
      "seek_ok"
    rescue StandardError => e
      "#{e.class}: #{e.message}"
    end

    def gets(sep = nil, limit = nil)
      trace_call(:gets, sep, limit) { |cap| @io.gets(sep, cap) }
    end

    def read(length = nil)
      trace_call(:read, nil, length) do |cap|
        if length
          @io.read(cap || length)
        else
          @io.read
        end
      end
    end

    def respond_to_missing?(name, include_private = false)
      @io.respond_to?(name, include_private) || super
    end

    def method_missing(name, *args, &block)
      @io.public_send(name, *args, &block)
    end

    private

    def sep_code(sep)
      return nil if sep.nil?
      return "LF" if sep == "\n"
      return "CRLF" if sep == "\r\n"
      sep.inspect
    end

    def safe_underlying_pos
      @io.pos
    rescue StandardError
      nil
    end

    def compute_cap(requested_limit)
      cap = requested_limit
      cap = @window if @window && (cap.nil? || cap > @window)
      if @fault_at && !@fault_fired
        remaining = @fault_at - @delivered_offset
        if remaining <= 0
          cap = 0
        elsif cap.nil? || cap > remaining
          cap = remaining
        end
      end
      cap
    end

    def trace_call(op, sep, requested_limit)
      seq = @calls.size + 1

      if @fault_at && @delivered_offset >= @fault_at && !@fault_fired
        @fault_fired = true
        @calls << {
          seq: seq, op: op.to_s, sep: sep_code(sep), limit_requested: requested_limit,
          returned_bytes: 0, raised: "ReadInterrupted",
          delivered_offset_after: @delivered_offset,
          underlying_pos: safe_underlying_pos
        }
        raise ReadInterrupted.new(@fault_at, seq)
      end

      cap = compute_cap(requested_limit)
      result = yield cap

      if result.nil?
        @calls << {
          seq: seq, op: op.to_s, sep: sep_code(sep), limit_requested: requested_limit,
          returned_bytes: nil, raised: nil,
          delivered_offset_after: @delivered_offset,
          underlying_pos: safe_underlying_pos
        }
        return result
      end

      chunk = result
      trimmed = false
      if @fault_at && @delivered_offset + chunk.bytesize > @fault_at
        chunk = chunk.byteslice(0, @fault_at - @delivered_offset)
        trimmed = true
      end
      returned_bytes = chunk.bytesize
      @delivered_offset += returned_bytes
      @source_bytes += returned_bytes

      @calls << {
        seq: seq, op: op.to_s, sep: sep_code(sep), limit_requested: requested_limit,
        cap_applied: cap, returned_bytes: returned_bytes, raised: nil,
        trimmed_to_fault_boundary: trimmed,
        delivered_offset_after: @delivered_offset,
        underlying_pos: safe_underlying_pos
      }
      chunk
    end
  end

  def self.error_info(error)
    info = {
      class: error.class.name.split("::").last,
      line_number: error.respond_to?(:line_number) ? error.line_number : nil,
      code: error_code(error)
    }
    # 仅允许本诊断自己的、不含字段内容的错误消息进入报告；
    # CSV 语法错误只保留稳定错误码与行号。
    info[:message] = error.message if error.is_a?(ReadInterrupted)
    info
  end

  def self.error_code(error)
    return "read_interrupted" if error.is_a?(ReadInterrupted)
    message = error.message.to_s
    case message
    when /Unclosed quoted field/ then "unclosed_quoted_field"
    when /Illegal quoting/ then "illegal_quoting"
    when /Any value after quoted field/ then "trailing_content_after_quoted_field"
    when /Unquoted fields do not allow new line/ then "unquoted_field_newline"
    when /New line must be/ then "row_separator_mismatch"
    when /Field size exceeded/ then "field_size_exceeded"
    else "other_error"
    end
  end

  class Runner
    def initialize(payload, map, source_file_path, out_dir, log, canonical:, fault_offset_override: nil, window: DEFAULT_WINDOW)
      @payload = payload
      @map = map
      @source_file_path = source_file_path
      @out_dir = out_dir
      @work_dir = File.join(out_dir, "last-run")
      @log = log
      @canonical = canonical
      @fault_offset = fault_offset_override || map[:fault_offset]
      @window = window
      @checks = []
      FileUtils.mkdir_p(@work_dir)
    end

    def run
      @log.log("DIAG start uid=#{UID} version=#{VERSION} ruby=#{RUBY_VERSION} csv=#{CSV::VERSION}")
      @log.log("DIAG csv_library_path=#{csv_feature_path}")
      @log.log("PAYLOAD sha256=#{@map[:payload_sha256]} bytes=#{@map[:payload_bytes]} physical_lines=#{@map[:lines].size} data_records=#{@map[:data_groups].size}")
      @log.log("MAP fault_offset=#{@fault_offset} (physical line L#{@map[:fault_line_no]}, role=#{@map[:lines][@map[:fault_line_no] - 1][:role]}) boundary_after_record_1=#{@map[:boundary_after_first_record]} window=#{@window.inspect}")

      matrix = {}
      matrix["file-normal"] = run_case("locatable_file", :normal)
      matrix["stream-normal"] = run_case("sequential_stream", :normal)
      matrix["file-interrupted"] = run_case("locatable_file", :interrupted)
      matrix["stream-interrupted"] = run_case("sequential_stream", :interrupted)

      controls = run_controls

      correlation = build_correlation(matrix["file-normal"])
      credential_gate = CsvPositionDiagnostic.credential_gate
      findings = build_findings(matrix, controls, credential_gate)

      report = {
        meta: {
          question_id: "FB-20261204-WORK-57206",
          uid: UID,
          diagnostic_version: VERSION,
          generated_at_utc: Time.now.utc.iso8601,
          ruby_version: RUBY_VERSION,
          csv_version: CSV::VERSION,
          csv_library_path: csv_feature_path,
          cwd: Dir.pwd,
          canonical_payload: @canonical
        },
        payload: {
          sha256: @map[:payload_sha256],
          bytes: @map[:payload_bytes],
          physical_line_count: @map[:lines].size,
          source_file: @source_file_path,
          skip_lines: "/\\A#/ (comments are physical lines skipped by the existing skip_lines mechanism)",
          csv_options: { headers: true, row_sep: :auto, skip_lines: "/\\A#/" }
        },
        physical_map: { lines: @map[:lines], groups: @map[:groups] },
        matrix: matrix,
        record_correlation: correlation,
        controls: controls,
        credential_gate: credential_gate,
        findings: findings,
        self_checks: @checks
      }

      run_self_checks(report)
      report[:self_check_passed] = @checks.all? { |check| check[:ok] }
      report
    end

    private

    def csv_feature_path
      $LOADED_FEATURES.grep(/lib\/csv\.rb\z/).first || "lib/csv.rb"
    end

    def check(name, ok, detail = "")
      @checks << { name: name, ok: !!ok, detail: detail.to_s }
      @log.log("SELF-CHECK #{ok ? "PASS" : "FAIL"} #{name}#{detail.empty? ? "" : " — #{detail}"}")
    end

    def setup_source(transport)
      if transport == "locatable_file"
        io = File.open(@source_file_path, "rb")
        [io, -> { io.close unless io.closed? }]
      else
        reader, writer = IO.pipe
        reader.binmode
        writer.binmode
        writer.write(@payload)
        writer.close
        [reader, -> { reader.close unless reader.closed? }]
      end
    end

    def safe_csv_lineno(csv)
      csv.lineno
    rescue StandardError
      nil
    end

    def safe_row_sep(csv)
      csv.row_sep
    rescue StandardError
      nil
    end

    def run_case(transport, mode)
      label = "#{transport}-#{mode}"
      @log.log("CASE START #{label}")
      io, cleanup = setup_source(transport)
      fault_at = mode == :interrupted ? @fault_offset : nil
      tracer = TracedReader.new(io, window: @window, fault_at: fault_at, label: label)
      csv = CSV.new(tracer, headers: true, skip_lines: SKIP_LINES_PATTERN, row_sep: :auto)

      delivered = []
      outcome = { status: "completed" }
      begin
        csv.each do |row|
          record = {
            ordinal: delivered.size + 1,
            csv_lineno: csv.lineno,
            field_count: row.size,
            tracer_delivered_offset: tracer.delivered_offset,
            read_calls_so_far: tracer.calls.size
          }
          delivered << record
          @log.log("  DELIVER business_record=##{record[:ordinal]} csv_lineno=#{record[:csv_lineno]} " \
                   "field_count=#{record[:field_count]} read_offset=#{record[:tracer_delivered_offset]} " \
                   "read_calls=#{record[:read_calls_so_far]}")
        end
        @log.log("  PARSE COMPLETED csv_lineno=#{csv.lineno} detected_row_sep=#{safe_row_sep(csv).inspect}")
      rescue StandardError => error
        info = CsvPositionDiagnostic.error_info(error)
        outcome = { status: "stopped_by_error", error: info }
        @log.log("  STOP #{info[:class]} code=#{info[:code]} csv_error_line=#{info[:line_number].inspect} " \
                 "csv_lineno_at_catch=#{safe_csv_lineno(csv).inspect} " \
                 "fault_offset=#{error.respond_to?(:offset) ? error.offset : nil}")
      end

      recovery = analyze_recovery(transport, mode, tracer, delivered)

      result = {
        transport: transport,
        mode: mode.to_s,
        delivered_records: delivered,
        delivered_record_count: delivered.size,
        csv_lineno_final: safe_csv_lineno(csv),
        detected_row_separator: safe_row_sep(csv),
        read_window_bytes: @window,
        read_call_count: tracer.calls.size,
        read_trace: tracer.calls,
        delivered_offset_total: tracer.delivered_offset,
        transport_facts: { kind: tracer.transport, seekable: tracer.seekable, path: tracer.path },
        outcome: outcome,
        recovery: recovery
      }
      cleanup.call
      @log.log("CASE END #{label} delivered=#{delivered.size} calls=#{tracer.calls.size} " \
               "recovery=#{recovery[:verdict]}")
      result
    end

    def analyze_recovery(transport, mode, tracer, delivered)
      last_ordinal = delivered.empty? ? 0 : delivered.last[:ordinal]
      last_boundary =
        if last_ordinal.positive?
          @map[:data_groups][last_ordinal - 1][:end_offset_exclusive]
        else
          0
        end

      correlation = {
        last_delivered_business_record: last_ordinal.zero? ? nil : last_ordinal,
        last_confirmed_boundary_offset: last_boundary,
        boundary_meaning: "byte offset immediately after the row separator of the last record handed to the caller"
      }

      if mode == :normal
        return correlation.merge(verdict: "complete",
                                 recoverable_from_this_transport: true,
                                 note: "all business records were delivered; no recovery action needed")
      end

      stop_line = @map[:lines][@map[:fault_line_no] - 1]
      stop_evidence = {
        interruption_offset: @fault_offset,
        physical_line_no: @map[:fault_line_no],
        physical_line_role: stop_line[:role],
        physical_line_range: [stop_line[:start_offset], stop_line[:end_offset_exclusive]],
        belongs_to_business_record: 2,
        explanation: "the interruption is raised on the read that fetches this physical line; " \
                     "it is inside the quoted cross-line value of business record #2, not a comment " \
                     "and not a record boundary"
      }

      if transport == "locatable_file"
        resume = verify_file_resume(last_boundary)
        correlation.merge(
          verdict: resume[:ok] ? "recoverable_from_file" : "resume_verification_failed",
          recoverable_from_this_transport: true,
          stop_evidence: stop_evidence,
          recovery_strategy: "open the same locatable file, seek to the last confirmed boundary " \
                             "offset, and parse with a fresh CSV parser",
          resume_verification: resume,
          restart_offset: last_boundary
        )
      else
        seek_probe = tracer.seek_probe
        fragment = tracer.drain_remaining
        fragment_parse = try_parse_fragment(fragment)
        correlation.merge(
          verdict: "not_recoverable_from_sequential_stream_alone",
          recoverable_from_this_transport: false,
          stop_evidence: stop_evidence,
          stream_seek_probe: seek_probe,
          salvage_fragment: {
            remaining_bytes: fragment.bytesize,
            byte_range: [@fault_offset, @payload.bytesize],
            standalone_parse: fragment_parse
          },
          recovery_strategy: "the pipe has no re-read position; bytes already pulled into the failed " \
                             "parser are not exposed as a restart point and the unread tail is a " \
                             "mid-record fragment. Re-acquire the locatable original artifact (file or " \
                             "ticket attachment) and restart a fresh parser at offset #{last_boundary}",
          restart_offset_from_original_artifact: last_boundary
        )
      end
    end

    def verify_file_resume(boundary)
      io = File.open(@source_file_path, "rb")
      tracer = TracedReader.new(io, window: @window, label: "file-resume")
      tracer.seek(boundary)
      field_counts = []
      CSV.new(tracer, headers: false, skip_lines: SKIP_LINES_PATTERN).each do |row|
        field_counts << row.size
      end
      expected = @map[:data_groups].size - 1
      {
        seek_offset: boundary,
        parser_headers: false,
        records_recovered: field_counts.size,
        field_counts: field_counts,
        read_calls: tracer.calls.size,
        ok: field_counts.size == expected
      }
    rescue StandardError => error
      { ok: false, error: CsvPositionDiagnostic.error_info(error) }
    ensure
      io&.close
    end

    def try_parse_fragment(fragment)
      records = 0
      CSV.parse(fragment, headers: false) { |_row| records += 1 }
      { status: "parsed", records: records }
    rescue StandardError => error
      { status: "csv_error", error: CsvPositionDiagnostic.error_info(error) }
    end

    def run_controls
      controls = {}

      # 对照 A：在同一偏移处干净 EOF（来件被截断），复现工单上的 CSV 行号。
      trunc_path = File.join(@work_dir, "truncated-at-fault-offset.bin")
      File.binwrite(trunc_path, @payload.byteslice(0, @fault_offset))
      delivered_before = 0
      begin
        CSV.foreach(trunc_path, headers: true, skip_lines: SKIP_LINES_PATTERN) do |_row|
          delivered_before += 1
        end
        controls[:eof_truncation_ticket_number] = { status: "completed", delivered_records: delivered_before }
      rescue StandardError => error
        controls[:eof_truncation_ticket_number] = {
          status: "csv_error",
          truncated_bytes: @fault_offset,
          delivered_records_before_error: delivered_before,
          error: CsvPositionDiagnostic.error_info(error),
          note: "CSV reports its synthetic parser line counter; compare with physical stop L#{@map[:fault_line_no]}"
        }
        @log.log("CONTROL eof-truncation code=#{CsvPositionDiagnostic.error_code(error)} " \
                 "csv_line_number=#{error.respond_to?(:line_number) ? error.line_number : nil} " \
                 "physical_stop_line=L#{@map[:fault_line_no]}")
      end

      # 对照 B：自然（不切窗）读取下的分隔符预读/样本重放观察。
      controls[:natural_preread_file] = natural_preread_observation("locatable_file")
      controls[:natural_preread_stream] = natural_preread_observation("sequential_stream")

      # 对照 C：顺序流故障后残留片段的独立可解析性（在 recovery 中已做，
      # 这里汇总引用）。
      controls[:credential_gate] = CsvPositionDiagnostic.credential_gate
      controls
    end

    def natural_preread_observation(transport)
      io, cleanup = setup_source(transport)
      tracer = TracedReader.new(io, window: nil, label: "natural-#{transport}")
      records = 0
      csv = CSV.new(tracer, headers: true, skip_lines: SKIP_LINES_PATTERN, row_sep: :auto)
      begin
        csv.each { |_row| records += 1 }
        status = "completed"
      rescue StandardError => error
        status = "error:#{CsvPositionDiagnostic.error_code(error)}"
      end
      observation = {
        transport: transport,
        read_call_count: tracer.calls.size,
        bytes_returned_total: tracer.delivered_offset,
        first_call: tracer.calls.first,
        records_delivered: records,
        parse_status: status,
        note: "with row_sep: :auto the separator probe issues gets(nil, chunk); a short artifact " \
              "is typically read whole and replayed from @samples, so the IO position is not the parse position"
      }
      cleanup.call
      observation
    end

    def build_correlation(file_normal)
      file_normal[:delivered_records].each_with_index.map do |record, index|
        group = @map[:data_groups][index]
        {
          business_record_ordinal: record[:ordinal],
          csv_lineno_at_yield: record[:csv_lineno],
          field_count: record[:field_count],
          physical_lines: group ? group[:line_nos] : nil,
          byte_range: group ? [group[:start_offset], group[:end_offset_exclusive]] : nil,
          reader_offset_at_yield: record[:tracer_delivered_offset],
          read_calls_at_yield: record[:read_calls_so_far],
          note: "reader offset at yield may include separator/scanner read-ahead beyond the record boundary"
        }
      end
    end

    def build_findings(matrix, controls, gate)
      f_file_fault = matrix["file-interrupted"]
      f_stream_fault = matrix["stream-interrupted"]
      eof_control = controls[:eof_truncation_ticket_number]
      resume = f_file_fault[:recovery][:resume_verification]
      salvage = f_stream_fault[:recovery][:salvage_fragment]

      findings = []
      findings << "同一份短来件共 #{@map[:lines].size} 个真实物理行、#{@map[:data_groups].size} 条业务记录；" \
                  "注释物理行（#{@map[:lines].select { |line| line[:role] == "comment" }.map { |line| "L#{line[:no]}" }.join(",")}）" \
                  "不计入业务记录；两条跨行引号值各跨 2 个物理行。"
      findings << "正常路径：可定位文件与顺序流都完整交付 #{matrix["file-normal"][:delivered_record_count]} 条记录，" \
                  "最终 csv.lineno=#{matrix["file-normal"][:csv_lineno_final]}；该计数器按“表头/每条记录/被跳过的行内注释”累加，" \
                  "不等于真实物理行号 #{@map[:lines].size}。"
      findings << "失败路径：第二条业务记录的续行（物理 L#{@map[:fault_line_no]}，偏移 #{@fault_offset}）读取时注入普通读取中断；" \
                  "两种传输下调用方都只拿到第 1 条业务记录（#{f_file_fault[:delivered_record_count]} 条），" \
                  "中断捕获时 csv.lineno=#{f_file_fault[:csv_lineno_final]}。该停点是跨行值内部，既不是注释行，也不是记录边界。"
      findings << "工单上的单个 CSV 行号具有歧义：干净 EOF 对照中库抛出 MalformedCSVError " \
                  "line_number=#{eof_control.dig(:error, :line_number)}（#{eof_control.dig(:error, :code)}），" \
                  "而真实物理停点在 L#{@map[:fault_line_no]} 附近；现有 lineno/错误行号不能直接给出安全恢复字节。"
      findings << "最后可确认位置 = 第 1 条已交付记录结束边界 offset #{@map[:boundary_after_first_record]}（L#{@map[:data_groups][0][:line_nos].last} 之后）。"
      findings << "可定位文件可在该偏移 seek 后用全新 CSV 解析器恢复后续记录：实测恢复 #{resume[:records_recovered]} 条，" \
                  "字段数序列 #{resume[:field_counts].inspect}；文件侧恢复判定=#{f_file_fault[:recovery][:verdict]}。"
      findings << "顺序流（IO.pipe）不可 seek/rewind（探测结果 #{f_stream_fault[:recovery][:stream_seek_probe]}）；" \
                  "故障后管道残留 #{salvage[:remaining_bytes]} 字节（偏移 #{salvage[:byte_range].first}..#{salvage[:byte_range].last}）" \
                  "为跨行记录残片，独立解析结果=#{salvage[:standalone_parse].dig(:error, :code) || salvage[:standalone_parse][:status]} " \
                  "line=#{salvage[:standalone_parse].dig(:error, :line_number).inspect}，不能作为重启点；" \
                  "同一顺序流内恢复判定=#{f_stream_fault[:recovery][:verdict]}，必须回到可定位原始来件从 offset #{@map[:boundary_after_first_record]} 重放。"
      nat_f = controls[:natural_preread_file]
      nat_s = controls[:natural_preread_stream]
      findings << "输入分隔符处理实证：row_sep=:auto 准备阶段的采样读取在自然窗口下分别用 " \
                  "#{nat_f[:read_call_count]} 次（文件，#{nat_f[:bytes_returned_total]}B）和 " \
                  "#{nat_s[:read_call_count]} 次（顺序流，#{nat_s[:bytes_returned_total]}B）读完全部短来件并由 @samples 重放；" \
                  "因此业务记录序号、csv.lineno、物理行号、读取偏移是四个不同坐标，诊断以实际读取追踪+交付结果交叉定位。"
      if gate[:status] == "missing_credentials"
        findings << "凭据：本地文件/顺序流四场景全部离线完成，不需要凭据；可选的受保护来件分支状态=missing_credentials" \
                    "（缺少 #{gate[:checked_env].join(" / ")}），未发起任何网络请求；配置 CSV_DIAG_BEARER_TOKEN 与 CSV_DIAG_SOURCE_URL 后可对同一矩阵复跑。"
      else
        findings << "凭据：受保护来件分支状态=#{gate[:status]}（#{gate[:credential_source]}）。"
      end
      findings
    end

    def run_self_checks(report)
      matrix = report[:matrix]
      map = @map

      check("canonical payload has 9 physical lines", !@canonical || map[:lines].size == 9,
            "actual=#{map[:lines].size}")
      check("canonical payload has 3 business records", !@canonical || map[:data_groups].size == 3,
            "actual=#{map[:data_groups].size}")

      fn = matrix["file-normal"]
      sn = matrix["stream-normal"]
      check("normal file delivers all records", fn[:delivered_record_count] == map[:data_groups].size,
            "delivered=#{fn[:delivered_record_count]}")
      check("normal stream delivers all records", sn[:delivered_record_count] == map[:data_groups].size,
            "delivered=#{sn[:delivered_record_count]}")
      check("normal transports agree on record field counts",
            fn[:delivered_records].map { |r| r[:field_count] } ==
              sn[:delivered_records].map { |r| r[:field_count] })
      check("normal csv.lineno matches pinned counter", !@canonical || fn[:csv_lineno_final] == 5,
            "file=#{fn[:csv_lineno_final]} stream=#{sn[:csv_lineno_final]}")

      ff = matrix["file-interrupted"]
      sf = matrix["stream-interrupted"]
      check("file failure is a read interruption",
            ff[:outcome][:error]&.dig(:code) == "read_interrupted" &&
              ff[:outcome][:error][:class] == "ReadInterrupted",
            ff[:outcome].inspect)
      check("stream failure is a read interruption",
            sf[:outcome][:error]&.dig(:code) == "read_interrupted", sf[:outcome].inspect)
      check("fault offset maps to physical L#{map[:fault_line_no]} continuation",
            ff[:read_trace].last(2).any? { |call| call[:raised] == "ReadInterrupted" && call[:delivered_offset_after] == @fault_offset } &&
              map[:lines][map[:fault_line_no] - 1][:role] == "cross_line_continuation")
      check("only record #1 was handed to caller in file failure",
            ff[:delivered_record_count] == 1 && ff[:delivered_records].first&.dig(:ordinal) == 1)
      check("only record #1 was handed to caller in stream failure",
            sf[:delivered_record_count] == 1 && sf[:delivered_records].first&.dig(:ordinal) == 1)
      check("fault-time csv.lineno is the synthetic counter (3)",
            !@canonical || ff[:csv_lineno_final] == 3 && sf[:csv_lineno_final] == 3,
            "file=#{ff[:csv_lineno_final]} stream=#{sf[:csv_lineno_final]}")

      resume = ff[:recovery][:resume_verification]
      check("file seek-to-boundary resume recovers records #2 and #3",
            resume[:ok] && resume[:records_recovered] == map[:data_groups].size - 1 &&
              (!@canonical || resume[:field_counts] == [3, 3]),
            resume.inspect)
      check("stream cannot resume inside the same pipe",
            sf[:recovery][:recoverable_from_this_transport] == false &&
              sf[:recovery][:salvage_fragment][:standalone_parse].dig(:error, :code) == "illegal_quoting",
            sf[:recovery][:salvage_fragment].inspect)

      eof = report[:controls][:eof_truncation_ticket_number]
      check("EOF control reproduces misleading CSV line number 4",
            !@canonical || eof[:error]&.dig(:code) == "unclosed_quoted_field" &&
              eof[:error]&.dig(:line_number) == 4, eof.inspect)

      nf = report[:controls][:natural_preread_file]
      check("natural file probe reads the whole short artifact in one call",
            nf[:read_call_count] == 1 && nf[:bytes_returned_total] == map[:payload_bytes],
            "calls=#{nf[:read_call_count]} bytes=#{nf[:bytes_returned_total]}")

      gate = report[:credential_gate]
      check("credential gate reports an explicit status",
            %w[missing_credentials credentials_present].include?(gate[:status]), gate[:status])

      rendered = @log.lines.join("\n") + "\n" + JSON.pretty_generate(report)
      leaked = CsvPositionDiagnostic::CONTENT_TOKENS_FOR_REDACTION_AUDIT.any? { |token| rendered.include?(token) }
      check("report and log contain no fixture field content tokens", !leaked)
    end
  end

  def self.credential_gate
    url = ENV["CSV_DIAG_SOURCE_URL"]
    token = ENV["CSV_DIAG_BEARER_TOKEN"] || ENV["CSV_DIAG_API_TOKEN"]
    credential_file = ENV["CSV_DIAG_CREDENTIAL_FILE"]
    checked = %w[CSV_DIAG_SOURCE_URL CSV_DIAG_BEARER_TOKEN CSV_DIAG_API_TOKEN CSV_DIAG_CREDENTIAL_FILE]

    if token && !token.empty?
      {
        branch: "credentialed_source", status: "credentials_present",
        credential_source: "environment variable CSV_DIAG_BEARER_TOKEN/CSV_DIAG_API_TOKEN",
        source_url_configured: !url.nil?,
        checked_env: checked,
        note: "Authenticated intake branch is configured; the driver may fetch the same short " \
              "artifact and run the identical matrix."
      }
    elsif credential_file && !credential_file.empty? && File.file?(credential_file)
      {
        branch: "credentialed_source", status: "credentials_present",
        credential_source: "file:#{credential_file}",
        source_url_configured: !url.nil?,
        checked_env: checked,
        note: "Credential file present; authenticated intake branch can run."
      }
    else
      {
        branch: "credentialed_source", status: "missing_credentials",
        checked_env: checked,
        source_url_configured: !url.nil?,
        required: "Set CSV_DIAG_BEARER_TOKEN (and CSV_DIAG_SOURCE_URL) or CSV_DIAG_CREDENTIAL_FILE " \
                  "to exercise the credential-protected incoming-artifact branch.",
        effect: "The required locatable-file and sequential-stream matrix runs fully offline with the " \
                "synthetic fixture and does not use any credentials; no network request was attempted."
      }
    end
  end

  def self.fetch_credentialed_payload!(gate, log)
    require "net/http"
    url = ENV["CSV_DIAG_SOURCE_URL"]
    token = ENV["CSV_DIAG_BEARER_TOKEN"] || ENV["CSV_DIAG_API_TOKEN"]
    credential_file = ENV["CSV_DIAG_CREDENTIAL_FILE"]
    if token.nil? || token.empty?
      if credential_file && File.file?(credential_file)
        token = File.read(credential_file).strip
      else
        raise "credentials present gate inconsistent"
      end
    end
    uri = URI.parse(url)
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = 10
    http.read_timeout = 30
    request = Net::HTTP::Get.new(uri.request_uri)
    request["Authorization"] = "Bearer #{token}"
    response = http.request(request)
    unless response.is_a?(Net::HTTPSuccess)
      raise "credentialed source fetch failed: HTTP #{response.code}"
    end
    log.log("CREDENTIAL fetch OK bytes=#{response.body.bytesize} from #{uri.host}")
    response.body
  rescue StandardError => error
    log.log("CREDENTIAL branch ERROR #{error.class}: #{error.message}")
    nil
  end

  # 仅当操作员显式配置了凭据与受保护来件地址时执行；缺少凭据时
  # credential_gate 已在主报告中明确标记 missing_credentials，不会走到这里。
  def self.run_credentialed_branch(options, out_dir, log)
    gate = credential_gate
    return unless gate[:status] == "credentials_present" && ENV["CSV_DIAG_SOURCE_URL"] && !options[:input]

    payload = fetch_credentialed_payload!(gate, log)
    return if payload.nil?

    cred_dir = File.join(out_dir, "credentialed-source")
    FileUtils.mkdir_p(cred_dir)
    source_file = File.join(cred_dir, "incoming.csv")
    File.binwrite(source_file, payload)
    map = analyze_payload(payload)
    cred_runner = Runner.new(payload, map, source_file, cred_dir, log,
                             canonical: false, window: options[:window])
    cred_report = cred_runner.run
    cred_json = File.join(cred_dir, "report.json")
    File.write(cred_json, JSON.pretty_generate(cred_report))
    File.write(File.join(cred_dir, "diagnostic.log"), log.lines.join("\n") + "\n")
    log.log("CREDENTIAL branch matrix report=#{cred_json} checks_passed=#{cred_report[:self_check_passed]}")
  rescue StandardError => error
    log.log("CREDENTIAL branch skipped after error #{error.class}: #{error.message}")
  end

  def self.parse_args(argv)
    options = { input: nil, fault_offset: nil, window: ENV.fetch("CSV_DIAG_READ_WINDOW", DEFAULT_WINDOW).to_i, out: nil }
    while argv.any?
      arg = argv.shift
      case arg
      when "--input" then options[:input] = argv.shift
      when "--fault-offset" then options[:fault_offset] = Integer(argv.shift)
      when "--window" then options[:window] = Integer(argv.shift)
      when "--out" then options[:out] = argv.shift
      when "-h", "--help"
        puts <<~HELP
          CSV position diagnostic for FB-20261204-WORK-57206 (UID #{UID})
          Usage: ruby #{$PROGRAM_NAME} [--input PATH] [--fault-offset N] [--window N] [--out DIR]
          Options:
            --input PATH          read a real incoming CSV instead of the built-in short fixture
            --fault-offset N      byte offset where the simulated ordinary read interruption fires
            --window N            tracing read window in bytes (default #{DEFAULT_WINDOW}; 0 = natural reads)
            --out DIR             report directory (default diagnostics/reports)
          Environment:
            CSV_DIAG_READ_WINDOW, CSV_DIAG_SOURCE_URL, CSV_DIAG_BEARER_TOKEN,
            CSV_DIAG_API_TOKEN, CSV_DIAG_CREDENTIAL_FILE
        HELP
        exit 0
      else
        warn "unknown argument: #{arg}"
        exit 2
      end
    end
    options
  end

  def self.main(argv)
    options = parse_args(argv)
    out_dir = options[:out] || File.join(REPO_ROOT, "diagnostics", "reports")
    FileUtils.mkdir_p(out_dir)
    log = LineLog.new

    if options[:input]
      payload = File.binread(options[:input])
      source_file = File.expand_path(options[:input])
      canonical = false
      FileUtils.mkdir_p(File.join(REPO_ROOT, "diagnostics", "fixtures"))
    else
      payload = CANONICAL_PAYLOAD
      fixture_dir = File.join(REPO_ROOT, "diagnostics", "fixtures")
      FileUtils.mkdir_p(fixture_dir)
      source_file = File.join(fixture_dir, "incoming-57206.csv")
      File.binwrite(source_file, payload)
      canonical = true
      log.log("FIXTURE wrote #{source_file} bytes=#{payload.bytesize}")
    end

    map = analyze_payload(payload)
    runner = Runner.new(payload, map, source_file, out_dir, log,
                        canonical: canonical,
                        fault_offset_override: options[:fault_offset],
                        window: options[:window])
    report = runner.run

    run_credentialed_branch(options, out_dir, log)

    json_path = File.join(out_dir, "report.json")
    log_path = File.join(out_dir, "diagnostic.log")

    log.log("REPORT json=#{json_path}")
    log.log("LOG    #{log_path}")
    report[:findings].each { |finding| log.log("FINDING #{finding}") }
    log.log("DIAG OK all self-checks passed") if report[:self_check_passed]

    final_json = JSON.pretty_generate(report)
    leaked = CONTENT_TOKENS_FOR_REDACTION_AUDIT.any? do |token|
      log.lines.join("\n").include?(token) || final_json.include?(token)
    end
    if leaked
      warn "REDACTION AUDIT FAILED: a fixture field-content token appears in the log/report"
      File.write(log_path, log.lines.join("\n") + "\n")
      exit 1
    end

    File.write(json_path, final_json)
    File.write(log_path, log.lines.join("\n") + "\n")

    unless report[:self_check_passed]
      warn "SELF-CHECK FAILURES present; see #{json_path}"
      exit 1
    end
  end
end

CsvPositionDiagnostic.main(ARGV) if __FILE__ == $PROGRAM_NAME
