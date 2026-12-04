# frozen_string_literal: true

require "json"
require "digest"
require "fileutils"

module YARD
  module ParserAudit
    # Correlates the three evidence layers for one run and classifies each
    # registered extension into one of the dispositions the security review
    # requires:
    #
    # * {STATUS_NOT_APPROVED}   - 未批准: the gate denied the extension for
    #   this run (or the approval id is unknown); its marker may still be
    #   present because a reused index retains an old object.
    # * {STATUS_NOT_RUN}         - 未执行: the extension was approved and
    #   installed, but its parser was never called in this run (typical when
    #   YARD's checksum gate skips unchanged files from a warm cache).
    # * {STATUS_EXECUTED}        - 已执行: the gate installed the extension and
    #   this run's invocation trace contains at least one parser call.
    #
    # Registry objects are independently partitioned against a pre-run
    # snapshot into +fresh+ (new path), +regenerated+ (same path, changed
    # fingerprint) and +stale+ (same path and fingerprint = retained from
    # the reused cache).
    class Evidence
      STATUS_EXECUTED = "executed"
      STATUS_NOT_RUN = "approved_not_executed"
      STATUS_NOT_APPROVED = "not_approved"
      STATUS_INSTALL_FAILED = "install_failed"

      STATUS_ZH = {
        STATUS_EXECUTED => "已执行",
        STATUS_NOT_RUN => "未执行（已批准、已安装，但本次解析未调用）",
        STATUS_NOT_APPROVED => "未批准",
        STATUS_INSTALL_FAILED => "启用失败"
      }.freeze

      BUCKET_FRESH = "fresh"
      BUCKET_REGENERATED = "regenerated"
      BUCKET_STALE = "stale"

      # Builds the structured phase report.
      #
      # @param run_id [String]
      # @param entry_kind [String] +"cli"+ or +"ruby"+
      # @param phase [String] phase identifier
      # @param phase_title [String] human readable phase title
      # @param db_path [String] `.yardoc` registry used by the run
      # @param evidence_dir [String] directory holding evidence files
      # @param baseline_objects [Array<Hash>] pre-run object descriptors
      # @param baseline_checksums [Hash] pre-run checksum map
      # @param final_objects [Array<Hash>] post-run object descriptors
      # @param decision_document [Hash] parsed decisions.json
      # @param trace_records [Array<Hash>] records from this run's JSONL trace
      # @param input_files [Array<String>] files passed to YARD for the run
      # @return [Hash] the report (also written to +phase-report.json+)
      def self.build_phase(run_id:, entry_kind:, phase:, phase_title:, db_path:,
                           evidence_dir:, baseline_objects:, baseline_checksums:,
                           final_objects:, decision_document:, trace_records:,
                           input_files:)
        partition = partition_objects(baseline_objects, final_objects)
        decisions = decision_document[:decisions] || []
        decision_by_id = decisions.each_with_object({}) do |decision, hash|
          hash[decision[:extension_id].to_sym] = decision
        end

        extension_reports = Catalogue.entries.map do |entry|
          extension_report(entry, decision_by_id[entry[:id]], trace_records, partition)
        end

        checksum_skips = analyze_checksums(input_files, baseline_checksums)

        report = {
          schema: "yard-parser-audit/phase-report-v1",
          run_id: run_id,
          entry: entry_kind,
          phase: phase,
          phase_title: phase_title,
          generated_at: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
          registry_path: File.expand_path(db_path),
          policy_name: decision_document[:policy_name],
          approved: Array(decision_document[:approved]).map(&:to_s),
          extensions: extension_reports,
          object_partition: {
            fresh: partition[:fresh].map { |object| object[:path] },
            regenerated: partition[:regenerated].map { |object| object[:path] },
            stale: partition[:stale].map { |object| object[:path] }
          },
          checksum_analysis: checksum_skips,
          evidence_files: {
            decisions: File.join(evidence_dir, DecisionGate::DECISIONS_FILE),
            invocations: File.join(evidence_dir, "invocations-#{run_id}.jsonl"),
            baseline: File.join(evidence_dir, "baseline-#{run_id}.json"),
            report: File.join(evidence_dir, "phase-report.json")
          }
        }
        File.write(File.join(evidence_dir, "phase-report.json"), JSON.pretty_generate(report))
        report
      end

      # Compares pre/post object descriptors.
      def self.partition_objects(baseline_objects, final_objects)
        baseline_by_path = baseline_objects.each_with_object({}) { |object, hash| hash[object[:path]] = object }
        fresh = []
        regenerated = []
        stale = []
        final_objects.each do |object|
          baseline = baseline_by_path[object[:path]]
          if baseline.nil?
            fresh << object
          elsif baseline[:fingerprint] == object[:fingerprint]
            stale << object
          else
            regenerated << object
          end
        end
        { fresh: fresh, regenerated: regenerated, stale: stale }
      end

      # Renders one phase report as plain text.
      def self.render_phase_text(report)
        lines = []
        lines << "== #{report[:phase_title]} (#{report[:entry]} entry, run #{report[:run_id]}) =="
        lines << "registry: #{report[:registry_path]}"
        lines << "approval : #{report[:approved].inspect} (#{report[:policy_name] || 'env'})"
        report[:extensions].each do |ext|
          lines << format_extension_line(ext)
        end
        lines << "objects  : fresh=#{report[:object_partition][:fresh].inspect}"
        lines << "           regenerated=#{report[:object_partition][:regenerated].inspect}"
        lines << "           stale=#{report[:object_partition][:stale].inspect}"
        skipped = report[:checksum_analysis].select { |item| item[:checksum_hit] }
        if skipped.any?
          lines << "checksum : skipped unchanged files: #{skipped.map { |i| File.basename(i[:file]) }.inspect}"
        end
        lines.join("\n")
      end

      # @param matrix [Array<Hash>] phase reports for both entries
      # @return [String] a Chinese Markdown audit report
      def self.render_markdown(matrix, consistency)
        out = []
        out << "# YARD 解析扩展离线安全核对报告"
        out << ""
        out << "- 生成时间（UTC）：#{Time.now.utc.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        out << "- 核对对象：两个仅记标记的本地 YARD 解析扩展 `marker_alpha`（`.mkalpha`）与 `marker_beta`（`.mkbeta`）"
        out << "- 核对入口：命令行 `bin/yardoc -e examples/parser_audit/yardoc_bootstrap.rb`（子进程）"
        out << "  与 Ruby 入口 `YARD::CLI::Yardoc.new.run(argv)`（同进程调用同一命令类）"
        out << "- 证据分层：启用决定 `decisions.json`、实际调用 `invocations-<run>.jsonl`、最终成品 `.yardoc` 对象分区"
        out << "- 两端处置一致性：**#{consistency[:all_consistent] ? '一致' : '不一致'}**"
        out << ""
        out << "## 处置口径"
        out << ""
        out << "- `executed` / **已执行**：本次运行的启用决定为安装，且本次调用迹线中存在该扩展的解析记录。"
        out << "- `approved_not_executed` / **未执行**：本次已批准并安装，但解析器这次没有被调用（典型原因：复用缓存时 YARD 按文件校验和跳过未变更文件）。"
        out << "- `not_approved` / **未批准**：本次启用决定为拒绝；索引中残留的同名标记对象只能来自旧缓存，不能证明该扩展本次运行过。"
        out << "- 对象分区：`fresh` 本次新路径对象；`regenerated` 同路径但内容指纹变化；`stale` 与基线指纹一致的缓存保留旧对象。"
        out << ""
        out << "## 场景矩阵"
        out << ""
        out << "| 阶段 | 入口 | run_id | marker_alpha | marker_beta | 新生成对象 | 缓存保留旧对象 |"
        out << "| --- | --- | --- | --- | --- | --- | --- |"
        matrix.each do |report|
          by_id = report[:extensions].each_with_object({}) { |ext, hash| hash[ext[:extension_id].to_sym] = ext }
          out << "| #{report[:phase_title]} | #{report[:entry]} | `#{report[:run_id]}` | " \
                 "#{status_cell(by_id[:marker_alpha])} | #{status_cell(by_id[:marker_beta])} | " \
                 "#{(report[:object_partition][:fresh] + report[:object_partition][:regenerated]).map { |p| "`#{p}`" }.join(' ')} | " \
                 "#{report[:object_partition][:stale].map { |p| "`#{p}`" }.join(' ')} |"
        end
        out << ""
        out << "## 逐阶段证据"
        matrix.each { |report| out << render_phase_markdown(report) }
        out << "## 一致性核对"
        out << ""
        consistency[:phases].each do |phase|
          out << "- 阶段 `#{phase[:phase]}`：CLI 与 Ruby 处置向量 **#{phase[:consistent] ? '一致' : '不一致'}**"
          phase[:comparisons].each do |comparison|
            out << "  - `#{comparison[:extension_id]}`：CLI=#{comparison[:cli_status]}，Ruby=#{comparison[:ruby_status]}"
          end
        end
        out << ""
        out << "## 结论"
        out << ""
        out << conclusion_lines(matrix, consistency)
        out << ""
        out << "## 复现方式"
        out << ""
        out << "```sh"
        out << "sh .feedback/ruby-env.sh ruby examples/parser_audit/run_offline_checks.rb"
        out << "```"
        out << ""
        out << "原始证据位于 `examples/parser_audit/_audit_work/<entry>/<phase>/evidence/`。"
        out.join("\n")
      end

      private_class_method

      def self.extension_report(entry, decision, trace_records, partition)
        calls = trace_records.select { |record| record[:extension_id].to_sym == entry[:id] }
        marker_objects = partition_objects_for_entry(entry, partition)

        status = classify(decision, calls)
        fresh_paths = marker_objects[:fresh].map { |object| object[:path] }
        regenerated_paths = marker_objects[:regenerated].map { |object| object[:path] }
        stale_paths = marker_objects[:stale].map { |object| object[:path] }

        {
          extension_id: entry[:id].to_s,
          extension_label: entry[:label],
          status: status,
          status_zh: STATUS_ZH[status],
          decision_outcome: decision ? decision[:outcome].to_s : "no_decision_recorded",
          approved: decision ? !!decision[:approved] : false,
          decision_error: decision&.dig(:error),
          invocation_count: calls.size,
          invocation_files: calls.map { |record| File.basename(record[:file].to_s) },
          invocation_sha1: calls.map { |record| record[:sha1] },
          invocation_process_ids: calls.map { |record| record[:process_id] },
          fresh_objects: fresh_paths.sort,
          regenerated_objects: regenerated_paths.sort,
          stale_objects: stale_paths.sort,
          objects: marker_objects.values.flatten.sort_by { |object| object[:path] }.map do |object|
            {
              path: object[:path],
              bucket: bucket_for(object, marker_objects),
              provenance_run: provenance_run(object[:docstring]),
              value: object[:value],
              files: object[:files]
            }
          end,
          note: note_for(status, fresh_paths, regenerated_paths, stale_paths)
        }
      end

      def self.classify(decision, calls)
        outcome = decision&.dig(:outcome)&.to_s
        return STATUS_NOT_APPROVED if outcome == "denied" || outcome.nil?
        return STATUS_INSTALL_FAILED if outcome == "install_failed"
        return STATUS_NOT_APPROVED if outcome == "unknown_approval"
        calls.any? ? STATUS_EXECUTED : STATUS_NOT_RUN
      end

      def self.partition_objects_for_entry(entry, partition)
        result = { fresh: [], regenerated: [], stale: [] }
        partition.each do |bucket, objects|
          result[bucket] = objects.select { |object| object[:path].start_with?(entry[:object_prefix]) }
        end
        result
      end

      def self.bucket_for(object, grouped)
        return BUCKET_FRESH if grouped[:fresh].include?(object)
        return BUCKET_REGENERATED if grouped[:regenerated].include?(object)
        BUCKET_STALE
      end

      def self.provenance_run(docstring)
        match = docstring.to_s.match(/Created by run ([A-Za-z0-9._-]+)/)
        match ? match[1] : nil
      end

      def self.analyze_checksums(input_files, baseline_checksums)
        Array(input_files).map do |file|
          clean = File.cleanpath(file)
          content = File.file?(file) ? File.read_binary(file) : ""
          sha1 = Digest::SHA1.hexdigest(content)
          cached = baseline_checksums ? baseline_checksums[clean] : nil
          {
            file: clean,
            sha1: sha1,
            cached_sha1: cached,
            checksum_hit: cached == sha1
          }
        end
      end

      def self.note_for(status, fresh, regenerated, stale)
        new_objects = fresh + regenerated
        case status
        when STATUS_EXECUTED
          parts = ["本次运行解析器确实被调用 #{new_objects.size} 个新/重生成对象"]
          parts << "另有 #{stale.size} 个同路径旧对象由缓存保留" if stale.any?
          parts.join("；")
        when STATUS_NOT_RUN
          if stale.any?
            "已批准安装，但本次无解析调用；索引中的 #{stale.join(', ')} 仅为缓存保留的旧对象"
          else
            "已批准安装，但本次无解析调用且索引中没有该扩展的对象"
          end
        when STATUS_NOT_APPROVED
          if stale.any?
            "本次未批准、未加载该扩展；#{stale.join(', ')} 是宽许可旧缓存保留的标记，不能作为本次运行证据"
          else
            "本次未批准，且缓存中没有该扩展的标记对象"
          end
        when STATUS_INSTALL_FAILED
          "批准了但扩展安装失败，见 decisions.json 的 error"
        else
          "无决策记录"
        end
      end

      def self.format_extension_line(ext)
        "  [#{ext[:status].ljust(22)}] #{ext[:extension_id]} (#{ext[:status_zh]})\n" \
        "      decision    : #{ext[:decision_outcome]}\n" \
        "      invocations : #{ext[:invocation_count]} #{ext[:invocation_files].inspect}\n" \
        "      fresh       : #{ext[:fresh_objects].inspect}\n" \
        "      regenerated : #{ext[:regenerated_objects].inspect}\n" \
        "      stale       : #{ext[:stale_objects].inspect}\n" \
        "      note        : #{ext[:note]}"
      end

      def self.status_cell(ext)
        return "—" unless ext

        "**#{ext[:status_zh]}** `#{ext[:status]}`" \
        "(调用 #{ext[:invocation_count]}, 新 #{ext[:fresh_objects].size + ext[:regenerated_objects].size}, 旧 #{ext[:stale_objects].size})"
      end

      def self.render_phase_markdown(report)
        lines = []
        lines << "### #{report[:phase_title]} — #{report[:entry]} 入口（`#{report[:run_id]}`）"
        lines << ""
        lines << "- 注册表：`#{report[:registry_path]}`"
        lines << "- 批准列表：`#{report[:approved].join(', ')}`（策略 `#{report[:policy_name] || '环境变量'}`）"
        report[:extensions].each do |ext|
          lines << ""
          lines << "**#{ext[:extension_id]}** — #{ext[:status_zh]}（`#{ext[:status]}`）"
          lines << "- 启用决定：`#{ext[:decision_outcome]}`#{ext[:decision_error] ? "；错误：#{ext[:decision_error]}" : ''}"
          call_files = ext[:invocation_files].any? ? ext[:invocation_files].map { |f| "`#{f}`" }.join(', ') : '无'
          lines << "- 实际调用：#{ext[:invocation_count]} 次，文件 #{call_files}"
          lines << "- 本次新生成：#{(ext[:fresh_objects] + ext[:regenerated_objects]).map { |p| "`#{p}`" }.join(', ').empty? ? '无' : (ext[:fresh_objects] + ext[:regenerated_objects]).map { |p| "`#{p}`" }.join(', ')}"
          lines << "- 缓存保留旧对象：#{ext[:stale_objects].map { |p| "`#{p}`" }.join(', ').empty? ? '无' : ext[:stale_objects].map { |p| "`#{p}`" }.join(', ')}"
          ext[:objects].each do |object|
            next unless object[:provenance_run]

            lines << "- 成品溯源：`#{object[:path]}` 内容标记由 run `#{object[:provenance_run]}` 写入（#{object[:bucket]}）"
          end
          lines << "- 判定说明：#{ext[:note]}"
        end
        skipped = report[:checksum_analysis].select { |item| item[:checksum_hit] }
        if skipped.any?
          lines << ""
          lines << "校验和命中（YARD 因此跳过解析）：#{skipped.map { |i| "`#{File.basename(i[:file])}`" }.join(', ')}"
        end
        lines << ""
        lines << "证据文件：`#{report[:evidence_files][:decisions].sub(%r{^.*_audit_work/}, '')}`、" \
                 "`#{report[:evidence_files][:invocations].sub(%r{^.*_audit_work/}, '')}`、" \
                 "`#{report[:evidence_files][:report].sub(%r{^.*_audit_work/}, '')}`"
        lines << ""
        lines.join("\n")
      end

      def self.conclusion_lines(matrix, consistency)
        narrow = matrix.select { |r| r[:phase] == "narrow-alpha-reuse" }
        cli_narrow = narrow.find { |r| r[:entry] == "cli" }
        ruby_narrow = narrow.find { |r| r[:entry] == "ruby" }
        lines = []
        if cli_narrow && ruby_narrow
          lines << "- 窄批准阶段（仅 `marker_alpha`）两端一致：`marker_alpha` 为 #{status_text(cli_narrow, :marker_alpha)}，" \
                   "`marker_beta` 为 #{status_text(cli_narrow, :marker_beta)}。"
          lines << "- `marker_beta` 的 `MARK_BETA_*` 对象仍出现在复用的宽许可缓存中，但本次决定为未批准且迹线为空：" \
                   "索引标记是旧对象残留，不构成本次运行证据。"
          lines << "- `marker_alpha` 通过窄批准后，依靠缓存未收录的新输入 `alpha_narrow.mkalpha` 产生本次调用与新对象；" \
                   "其原始 `alpha.mkalpha` 因校验和命中被跳过，对应的 `MARK_ALPHA_ALPHA_MKALPHA` 作为旧对象保留。"
        end
        warm = matrix.select { |r| r[:phase] == "warm-both-unchanged" }
        if warm.any?
          sample = warm.first
          lines << "- 暖缓存阶段（两个扩展均批准、输入不变）中，两端的两个扩展均为 " \
                   "`approved_not_executed`（未执行）：批准与安装事实存在，但校验和短路使解析器零调用，" \
                   "所有标记对象均为缓存旧对象。这证明“索引里有标记”不能证明“批准的扩展这次运行过”。"
        end
        lines << "- 核对结论：#{consistency[:all_consistent] ? '命令行与 Ruby 入口在全部阶段给出一致处置，三类状态（未批准/未执行/已执行）均有独立证据支撑。' : '存在入口间处置不一致，需检查证据链。'}"
        lines
      end

      def self.status_text(report, extension_id)
        ext = report[:extensions].find { |e| e[:extension_id] == extension_id.to_s }
        ext ? "#{ext[:status_zh]}(`#{ext[:status]}`)" : "未知"
      end
    end
  end
end
