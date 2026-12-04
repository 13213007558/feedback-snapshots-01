# frozen_string_literal: true

require "json"
require "time"

class SSHKey
  module Rotation
    # Builds and renders the acceptance report. The report deliberately carries
    # only public material: fingerprints, canonical public-key lines, comments
    # and workflow records. Private key bytes are never part of the payload.
    module Report
      PRIVATE_KEY_MARKER = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/
      OPENSSH_PRIVATE_MAGIC = "b3BlbnNzaC1rZXktdjE" # base64 of "openssh-key-v1"

      module_function

      def write_json(path, payload)
        File.write(path, "#{JSON.pretty_generate(payload)}\n")
      end

      def write_markdown(path, payload)
        File.write(path, to_markdown(payload))
      end

      # Scan a serialized report for any private-key material.
      # @return [Array<String>] descriptions of leaked markers (empty when clean)
      def private_material_leaks?(text)
        leaks = []
        leaks << "private key PEM marker" if text.match?(PRIVATE_KEY_MARKER)
        leaks << "OpenSSH private key magic" if text.include?(OPENSSH_PRIVATE_MAGIC)
        leaks
      end

      def short_id(key_id)
        return "-" if key_id.nil? || key_id.empty?

        fingerprint = key_id.delete_prefix("SHA256:")
        "SHA256:#{fingerprint[0, 16]}…"
      end

      # Escape a value for use inside a Markdown table cell.
      def cell(value)
        format_detail(value).to_s.gsub("|", "\\|").gsub(/\r?\n/, "<br>")
      end

      def to_markdown(report)
        lines = []
        lines << "# #{report.fetch(:title, "SSH 公钥轮换核对报告")}"
        lines << ""
        lines << "- 任务编号：`#{report[:question_id]}`" if report[:question_id]
        lines << "- 报告生成时间（运行机时钟）：#{report[:generated_at]}" if report[:generated_at]
        scenario = report[:scenario] || {}
        lines << "- 管理主体：`#{scenario[:principal]}`" if scenario[:principal]
        lines << "- 固定时钟起点：`#{scenario[:fixed_clock_start]}`；并行窗口：#{scenario[:parallel_window_seconds]} 秒"
        lines << ""

        acceptance = report[:acceptance] || {}
        verdict = acceptance[:passed] ? "✅ 验收通过（ACCEPTANCE PASSED）" : "❌ 验收失败（ACCEPTANCE FAILED）"
        lines << "## 验收结论"
        lines << ""
        lines << verdict
        lines << ""
        if acceptance[:summary]
          lines << acceptance[:summary]
          lines << ""
        end

        render_identities(lines, report[:identities] || [])
        render_clock_checks(lines, report[:clock_checks] || [])
        render_batch(lines, report[:batch])
        render_timeline(lines, report[:timeline] || [])
        render_records(lines, report[:records] || [])
        render_acceptance_details(lines, acceptance[:checks] || [])
        render_privacy(lines, report[:privacy] || {})

        lines << "---"
        lines << ""
        lines << "本报告由 `demo/rotation_demo.rb` 基于 `SSHKey::Rotation` 生成；" \
                 "全部密钥均为运行时临时生成的测试钥，报告仅含公开材料（公钥与指纹）。"
        lines << ""
        lines.join("\n")
      end

      def render_identities(lines, identities)
        return if identities.empty?

        lines << "## 公钥实际身份与轮换代数"
        lines << ""
        lines << "| 角色 | 记录代数 | 算法 | 位数 | 真实导出身份（SHA-256 指纹） | 公开材料文件 |"
        lines << "| --- | --- | --- | --- | --- | --- |"
        identities.each do |identity|
          lines << "| #{identity[:role]} | gen #{identity[:generation]} | `#{identity[:ssh_type]}` | " \
                   "#{identity[:bits]} | `#{identity[:key_id]}` | `#{identity[:public_file]}` |"
        end
        lines << ""
        lines << "代数绑定以从登记材料实际导出的 SSH wire blob 指纹为准；" \
                 "同一公钥的不同材料格式与注释不改变身份、不增加代数。"
        lines << ""
      end

      def render_clock_checks(lines, checks)
        return if checks.empty?

        lines << "## 固定时钟可读公钥集合核对"
        lines << ""
        lines << "| 时刻 (UTC) | 场景 | 期望代数 | 实际代数 | 结果 | 可读公钥身份 |"
        lines << "| --- | --- | --- | --- | --- | --- |"
        checks.each do |check|
          generations = (check[:accepted_generations] || []).map { |g| "gen#{g}" }.join(",") || "—"
          expected = (check[:expected_generations] || []).map { |g| "gen#{g}" }.join(",") || "—"
          ids = (check[:accepted_key_ids] || []).map { |id| short_id(id) }.join("<br>") || "∅"
          ok = check[:ok] ? "✅" : "❌"
          lines << "| `#{check[:at]}` | #{check[:label]} | #{expected} | #{generations} | #{ok} | #{ids} |"
        end
        lines << ""
      end

      def render_batch(lines, batch)
        return if batch.nil?

        counts = batch[:counts] || {}
        lines << "## 批量登记材料导入（含一次局部失败）"
        lines << ""
        lines << "合计 #{counts[:total]} 项：成功解析 #{counts[:parsed]}，解析失败 #{counts[:parse_failed]}。"
        lines << ""
        lines << "| 标签 | 提交 ID | 格式 | 状态 | 分类 | 绑定身份 | 失败原因 |"
        lines << "| --- | --- | --- | --- | --- | --- | --- |"
        (batch[:items] || []).each do |item|
          sub = item[:submission] || {}
          format = sub[:format] || sub[:error_format] || "—"
          lines << "| #{cell(item[:label])} | `#{sub[:id]}` | #{cell(format)} | #{sub[:status]} | " \
                   "#{sub[:classification] || "—"} | #{short_id(sub[:key_id])} | #{cell(sub[:error_reason] || "—")} |"
        end
        lines << ""
      end

      def render_timeline(lines, events)
        return if events.empty?

        lines << "## 审批与轮换时间线"
        lines << ""
        lines << "| # | 时刻 (UTC) | 事件 | 主体 | 代数 | 关键明细 |"
        lines << "| --- | --- | --- | --- | --- | --- |"
        events.each do |event|
          detail = event[:detail] || {}
          detail_text = detail.map { |key, value| "#{key}=#{format_detail(value)}" }.join("；")
          lines << "| #{event[:seq]} | `#{event[:at]}` | `#{event[:type]}` | #{cell(event[:principal])} | " \
                   "#{event[:generation] || "—"} | #{cell(detail_text)} |"
        end
        lines << ""
      end

      def render_records(lines, records)
        return if records.empty?

        lines << "## 批准记录（每个公钥身份唯一一条）"
        lines << ""
        records.each do |record|
          lines << "### gen #{record[:generation]} — `#{record[:key_id]}`"
          lines << ""
          lines << "- 算法/位数：`#{record[:ssh_type]}` / #{record[:bits]}"
          lines << "- 状态：`#{record[:state]}`；备注：#{record[:note]}"
          lines << "- 批准时间：`#{record[:approved_at]}`"
          lines << "- 并行窗口截止：`#{record[:overlap_expires_at] || "—（当前代或已撤回）"}`"
          lines << "- 轮换自：`#{record[:rotation_from_key_id] || "无（首代）"}`"
          lines << "- 规范公钥：`#{record[:canonical_public_key]}`"
          sources = record[:material_sources] || []
          lines << "- 登记材料来源（#{sources.size}）："
          sources.each do |source|
            lines << "  - `#{source[:format]}` source=`#{source[:source]}` comment=#{source[:comment].inspect} at `#{source[:received_at]}`"
          end
          lines << ""
        end
      end

      def render_acceptance_details(lines, checks)
        return if checks.empty?

        lines << "## 验收比对明细"
        lines << ""
        lines << "| 检查 | 期望 | 实际 | 结果 |"
        lines << "| --- | --- | --- | --- |"
        checks.each do |check|
          lines << "| #{cell(check[:name])} | #{cell(check[:expected])} | #{cell(check[:actual])} | " \
                   "#{check[:ok] ? "✅ 通过" : "❌ 失败"} |"
        end
        lines << ""
      end

      def render_privacy(lines, privacy)
        lines << "## 公开材料与隐私边界"
        lines << ""
        lines << "- 报告仅包含公钥、指纹、注释/备注与工作流记录：#{privacy[:public_material_only] ? "是" : "否"}"
        if privacy[:private_marker_scan]
          lines << "- 报告序列化文本私钥标记扫描：#{privacy[:private_marker_scan]}"
        end
        if privacy[:temp_key_location]
          lines << "- 临时测试私钥处理：#{privacy[:temp_key_location]}"
        end
        lines << ""
      end

      def format_detail(value)
        case value
        when Hash then value.map { |k, v| "#{k}: #{format_detail(v)}" }.join(", ")
        when Array then value.map { |v| format_detail(v) }.join(", ")
        when true then "true"
        when false then "false"
        when nil then "—"
        else value.to_s
        end
      end
    end
  end
end
