# frozen_string_literal: true

require_relative 'common'
require_relative 'provenance'

ForensicsCommon.setup_load_path

cgi = ForensicsCommon.read_json(File.join(ForensicsCommon::RESULTS_DIR, 'cgi_mount.json'))
star = ForensicsCommon.read_json(File.join(ForensicsCommon::RESULTS_DIR, 'webrick_star.json'))
normal = ForensicsCommon.read_json(File.join(ForensicsCommon::RESULTS_DIR, 'webrick_normal.json'))
probe = ForensicsCommon.read_json(File.join(ForensicsCommon::RESULTS_DIR, 'scheme_probe.json'))

def value_at(receipt, key)
  return nil unless receipt
  if key.start_with?('rack_derived.')
    receipt.dig('rack_derived', key.split('.', 2).last)
  elsif key.start_with?('adapter_runtime.')
    receipt.dig('adapter_runtime', key.split('.', 2).last)
  else
    receipt['observed_env']&.fetch(key, nil)
  end
end

def display(value)
  return 'absent' if value == 'absent'
  return 'null' if value.nil?
  value.is_a?(TrueClass) || value.is_a?(FalseClass) ? value.to_s : value.inspect
end

cgi_receipt = cgi.dig('output', 'app_receipt')
star_receipt = star.dig('harness_result', 'app_receipt')

rows = ForensicsProvenance::MATRIX.map do |entry|
  a_value = value_at(cgi_receipt, entry[:key])
  b_value = value_at(star_receipt, entry[:key])
  same = (a_value == b_value) && a_value != 'absent' && !a_value.nil?
  entry.merge(
    a_final: a_value,
    b_final: b_value,
    same_final_value: same
  )
end

same_value_different_source = rows.select { |row| row[:same_final_value] }.map do |row|
  { field: row[:field], value: row[:a_final], a_source: row[:a_class], b_source: row[:b_class] }
end

comparison = {
  generated_at: ForensicsCommon.replay_at,
  scenarios: {
    A: { id: 'A', name: 'CGI + 普通挂载路径', artifact: 'results/cgi_mount.json',
         request: cgi['input']['equivalent_raw_http_request'].to_s.strip },
    B: { id: 'B', name: 'WEBrick + 合法星号请求 OPTIONS *', artifact: 'results/webrick_star.json',
         request: star['input']['raw_request'].to_s.strip },
    C: { id: 'C', name: 'WEBrick + 普通路径（分支对照）', artifact: 'results/webrick_normal.json' }
  },
  rows: rows,
  same_value_different_source: same_value_different_source,
  scheme_probe_summary: probe['rows'].map do |row|
    { case: row['case'], adapter: row['adapter'],
      rack_url_scheme: row['adapter_rack_url_scheme'],
      rack_request_scheme: row['rack_request_scheme'],
      rack_request_ssl: row['rack_request_ssl'] }
  end
}

ForensicsCommon.write_json(File.join(ForensicsCommon::RESULTS_DIR, 'comparison.json'), comparison)

# Markdown table for quick scanning; the full basis text lives in comparison.json / REPORT.md.
md = +"# 字段对照（由 replay/build_comparison.rb 生成，请勿手改）\n\n"
md << "复算时间基准：#{ForensicsCommon.replay_at}\n\n"
md << "## 主对照：A=CGI 普通挂载路径 vs B=WEBrick OPTIONS *\n\n"
md << "| 字段 | A App 实收 | A 来源 | B App 实收 | B 来源 | 同值 |\n"
md << "|---|---|---|---|---|---|\n"
rows.each do |row|
  md << "| `#{row[:field]}` | #{display(row[:a_final])} | #{row[:a_class]} | #{display(row[:b_final])} | #{row[:b_class]} | #{row[:same_final_value] ? '**是（异源）**' : ''} |\n"
end
md << "\n## 同值异源记录\n\n"
same_value_different_source.each do |item|
  md << "- `#{item[:field]}` 最终值均为 `#{item[:value].inspect}`：A 来源＝#{item[:a_source]}；B 来源＝#{item[:b_source]}。\n"
end
md << "\n## 协议字段矩阵（results/scheme_probe.json）\n\n"
md << "| 用例 | 适配器 | rack.url_scheme（适配器写） | Rack::Request#scheme（Rack 重算） | ssl? |\n"
md << "|---|---|---|---|---|\n"
probe['rows'].each do |row|
  md << "| `#{row['case']}` | #{row['adapter']} | #{display(row['adapter_rack_url_scheme'])} | #{display(row['rack_request_scheme'])} | #{display(row['rack_request_ssl'])} |\n"
end

File.binwrite(File.join(ForensicsCommon::RESULTS_DIR, 'comparison.md'), md)

puts "comparison written: #{rows.size} fields, #{same_value_different_source.size} same-value/different-source"
same_value_different_source.each { |item| puts "  SAME #{item[:field]}=#{item[:value].inspect}: #{item[:a_source]} <> #{item[:b_source]}" }
