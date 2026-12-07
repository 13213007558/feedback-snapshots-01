#!/usr/bin/env ruby
# frozen_string_literal: true

# verify.rb —— 对第二次（public）生成后的 site/ 做独立核对。
#
# 核对项：
#   A. publish.yml#verify.must_exist / must_absent 路径清单；
#   B. public 范围（含 shared 分组）附件全部存在，且与规范源 sha256 一致
#      （用于说明“公开步骤处理的是哪一份副本”）；
#   C. internal 分组附件在最终目录中不存在；
#   D. 最终 site/ 所有 HTML 中不出现受限附件标记字符串；
#   E. 所有指向 attachments/ 的 href/src 都能相对所在页面解析到真实文件
#      （页面引用与目录清单逐项匹配，普通样式 css/style.css 也在引用中）；
#   F. YARD 自带样式表被页面引用。
#
# 退出码：全部通过为 0，任一失败为 1（可直接用于 CI / run_demo.sh）。

require 'yaml'
require 'digest'
require 'find'
require 'pathname'

config_path = File.join(File.dirname(File.expand_path(__FILE__)), 'publish.yml')
root = File.dirname(config_path)
config = YAML.safe_load(File.read(config_path, encoding: 'UTF-8'),
                        permitted_classes: [], aliases: false)

site_dir = File.expand_path(config.fetch('yard').fetch('output_dir', 'site'), root)
checks = []

def record(checks, name, ok, detail = '')
  checks << { name: name, ok: !!ok, detail: detail }
  flag = ok ? 'PASS' : 'FAIL'
  puts format('[%<flag>s] %<name>s%<detail>s',
               flag: flag, name: name,
               detail: detail.empty? ? '' : " —— #{detail}")
end

def sha256(path)
  Digest::SHA256.file(path).hexdigest
end

puts '=' * 72
puts 'YARD 发布范围核对（最终 public 目录）'
puts "配置：#{config_path}"
puts "输出目录：#{site_dir}"
puts '=' * 72

record(checks, '输出目录存在', File.directory?(site_dir))

verify_cfg = config.fetch('verify', {})

Array(verify_cfg['must_exist']).each do |rel|
  path = File.join(site_dir, rel)
  record(checks, "必须存在: #{rel}", File.file?(path),
         File.file?(path) ? "#{File.size(path)} bytes" : '文件缺失')
end

Array(verify_cfg['must_absent']).each do |rel|
  path = File.join(site_dir, rel)
  record(checks, "必须不存在（受限副本已处置）: #{rel}", !File.exist?(path),
         File.exist?(path) ? "仍存在（#{File.size(path)} bytes）" : '已清除')
end

scopes = config.fetch('scopes')
groups = config.fetch('asset_groups')
public_groups = Array(scopes.fetch('public').fetch('groups'))
internal_groups = Array(scopes.fetch('internal').fetch('groups')) - public_groups

public_entries = public_groups.flat_map { |g| Array(groups[g]).map { |e| e.merge('group' => g) } }
internal_entries = internal_groups.flat_map { |g| Array(groups[g]).map { |e| e.merge('group' => g) } }

puts '-' * 72
puts '附件副本溯源（规范源 -> 最终 site/ 副本，sha256 一致性）'
public_entries.each do |entry|
  source = File.join(root, entry['source'])
  target = File.join(site_dir, entry['dest'])
  same = File.file?(source) && File.file?(target) && sha256(source) == sha256(target)
  record(checks,
         "公开附件一致 [#{entry['group']}] #{entry['dest']}",
         same,
         same ? "sha256=#{sha256(target)[0, 16]}… 与规范源相同"
              : "source=#{File.exist?(source) ? sha256(source)[0, 16] : '缺失'} " \
                "site=#{File.exist?(target) ? sha256(target)[0, 16] : '缺失'}")
end

puts '-' * 72
puts '受限附件目录级清除'
internal_entries.each do |entry|
  target = File.join(site_dir, entry['dest'])
  record(checks, "internal 附件不在公开目录: #{entry['dest']}", !File.exist?(target),
         File.exist?(target) ? '泄漏：受限附件仍在输出目录' : '已删除')
end

html_files = []
Find.find(site_dir) { |path| html_files << path if File.file?(path) && path =~ /\.html\z/ }
html_files.sort!

puts '-' * 72
puts "页面引用核对（扫描 #{html_files.size} 个 HTML）"

forbidden = Array(verify_cfg['forbidden_html_text'])
forbidden.each do |token|
  hits = html_files.select { |html| File.read(html, encoding: 'UTF-8').include?(token) }
  rel_hits = hits.map { |h| h.sub(/\A#{Regexp.escape(site_dir)}\//, '') }
  record(checks, "HTML 中无受限标记 '#{token}'", hits.empty?,
         hits.empty? ? '零引用' : "仍出现在: #{rel_hits.join(', ')}")
end

# 所有指向受管附件命名空间的引用，相对所在页面解析后必须真实存在。
broken_refs = []
managed_ref_count = 0
html_files.each do |html|
  content = File.read(html, encoding: 'UTF-8')
  content.scan(/(?:href|src)\s*=\s*["']([^"']+)["']/mi) do |match|
    url = match[0]
    next unless url.include?("#{config.fetch('managed_prefix', 'attachments')}/")

    managed_ref_count += 1
    path_part = url.split('#', 2).first.split('?', 2).first
    resolved = File.expand_path(path_part, File.dirname(html))
    unless File.file?(resolved)
      rel_html = html.sub(/\A#{Regexp.escape(site_dir)}\//, '')
      broken_refs << "#{rel_html} -> #{url} (解析为 #{resolved.sub(/\A#{Regexp.escape(site_dir)}\//, '')})"
    end
  end
end
record(checks, "受管附件引用全部可解析（#{managed_ref_count} 处）", broken_refs.empty?,
       broken_refs.empty? ? '目录清单与页面引用匹配' : broken_refs.join('; '))

expected_count = verify_cfg['expected_managed_reference_count']
if expected_count
  record(checks, "受管引用总数符合配置预期（#{expected_count}）",
         managed_ref_count == expected_count, "实际 #{managed_ref_count} 处")
end

Array(verify_cfg['required_page_references']).each do |req|
  page_path = File.join(site_dir, req['page'])
  page_ok = File.file?(page_path) &&
            File.read(page_path, encoding: 'UTF-8').include?(req['url'])
  record(checks, "逐页引用: #{req['page']} 含 #{req['url']}", page_ok,
         page_ok ? '命中' : '页面或归一化引用缺失')
end

style_refs = html_files.count do |html|
  File.read(html, encoding: 'UTF-8').include?('href="css/style.css"')
end
record(checks, 'YARD 普通样式仍被页面引用（css/style.css）', style_refs.positive?,
       "#{style_refs} 个页面引用")

public_image_refs = html_files.count do |html|
  File.read(html, encoding: 'UTF-8') =~ /<img\b[^>]*\bsrc\s*=\s*["'](?:\.\.\/)*attachments\/images\/public-diagram\.png["']/i
end
record(checks, '公开图片引用保留（public-diagram.png）', public_image_refs.positive?,
       "#{public_image_refs} 个 <img> 引用")

puts '=' * 72
failed = checks.reject { |c| c[:ok] }
if failed.empty?
  puts "VERIFY RESULT: PASS（#{checks.size} 项全部通过）"
  exit 0
else
  puts "VERIFY RESULT: FAIL（#{failed.size}/#{checks.size} 项失败）"
  failed.each { |c| puts "  - #{c[:name]}#{c[:detail].empty? ? '' : "：#{c[:detail]}"}" }
  exit 1
end
