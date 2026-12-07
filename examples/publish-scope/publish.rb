#!/usr/bin/env ruby
# frozen_string_literal: true

# publish.rb —— 面向 YARD 的发布范围驱动（可重跑，仅使用 Ruby 标准库）。
#
# 用法：
#   ruby publish.rb --scope internal
#   ruby publish.rb --scope public
#   ruby publish.rb --help
#
# 每次运行执行五个阶段：
#   1. 读取同目录 publish.yml；
#   2. 在干净暂存目录 build/<scope> 中调用仓库 bin/yardoc 生成 HTML
#      （public 范围追加 --no-private 隐藏 @private 对象）；
#   3. 按范围白名单把附件从规范源复制进暂存目录的 attachments/；
#   4. 治理暂存 HTML 中指向 attachments/ 的引用：
#      - 按页面所在深度归一化相对前缀（嵌套类页面也能正确解析）；
#      - 若范围开启 strip_out_of_scope_references，则移除指向范围外附件的
#        <a>/<img>（及其清空后残留的空 <p>/<li>），让页面引用与附件集合一致；
#   5. 把暂存目录镜像到共享输出目录 site/：复制当前范围的全部文件，
#      并依据上一份发布清单 + 全量扫描删除不再属于本范围的文件——
#      上一次 internal 发布遗留的受限附件与旧对象页都会被可靠处置，
#      最后写入 state/release-manifest.json。

require 'fileutils'
require 'yaml'
require 'json'
require 'digest'
require 'open3'
require 'optparse'
require 'rbconfig'
require 'find'
require 'time'

module PublishScopeDemo
  MANIFEST_NAME = 'release-manifest.json'

  class Error < StandardError; end

  # 单个发布范围的一次完整执行。
  class Publisher
    def initialize(config_path, scope)
      @config_path = File.expand_path(config_path)
      @root = File.dirname(@config_path)
      @scope = scope.to_s
      @config = YAML.safe_load(File.read(@config_path, encoding: 'UTF-8'),
                               permitted_classes: [], aliases: false)

      @scopes = @config.fetch('scopes') do
        raise Error, "配置 #{@config_path} 缺少 scopes 段"
      end
      @scope_config = @scopes.fetch(@scope) do
        raise Error, "未知 scope '#{@scope}'；配置中已有：#{@scopes.keys.join(', ')}"
      end

      yard_cfg = @config.fetch('yard')
      @site_dir = File.expand_path(yard_cfg.fetch('output_dir', 'site'), @root)
      @stage_root = File.expand_path(yard_cfg.fetch('stage_dir', 'build'), @root)
      @state_dir = File.expand_path(yard_cfg.fetch('state_dir', 'state'), @root)
      @stage_dir = File.join(@stage_root, @scope)
      @manifest_path = File.join(@state_dir, MANIFEST_NAME)
      @managed_prefix = @config.fetch('managed_prefix', 'attachments')

      demo_repo_root = File.expand_path('../..', __dir__)
      @yard_bin = yard_cfg['bin'] ? File.expand_path(yard_cfg['bin'], @root)
                                  : File.join(demo_repo_root, 'bin', 'yardoc')
    end

    def run
      log "配置文件：#{@config_path}"
      log "发布范围：#{@scope}（#{@scope_config['label']}）"
      raise Error, "找不到 YARD 入口：#{@yard_bin}" unless File.file?(@yard_bin)

      FileUtils.mkdir_p(@state_dir)
      prepare_stage
      generate_yard
      entries = scope_entries
      sync_attachments(entries)
      ref_stats = govern_references
      removed = mirror_to_site

      log '----------------------------------------'
      log "结果：scope=#{@scope}，附件 #{entries.size} 个，" \
          "引用归一化 #{ref_stats[:normalized]} 处，" \
          "移除越权元素 #{ref_stats[:removed_elements]} 个，" \
          "镜像删除旧文件 #{removed.size} 个。"
      ref_stats[:residual].each { |msg| log "  [警告] #{msg}" }
      log "DONE scope=#{@scope}"
      { scope: @scope, entries: entries, ref_stats: ref_stats, removed: removed }
    end

    private

    def log(message)
      puts "[publish:#{@scope}] #{message}"
    end

    def rel_to_root(path)
      path.sub(/\A#{Regexp.escape(@root)}\//, '')
    end

    # 每次范围生成使用全新暂存目录，保证 YARD 这一代页面只包含当前范围对象。
    def prepare_stage
      FileUtils.rm_rf(@stage_dir)
      FileUtils.mkdir_p(@stage_dir)
    end

    # 调用仓库自带 bin/yardoc（其内部会把仓库 lib 加入 LOAD_PATH）。
    def generate_yard
      yard_cfg = @config.fetch('yard')
      args = [RbConfig.ruby, @yard_bin,
              '--charset', yard_cfg.fetch('charset', 'UTF-8')]
      args.concat(['--title', yard_cfg['title']]) if yard_cfg['title'] && !yard_cfg['title'].empty?
      args.concat(['--readme', yard_cfg['readme']]) if yard_cfg['readme'] && !yard_cfg['readme'].empty?
      args.concat(['--output-dir', @stage_dir])
      args << '--no-save' # 每次都是独立进程，不需要在示例目录留下 .yardoc 数据库
      args << '--no-private' if @scope_config['hide_private_objects'] == true

      globs = Array(yard_cfg.fetch('source_globs', []))
      source_files = globs.flat_map { |pattern| Dir.glob(File.join(@root, pattern)) }.sort
      raise Error, "source_globs 未匹配到任何 Ruby 文件：#{globs.join(', ')}" if source_files.empty?
      args.concat(source_files)

      log "调用 YARD：#{File.basename(RbConfig.ruby)} #{File.basename(@yard_bin)} " \
          "#{args[2..].map { |a| a.start_with?(@root) ? rel_to_root(a) : a }.join(' ')}"

      output, status = Open3.capture2e(*args, chdir: @root)
      puts output
      unless status.success?
        raise Error, "yardoc 生成失败（exit=#{status.exitstatus}），见上方输出"
      end
    end

    def all_entries
      @all_entries ||= @config.fetch('asset_groups').flat_map do |group, entries|
        entries.map { |entry| entry.merge('group' => group) }
      end
    end

    def scope_entries
      allowed = Array(@scope_config.fetch('groups'))
      all_entries.select { |entry| allowed.include?(entry['group']) }
    end

    def restricted_entries
      allowed = Array(@scope_config.fetch('groups'))
      all_entries.reject { |entry| allowed.include?(entry['group']) }
    end

    # 阶段 3：按白名单把规范源附件复制进当前范围暂存树。
    def sync_attachments(entries)
      entries.each do |entry|
        source = File.join(@root, entry['source'])
        destination = File.join(@stage_dir, entry['dest'])
        raise Error, "附件规范源不存在：#{entry['source']}" unless File.file?(source)

        FileUtils.mkdir_p(File.dirname(destination))
        FileUtils.cp(source, destination)
        log "附件复制 [#{entry['group']}] #{entry['source']} -> #{entry['dest']}"
      end
      log "附件同步完成：#{entries.size} 个（scope=#{@scope}，受管前缀 #{@managed_prefix}/）"
    end

    # 阶段 4：页面引用治理。
    def govern_references
      strip = @scope_config['strip_out_of_scope_references'] == true
      restricted_dests = restricted_entries.map { |e| e['dest'] }
      known_dests = all_entries.map { |e| e['dest'] }
      stats = { normalized: 0, removed_elements: 0, residual: [] }

      Dir.glob(File.join(@stage_dir, '**', '*.html')).sort.each do |html_file|
        rel_html = html_file.sub(/\A#{Regexp.escape(@stage_dir)}\//, '')
        depth = rel_html.count(File::SEPARATOR)
        prefix = '../' * depth
        content = File.read(html_file, encoding: 'UTF-8')
        original = content.dup

        if strip
          restricted_dests.each do |dest|
            escaped = Regexp.escape(dest)
            # 移除指向范围外附件的完整锚点（含链接文本）。
            content.gsub!(%r{<a\b[^>]*?\bhref\s*=\s*["'](?:\.\./)*#{escaped}(?:[?#][^"']*)?["'][^>]*>.*?</a>}mi) do
              stats[:removed_elements] += 1
              ''
            end
            # 移除指向范围外附件的图片标签。
            content.gsub!(%r{<img\b[^>]*?\bsrc\s*=\s*["'](?:\.\./)*#{escaped}(?:[?#][^"']*)?["'][^>]*?/?>}mi) do
              stats[:removed_elements] += 1
              ''
            end
          end
          # 引用元素被移除后，清理只包裹该引用的空段落/空列表项。
          content.gsub!(%r{<p>\s*</p>}mi, '')
          content.gsub!(%r{<li>\s*</li>}mi, '')
          # 再清理引用被清空后留下的“空标题”：标题文本不含标签，且标题之后
          # 直接是另一个标题或文档容器结束标签（YARD 文档区以 </div> 收尾）。
          # 标题内部用 [^<]* 限定，避免正则回溯跨过后续章节误删正文。
          content.gsub!(%r{<h([1-6])\b[^>]*>[^<]*</h\1>\s*(?=<h[1-6]\b|</div>)}mi, '')
        end

        # 归一化所有受管引用的相对前缀，使根页面与嵌套类页面都能解析到附件。
        content.gsub!(%r{(\b(?:href|src)\s*=\s*)(["'])(.*?)\2}mi) do
          match = Regexp.last_match
          head, quote, url = match[1], match[2], match[3]
          normalized = normalize_managed_url(url, known_dests, prefix)
          if normalized != url
            stats[:normalized] += 1
            "#{head}#{quote}#{normalized}#{quote}"
          else
            match[0]
          end
        end

        if strip
          restricted_dests.each do |dest|
            base_name = File.basename(dest)
            if content.include?(dest) || content.include?(base_name)
              stats[:residual] << "#{rel_html} 仍包含受限引用标记 #{base_name}"
            end
          end
        end

        File.write(html_file, content, encoding: 'UTF-8') if content != original
      end

      log "引用治理：相对路径归一化 #{stats[:normalized]} 处；" \
          "移除范围外引用元素 #{stats[:removed_elements]} 个（strip=#{strip}）"
      stats
    end

    # 把作者书写的各种相对形式（attachments/...、../attachments/...、/attachments/...）
    # 统一改写为“相对当前 HTML 页面深度”的正确前缀 + 标准 dest。
    def normalize_managed_url(url, dests, prefix)
      path = url
      suffix = ''
      if url =~ /\A([^?#]*)([?#].*)\z/
        path = Regexp.last_match(1)
        suffix = Regexp.last_match(2)
      end

      dests.each do |dest|
        escaped = Regexp.escape(dest)
        if path =~ /\A(?:\.\.\/)*#{escaped}\z/ || path =~ /\A\/#{escaped}\z/
          return "#{prefix}#{dest}#{suffix}"
        end
      end
      url
    end

    # 阶段 5：暂存树 -> 共享输出目录的清单镜像与陈旧副本清理。
    def mirror_to_site
      FileUtils.mkdir_p(@site_dir)
      previous_manifest = load_manifest
      desired_files = stage_files
      desired_set = desired_files.to_set

      updated = 0
      desired_files.each do |rel|
        source = File.join(@stage_dir, rel)
        destination = File.join(@site_dir, rel)
        FileUtils.mkdir_p(File.dirname(destination))
        if !File.file?(destination) ||
           Digest::SHA256.file(source).hexdigest != Digest::SHA256.file(destination).hexdigest
          FileUtils.cp(source, destination)
          updated += 1
        end
      end

      removed = []

      # 5a. 清单驱动：上一次发布记录在案、但当前范围不再需要的文件。
      Array(previous_manifest['files']).each do |entry|
        rel = entry.is_a?(Hash) ? entry['path'] : entry
        next if rel.nil? || desired_set.include?(rel)

        path = File.join(@site_dir, rel)
        if File.file?(path)
          File.delete(path)
          removed << rel
        end
      end

      # 5b. 全量扫描兜底：site/ 中任何不在当前期望集合里的文件都删除
      #     （覆盖清单丢失或由旧流程/手工复制进来的受限副本）。
      Find.find(@site_dir) do |path|
        next unless File.file?(path)
        rel = path.sub(/\A#{Regexp.escape(@site_dir)}\//, '')
        next if desired_set.include?(rel)

        File.delete(path)
        removed << rel
      end

      remove_empty_directories(@site_dir)
      removed = removed.uniq.sort

      write_manifest(desired_files)

      log "镜像发布：当前范围文件 #{desired_files.size} 个，其中复制/更新 #{updated} 个到 #{rel_to_root(@site_dir)}/"
      if removed.empty?
        log '镜像清理：未发现陈旧文件'
      else
        log "镜像清理：删除 #{removed.size} 个不属于当前范围的旧副本："
        removed.each { |rel| log "  [removed] #{rel}" }
      end
      removed
    end

    def stage_files
      Find.find(@stage_dir).
        select { |path| File.file?(path) }.
        map { |path| path.sub(/\A#{Regexp.escape(@stage_dir)}\//, '') }.
        sort
    end

    def remove_empty_directories(base)
      directories = []
      Find.find(base) { |path| directories << path if File.directory?(path) }
      directories.sort_by { |path| path.length }.reverse.each do |path|
        Dir.rmdir(path) if path != base && Dir.children(path).empty?
      end
    end

    def load_manifest
      return {} unless File.file?(@manifest_path)

      JSON.parse(File.read(@manifest_path, encoding: 'UTF-8'))
    rescue JSON::ParserError
      log '警告：上一份发布清单无法解析，按空清单处理（全量扫描仍会完成清理）'
      {}
    end

    def write_manifest(desired_files)
      manifest = {
        'scope' => @scope,
        'label' => @scope_config['label'],
        'published_at' => Time.now.utc.iso8601,
        'output_dir' => rel_to_root(@site_dir),
        'file_count' => desired_files.size,
        'files' => desired_files.map do |rel|
          { 'path' => rel,
            'sha256' => Digest::SHA256.file(File.join(@stage_dir, rel)).hexdigest }
        end
      }
      FileUtils.mkdir_p(@state_dir)
      temporary = "#{@manifest_path}.tmp"
      File.write(temporary, JSON.pretty_generate(manifest), encoding: 'UTF-8')
      File.rename(temporary, @manifest_path)
    end
  end

  def self.main(argv)
    config_default = File.join(File.dirname(File.expand_path(__FILE__)), 'publish.yml')
    options = { scope: nil, config: config_default }
    parser = OptionParser.new do |opts|
      opts.banner = '用法：ruby publish.rb --scope internal|public [--config publish.yml]'
      opts.on('-s', '--scope SCOPE', '发布范围（publish.yml 的 scopes 键）') do |value|
        options[:scope] = value
      end
      opts.on('-c', '--config PATH', '发布配置文件路径') do |value|
        options[:config] = File.expand_path(value)
      end
      opts.on('-h', '--help', '显示帮助') do
        puts opts
        exit 0
      end
    end
    parser.parse!(argv)

    scope = options[:scope] || ENV['PUBLISH_SCOPE']
    raise Error, '必须用 --scope internal|public（或环境变量 PUBLISH_SCOPE）指定发布范围' if scope.nil? || scope.empty?

    Publisher.new(options[:config], scope).run
    true
  rescue Error => e
    warn "[publish] 错误：#{e.message}"
    exit 1
  end
end

PublishScopeDemo.main(ARGV) if __FILE__ == $PROGRAM_NAME
