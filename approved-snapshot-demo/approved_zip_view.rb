# frozen_string_literal: true

# ApprovedZipView
#
# A small governance layer on top of rubyzip. A zip archive is exposed as a
# read-only directory view. The view enumeration is the "清册" (inventory):
# real zip members plus the parent directories that are synthesized from
# descendant paths (an archive that only contains `docs/guide.txt` is still
# listed as containing a `docs/` directory).
#
# A review approval is bound to the digest of one complete, frozen view
# manifest. The approval registry is append-only, so old manifests and
# approvals stay queryable after the archive is updated. Every open is
# decided against a *fresh* enumeration of the live archive: the bound view
# digest must reproduce, the requested path must be covered by the frozen
# manifest, and the read-time content fingerprint must match. Any version
# drift (rename, removal or content replacement) fails closed.
#
# This file is both the library (`ApprovedZipView` module) and a small CLI.
# It uses only the Ruby standard library plus the rubyzip checkout shipped in
# the parent directory (`../lib`), so it runs under the task's Ruby 3.3
# feedback environment or a plain Ruby with the repo on the load path.

require 'json'
require 'digest'
require 'fileutils'
require 'time'
require 'optparse'

REPO_LIB = File.expand_path('../lib', __dir__)
$LOAD_PATH.unshift(REPO_LIB) if File.directory?(REPO_LIB)
require 'zip'

module ApprovedZipView
  MANIFEST_SCHEMA = 'azv.manifest/1'
  APPROVAL_SCHEMA = 'azv.approval/1'
  RESULT_SCHEMA = 'azv.open-result/1'
  POLICY_NAME = 'directory-view-snapshot/1'

  DENY_EXIT_CODE = 2
  ERROR_EXIT_CODE = 1

  module_function

  # Canonical JSON with recursively sorted object keys, used for the view
  # digest so that key ordering never changes the identity of a view.
  def canonical_json(value)
    JSON.generate(canonicalize(value))
  end

  def canonicalize(value)
    case value
    when Hash
      value.keys.sort_by(&:to_s).each_with_object({}) do |key, out|
        out[key.to_s] = canonicalize(value[key])
      end
    when Array
      value.map { |item| canonicalize(item) }
    else
      value
    end
  end

  def sha256_hex(bytes)
    Digest::SHA256.hexdigest(bytes)
  end

  # Zip bytes arrive as ASCII-8BIT. Evidence previews must be JSON-safe
  # UTF-8 text: reinterpret valid UTF-8 content and replace any invalid
  # byte sequences rather than letting the JSON generator raise.
  def text_preview(content, max_chars: 2000)
    text = content.to_s.dup.force_encoding(Encoding::UTF_8).scrub
    return text if text.length <= max_chars

    text[0, max_chars] + "\n...[truncated #{text.length - max_chars} chars]"
  end

  # Normalize a caller-supplied view path. View paths are relative, use '/'
  # separators and never contain '..' segments; the gate never extracts
  # anything to the filesystem, but the check keeps the identity space exact.
  def normalize_path(path)
    cleaned = path.to_s.strip.tr('\\', '/')
    cleaned = cleaned.sub(%r{\A\./}, '')
    cleaned = cleaned.sub(%r{\A/+}, '')
    cleaned = cleaned.sub(%r{/+\z}, '') unless cleaned == '/'
    if cleaned.empty? || cleaned == '.'
      raise ArgumentError, 'a member path is required'
    end
    segments = cleaned.split('/')
    if segments.include?('..') || segments.any?(&:empty?)
      raise ArgumentError, "unsafe or invalid member path: #{path.inspect}"
    end
    cleaned
  end

  def write_json(path, object)
    FileUtils.mkdir_p(File.dirname(path))
    File.write(path, JSON.pretty_generate(object) + "\n")
  end

  def read_json(path)
    JSON.parse(File.read(path))
  end

  # Build the immutable inventory (清册) of one zip's read-only directory
  # view. `zip_path` is the path used for reading; `label` is the logical
  # archive name recorded in the manifest (defaults to the basename).
  def build_manifest(zip_path, label: nil, now: Time.now.utc)
    given_path = zip_path.to_s
    zip_path = File.expand_path(given_path)
    raise Errno::ENOENT, "zip archive not found: #{zip_path}" unless File.file?(zip_path)

    container_bytes = File.binread(zip_path)
    files = []
    explicit_directories = {}

    Zip::File.open(zip_path) do |zip_file|
      zip_file.entries.sort_by { |entry| entry.name.to_s }.each do |entry|
        name = entry.name.to_s
        if entry.directory? || name.end_with?('/')
          dir_path = name.sub(%r{/+\z}, '')
          explicit_directories[dir_path] = true
          next
        end

        content = zip_file.read(name)
        files << {
          'path' => name,
          'kind' => 'file',
          'size_bytes' => entry.size,
          'compressed_size_bytes' => entry.compressed_size,
          'crc32' => format('%08x', entry.crc),
          'sha256' => sha256_hex(content),
          'mtime_utc' => entry.time.utc.iso8601
        }
      end
    end

    synthesized = {}
    files.each do |file|
      segments = file['path'].split('/')
      segments[0...-1].each_with_index do |_segment, index|
        dir_path = segments[0..index].join('/')
        synthesized[dir_path] = true unless explicit_directories.key?(dir_path)
      end
    end

    all_directories = (explicit_directories.keys + synthesized.keys).uniq.sort
    directories = all_directories.map do |dir_path|
      descendant_files = files.map { |file| file['path'] }
                              .select { |path| path == dir_path || path.start_with?("#{dir_path}/") }
      immediate_children = descendant_files.map do |path|
        remainder = path[(dir_path.length + 1)..]
        remainder.split('/').first
      end.uniq.sort
      {
        'path' => dir_path,
        'kind' => 'directory',
        'synthesized_from_descendants' => synthesized.key?(dir_path),
        'explicit_zip_directory_entry' => explicit_directories.key?(dir_path),
        'immediate_children' => immediate_children,
        'descendant_files' => descendant_files.sort
      }
    end

    # The view identity is the enumerable directory view itself: the
    # synthesized/real directory nodes and the fingerprint of every real
    # member. The container file name and byte hash are provenance metadata
    # only — a byte-identical directory view reached through another archive
    # file name is the same approved view version.
    identity = {
      'directories' => directories.map do |dir|
        { 'path' => dir['path'], 'synthesized_from_descendants' => dir['synthesized_from_descendants'] }
      end,
      'files' => files.map do |file|
        {
          'path' => file['path'],
          'size_bytes' => file['size_bytes'],
          'crc32' => file['crc32'],
          'sha256' => file['sha256']
        }
      end
    }
    view_digest = "sha256:#{sha256_hex(canonical_json(identity))}"

    {
      'schema' => MANIFEST_SCHEMA,
      'manifest_id' => view_digest,
      'view_digest' => view_digest,
      'enumerated_at_utc' => now.utc.iso8601,
      'archive' => {
        'logical_name' => label || File.basename(zip_path),
        'zip_path_as_given' => given_path,
        'absolute_path' => zip_path,
        'container_sha256' => sha256_hex(container_bytes),
        'container_size_bytes' => container_bytes.bytesize
      },
      'directory_count' => directories.length,
      'file_count' => files.length,
      'directories' => directories,
      'files' => files,
      'view_identity' => identity
    }
  end

  # Append-only approval registry backed by a directory:
  #   manifests/<digest>.json   immutable frozen view inventories
  #   approvals/<id>.json       immutable approval records
  #   approvals.jsonl           append-only index of every approval
  class ApprovalStore
    attr_reader :root, :jsonl_path

    def initialize(root)
      @root = File.expand_path(root)
      @manifests_dir = File.join(@root, 'manifests')
      @approvals_dir = File.join(@root, 'approvals')
      FileUtils.mkdir_p(@manifests_dir)
      FileUtils.mkdir_p(@approvals_dir)
      @jsonl_path = File.join(@root, 'approvals.jsonl')
    end

    def self.digest_key(view_digest)
      view_digest.delete_prefix('sha256:')
    end

    def manifest_file(view_digest)
      File.join(@manifests_dir, "#{ApprovalStore.digest_key(view_digest)}.json")
    end

    def approval_file(approval_id)
      File.join(@approvals_dir, "#{approval_id}.json")
    end

    def save_manifest!(manifest)
      path = manifest_file(manifest['view_digest'])
      ApprovedZipView.write_json(path, manifest) unless File.file?(path)
      path
    end

    def approve!(manifest, approver:, note: '', approved_at: Time.now.utc)
      digest_key = ApprovalStore.digest_key(manifest['view_digest'])
      approval_id = "apv-#{digest_key[0, 16]}"
      record = {
        'schema' => APPROVAL_SCHEMA,
        'record_type' => 'review_approval',
        'approval_id' => approval_id,
        'decision' => 'approved',
        'approver' => approver,
        'approved_at_utc' => approved_at.utc.iso8601,
        'policy' => {
          'name' => POLICY_NAME,
          'binding' => 'the complete enumerated directory view at approval time, ' \
                       'including parent directories synthesized from descendant paths',
          'bound_view_digest' => manifest['view_digest'],
          'read_authorization' => [
            'a fresh enumeration of the live archive must reproduce the bound view digest',
            'the requested member path must exist in the frozen manifest file list',
            'the read-time content sha256 must equal the frozen member sha256'
          ],
          'on_view_drift' => 'deny and retain the stale approval for audit'
        },
        'archive_logical_name' => manifest.fetch('archive')['logical_name'],
        'manifest_ref' => "manifests/#{digest_key}.json",
        'note' => note,
        'manifest' => manifest
      }

      ApprovedZipView.write_json(approval_file(approval_id), record)
      File.open(@jsonl_path, 'a') do |file|
        file.write(JSON.generate(record) + "\n")
      end
      save_manifest!(manifest)
      record
    end

    def find_approval(approval_id)
      path = approval_file(approval_id)
      return ApprovedZipView.read_json(path) if File.file?(path)

      all_approvals.find { |record| record['approval_id'] == approval_id }
    end

    def all_approvals
      return [] unless File.file?(@jsonl_path)

      File.readlines(@jsonl_path, chomp: true)
          .reject(&:empty?)
          .map { |line| JSON.parse(line) }
    end

    def find_manifest(view_digest)
      path = manifest_file(view_digest.start_with?('sha256:') ? view_digest : "sha256:#{view_digest}")
      File.file?(path) ? ApprovedZipView.read_json(path) : nil
    end

    def query_summary
      {
        'store_root' => @root,
        'approval_count' => all_approvals.length,
        'approvals' => all_approvals.map do |record|
          {
            'approval_id' => record['approval_id'],
            'approver' => record['approver'],
            'approved_at_utc' => record['approved_at_utc'],
            'decision' => record['decision'],
            'bound_view_digest' => record['policy']['bound_view_digest'],
            'archive_logical_name' => record['archive_logical_name'],
            'manifest_ref' => record['manifest_ref']
          }
        end,
        'manifests' => Dir.children(@manifests_dir).sort
      }
    end
  end

  # Decision codes are stable strings consumed by the scenario verdict and
  # any external checker.
  module Reasons
    UNKNOWN_APPROVAL = 'UNKNOWN_APPROVAL'
    ALLOWED = 'APPROVED_VIEW_VERSION_MATCH'
    RENAMED_OR_REMOVED = 'STALE_APPROVAL_MEMBER_RENAMED_OR_REMOVED'
    NOT_IN_APPROVED_VIEW = 'STALE_APPROVAL_PATH_NOT_IN_APPROVED_VIEW'
    CONTENT_REPLACED = 'STALE_APPROVAL_MEMBER_CONTENT_REPLACED'
    VIEW_DRIFT = 'STALE_APPROVAL_VIEW_VERSION_MISMATCH'
    PATH_NOT_COVERED = 'PATH_NOT_COVERED_BY_APPROVAL'
    IDENTITY_MISMATCH = 'READ_TIME_IDENTITY_MISMATCH'
  end

  # The read gate. Every decision is produced by re-enumerating the archive
  # named by the request (the read target) and comparing it with the frozen
  # view bound to the approval.
  class Gate
    def self.open_member(store, approval_id, zip_path, requested_path,
                         case_id:, target_role: nil, save_bytes_dir: nil)
      decided_at = Time.now.utc
      result = {
        'schema' => RESULT_SCHEMA,
        'case_id' => case_id,
        'decided_at_utc' => decided_at.iso8601,
        'approval_id' => approval_id,
        'target' => { 'zip_path' => zip_path, 'role' => target_role },
        'requested_path' => requested_path.to_s,
        'allowed' => false,
        'decision' => 'deny',
        'reason_code' => nil,
        'reason_zh' => nil,
        'checks' => {},
        'opened' => nil
      }

      approval = store.find_approval(approval_id)
      if approval.nil?
        result['reason_code'] = Reasons::UNKNOWN_APPROVAL
        result['reason_zh'] = "批准记录 #{approval_id} 不存在；拒绝打开。"
        return result
      end

      frozen_manifest = approval.fetch('manifest')
      path = ApprovedZipView.normalize_path(requested_path)
      result['requested_path'] = path

      current_manifest = ApprovedZipView.build_manifest(zip_path)
      approved_file = frozen_manifest['files'].find { |file| file['path'] == path }
      current_file = current_manifest['files'].find { |file| file['path'] == path }

      view_match = frozen_manifest['view_digest'] == current_manifest['view_digest']
      fingerprint_match = !approved_file.nil? && !current_file.nil? &&
                          approved_file['sha256'] == current_file['sha256']

      result['checks'] = {
        'approver' => approval['approver'],
        'bound_view_digest' => frozen_manifest['view_digest'],
        'current_view_digest' => current_manifest['view_digest'],
        'view_version_match' => view_match,
        'path_in_frozen_manifest' => !approved_file.nil?,
        'path_in_current_enumeration' => !current_file.nil?,
        'approved_sha256' => approved_file && approved_file['sha256'],
        'current_sha256' => current_file && current_file['sha256'],
        'read_time_fingerprint_match' => fingerprint_match
      }

      authorized = view_match && !approved_file.nil? && !current_file.nil? && fingerprint_match
      if authorized
        content = Zip::File.open(zip_path) { |zip_file| zip_file.read(path) }
        actual_sha = ApprovedZipView.sha256_hex(content)
        if actual_sha != current_file['sha256']
          result['reason_code'] = Reasons::IDENTITY_MISMATCH
          result['reason_zh'] = '读回内容的指纹与实时枚举不一致；拒绝交付。'
          return result
        end

        saved_as = nil
        if save_bytes_dir
          FileUtils.mkdir_p(save_bytes_dir)
          safe_name = "#{case_id}__#{path.tr('/', '__')}"
          saved_as = File.join(save_bytes_dir, safe_name)
          File.binwrite(saved_as, content)
        end

        result['allowed'] = true
        result['decision'] = 'allow'
        result['reason_code'] = Reasons::ALLOWED
        result['reason_zh'] = '实时枚举复现了批准绑定的目录视图版本，且成员路径与读时指纹一致，放行打开。'
        result['opened'] = {
          'path' => path,
          'bytes' => content.bytesize,
          'sha256' => actual_sha,
          'crc32' => current_file['crc32'],
          'saved_as' => saved_as,
          'content_preview' => ApprovedZipView.text_preview(content)
        }
      else
        result['reason_code'] = denial_code(view_match, approved_file, current_file)
        result['reason_zh'] = denial_message(result['reason_code'], path)
      end

      result
    end

    def self.denial_code(view_match, approved_file, current_file)
      return Reasons::PATH_NOT_COVERED if view_match && approved_file.nil?

      unless view_match
        if !approved_file.nil? && current_file.nil?
          return Reasons::RENAMED_OR_REMOVED
        end
        if approved_file.nil? && !current_file.nil?
          return Reasons::NOT_IN_APPROVED_VIEW
        end
        if !approved_file.nil? && !current_file.nil? &&
           approved_file['sha256'] != current_file['sha256']
          return Reasons::CONTENT_REPLACED
        end
        return Reasons::VIEW_DRIFT
      end

      Reasons::IDENTITY_MISMATCH
    end

    def self.denial_message(code, path)
      case code
      when Reasons::RENAMED_OR_REMOVED
        "当前目录视图已换版：旧清册中的成员 `#{path}` 在新枚举里已不存在（改名或移除）。" \
          '旧批准绑定的是当时那份视图，不能用于打开已被换掉的成员。'
      when Reasons::NOT_IN_APPROVED_VIEW
        "请求的 `#{path}` 不在批准时冻结的旧清册中（典型为改名后的新路径）；" \
          '旧批准不覆盖新视图里的成员。'
      when Reasons::CONTENT_REPLACED
        "成员 `#{path}` 路径仍在，但读时内容指纹与批准清册不同（内容已被替换）；拒绝打开。"
      when Reasons::VIEW_DRIFT
        '实时枚举的视图摘要与批准绑定的视图摘要不一致（归档已更新）；旧批准对当前视图失效。'
      when Reasons::PATH_NOT_COVERED
        "路径 `#{path}` 不在该批准覆盖的清册范围内；拒绝打开。"
      when Reasons::IDENTITY_MISMATCH
        "成员 `#{path}` 的读时身份校验失败；拒绝打开。"
      else
        '授权校验未通过；拒绝打开。'
      end
    end
  end

  # --- Fixture construction and the separate rename update process ---------

  FIXTURE_FILES = {
    'README.md' => <<~TEXT,
      # 小归档示例 / Tiny approved-view archive

      这是一个只有几项的只读归档，用于演示“目录视图批准快照”。
      This archive contains only ordinary file members; parent directories
      such as `docs/` and `assets/` are synthesized from descendant paths.

      version: 1
    TEXT
    'VERSION' => "1.0.0\n",
    'docs/guide.txt' => <<~TEXT,
      审阅指南（v1，批准时的成员）
      Review guide at approval time (v1).

      member_path: docs/guide.txt
      content_marker: guide-v1-unchanged-on-rename
      本文件在随后的更新过程中被改名为 docs/guide-renamed.txt，内容保持不变。
    TEXT
    'docs/notes/todo.txt' => <<~TEXT,
      待办 / notes
      - 枚举时合成父目录 docs 与 docs/notes。
      - 批准绑定整份视图摘要，而不是只记文件名。
    TEXT
    'assets/logo.svg' => <<~SVG
      <svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32">
        <rect width="32" height="32" rx="6" fill="#2f6f4f"/>
        <path d="M8 16l5 5 11-12" stroke="#ffffff" stroke-width="3" fill="none"/>
      </svg>
    SVG
  }.freeze

  def self.create_fixture_archive(zip_path)
    zip_path = File.expand_path(zip_path)
    FileUtils.mkdir_p(File.dirname(zip_path))
    FileUtils.rm_f(zip_path)
    Zip::OutputStream.open(zip_path) do |zos|
      FIXTURE_FILES.each do |name, content|
        zos.put_next_entry(name)
        zos.write(content)
      end
    end
    {
      'ok' => true,
      'command' => 'create-v1',
      'zip_path' => zip_path,
      'container_sha256' => sha256_hex(File.binread(zip_path)),
      'members' => FIXTURE_FILES.keys.sort
    }
  end

  # The "other update process": rename one real member in place through
  # rubyzip's Zip::File#rename. On block close rubyzip commits via an
  # atomic replace of the archive; only real entries change, while the
  # synthesized parent directories are recomputed on the next enumeration.
  def self.rename_member(zip_path, from_path, to_path)
    zip_path = File.expand_path(zip_path)
    from = normalize_path(from_path)
    to = normalize_path(to_path)
    raise ArgumentError, 'rename source and destination must differ' if from == to

    before = Zip::File.open(zip_path) { |zf| zf.entries.map(&:name).sort }
    Zip::File.open(zip_path) do |zf|
      zf.rename(from, to)
    end
    after = Zip::File.open(zip_path) { |zf| zf.entries.map(&:name).sort }
    {
      'ok' => true,
      'command' => 'update-rename',
      'zip_path' => zip_path,
      'rename' => { 'from' => from, 'to' => to },
      'entries_before' => before,
      'entries_after' => after,
      'old_member_present' => after.include?(from),
      'new_member_present' => after.include?(to),
      'container_sha256' => sha256_hex(File.binread(zip_path))
    }
  end

  # --- CLI -----------------------------------------------------------------

  def self.emit(object, io = $stdout)
    io.puts(JSON.generate(object))
  end

  def self.run_cli(argv)
    command = argv.shift
    options = {}
    parser = OptionParser.new do |opts|
      opts.on('--zip PATH') { |v| options[:zip] = v }
      opts.on('--manifest PATH') { |v| options[:manifest] = v }
      opts.on('--store DIR') { |v| options[:store] = v }
      opts.on('--out PATH') { |v| options[:out] = v }
      opts.on('--approval ID') { |v| options[:approval] = v }
      opts.on('--path MEMBER') { |v| options[:path] = v }
      opts.on('--approver NAME') { |v| options[:approver] = v }
      opts.on('--note TEXT') { |v| options[:note] = v }
      opts.on('--from PATH') { |v| options[:from] = v }
      opts.on('--to PATH') { |v| options[:to] = v }
      opts.on('--case ID') { |v| options[:case] = v }
      opts.on('--target-role LABEL') { |v| options[:target_role] = v }
      opts.on('--save-bytes DIR') { |v| options[:save_bytes] = v }
      opts.on('--digest DIGEST') { |v| options[:digest] = v }
      opts.on('-h', '--help') { puts opts; exit 0 }
    end
    parser.parse!(argv)

    case command
    when 'create-v1'
      raise OptionParser::MissingArgument, '--zip' unless options[:zip]
      payload = create_fixture_archive(options[:zip])
      emit(payload)
    when 'update-rename'
      raise OptionParser::MissingArgument, '--zip/--from/--to' unless options[:zip] && options[:from] && options[:to]
      payload = rename_member(options[:zip], options[:from], options[:to])
      emit(payload)
    when 'enumerate'
      raise OptionParser::MissingArgument, '--zip' unless options[:zip]
      manifest = build_manifest(options[:zip])
      if options[:out]
        write_json(options[:out], manifest)
        emit('ok' => true, 'command' => 'enumerate', 'out' => File.expand_path(options[:out]),
             'manifest_id' => manifest['view_digest'],
             'file_count' => manifest['file_count'],
             'directory_paths' => manifest['directories'].map { |d| d['path'] })
      else
        emit(manifest)
      end
    when 'approve'
      raise OptionParser::MissingArgument, '--manifest/--store' unless options[:manifest] && options[:store]
      manifest = read_json(options[:manifest])
      store = ApprovalStore.new(options[:store])
      record = store.approve!(manifest, approver: options[:approver] || 'reviewer@local',
                              note: options[:note] || '')
      if options[:out]
        write_json(options[:out], record)
      end
      emit('ok' => true, 'command' => 'approve',
           'approval_id' => record['approval_id'],
           'bound_view_digest' => record['policy']['bound_view_digest'],
           'approval_file' => store.approval_file(record['approval_id']),
           'manifest_file' => store.manifest_file(record['policy']['bound_view_digest']),
           'record_out' => options[:out] && File.expand_path(options[:out]))
    when 'query'
      raise OptionParser::MissingArgument, '--store' unless options[:store]
      store = ApprovalStore.new(options[:store])
      if options[:approval]
        record = store.find_approval(options[:approval])
        emit(record || { 'ok' => false, 'error' => 'approval not found', 'approval_id' => options[:approval] })
      elsif options[:digest]
        manifest = store.find_manifest(options[:digest])
        emit(manifest || { 'ok' => false, 'error' => 'manifest not found', 'digest' => options[:digest] })
      else
        emit(store.query_summary)
      end
    when 'open'
      raise OptionParser::MissingArgument, '--zip/--store/--approval/--path' unless
        options[:zip] && options[:store] && options[:approval] && options[:path]
      store = ApprovalStore.new(options[:store])
      result = Gate.open_member(
        store, options[:approval], options[:zip], options[:path],
        case_id: options[:case] || 'open',
        target_role: options[:target_role],
        save_bytes_dir: options[:save_bytes]
      )
      if options[:out]
        write_json(options[:out], result)
      end
      emit(result) unless options[:out]
      exit(result['allowed'] ? 0 : DENY_EXIT_CODE)
    else
      warn "Unknown command: #{command.inspect}"
      warn <<~HELP
        Usage: approved_zip_view.rb <command> [options]
          create-v1   --zip PATH
          update-rename --zip PATH --from OLD --to NEW
          enumerate   --zip PATH [--out MANIFEST.json]
          approve     --manifest MANIFEST.json --store DIR [--approver NAME] [--note TEXT] [--out RECORD.json]
          query       --store DIR [--approval ID | --digest DIGEST]
          open        --zip PATH --store DIR --approval ID --path MEMBER [--case ID] [--target-role LABEL] [--out RESULT.json] [--save-bytes DIR]
      HELP
      exit ERROR_EXIT_CODE
    end
  rescue SystemExit
    raise
  rescue StandardError => e
    emit('ok' => false, 'error' => e.class.name, 'message' => e.message,
         'backtrace' => e.backtrace&.first(8))
    exit ERROR_EXIT_CODE
  end
end

if __FILE__ == $PROGRAM_NAME
  ApprovedZipView.run_cli(ARGV)
end
