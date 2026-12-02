# frozen_string_literal: true

# End-to-end scenario driver for FB-20261203-WORK-57114.
#
# It runs the whole "approved snapshot of a virtual archive directory"
# story as separate CLI processes (each phase is a real tool invocation),
# collects a transcript, and writes the three delivery artifacts:
#
#   evidence/old-manifest-v1.json   旧清册 — the frozen inventory approved once
#   evidence/new-enumeration-v2.json 新枚举 — enumeration after the rename update
#   evidence/open-results.json      实际打开结果 — every open decision + evidence
#
# It also writes evidence/scenario-verdict.json with machine-checked
# assertions and exits non-zero if the security property does not hold.
#
# Usage:
#   ruby approved-snapshot-demo/run_scenario.rb
#   sh .feedback/ruby-env.sh ruby approved-snapshot-demo/run_scenario.rb

require 'json'
require 'fileutils'
require 'open3'
require 'rbconfig'
require 'digest'
require 'time'

DEMO_DIR = __dir__
WORKSPACE = File.expand_path('..', DEMO_DIR)
TOOL = File.join(DEMO_DIR, 'approved_zip_view.rb')
EVIDENCE = File.join(DEMO_DIR, 'evidence')
ARCHIVES = File.join(EVIDENCE, 'archives')
STORE = File.join(EVIDENCE, 'approval-store')
OPEN_CASES = File.join(EVIDENCE, 'open-cases')
OPENED = File.join(EVIDENCE, 'opened')

REL_EVIDENCE = 'approved-snapshot-demo/evidence'
REL_TOOL = 'approved-snapshot-demo/approved_zip_view.rb'
LIVE_ZIP_REL = "#{REL_EVIDENCE}/archives/archive.zip"
V1_ZIP_REL = "#{REL_EVIDENCE}/archives/archive-v1.zip"
OLD_MANIFEST_REL = "#{REL_EVIDENCE}/old-manifest-v1.json"
NEW_ENUM_REL = "#{REL_EVIDENCE}/new-enumeration-v2.json"
APPROVAL_V1_REL = "#{REL_EVIDENCE}/approval-v1.json"
APPROVAL_V2_REL = "#{REL_EVIDENCE}/approval-v2.json"
OPEN_RESULTS_REL = "#{REL_EVIDENCE}/open-results.json"
VERDICT_REL = "#{REL_EVIDENCE}/scenario-verdict.json"
TRANSCRIPT_REL = "#{REL_EVIDENCE}/run-transcript.txt"
REGISTRY_QUERY_REL = "#{REL_EVIDENCE}/registry-query.json"

RENAME_FROM = 'docs/guide.txt'
RENAME_TO = 'docs/guide-renamed.txt'
APPROVER = 'reviewer.lin@example.local (审阅批准人)'

TRANSCRIPT_LINES = []
CHECKS = []

def log(line = '')
  puts line
  TRANSCRIPT_LINES << line
end

def record_check(id, description, expected, actual, passed)
  CHECKS << {
    'id' => id,
    'description' => description,
    'expected' => expected,
    'actual' => actual,
    'pass' => passed ? true : false
  }
  mark = passed ? 'PASS' : 'FAIL'
  log "  [#{mark}] #{id}: #{description} (expected=#{expected.inspect}, actual=#{actual.inspect})"
  passed
end

def run_cli(label, args, expect_exit: 0)
  cmd = [RbConfig.ruby, TOOL] + args
  display = [RbConfig.ruby, REL_TOOL] + args.map { |a| a.is_a?(String) && a.include?(' ') ? a.inspect : a }
  log ''
  log "----- #{label} -----"
  log "$ #{display.join(' ')}"
  env = { 'RUBYLIB' => [File.join(WORKSPACE, 'lib'), ENV['RUBYLIB']].compact.join(File::PATH_SEPARATOR) }
  stdout, stderr, status = Open3.capture3(env, *cmd, chdir: WORKSPACE)
  log "[exit=#{status.exitstatus}]"
  log stdout.rstrip unless stdout.empty?
  log "STDERR: #{stderr.rstrip}" unless stderr.empty?
  if expect_exit && status.exitstatus != expect_exit
    raise "CLI #{label} exited #{status.exitstatus}, expected #{expect_exit}\n#{stderr}"
  end
  { stdout: stdout, stderr: stderr, exit: status.exitstatus }
end

def run_shell_phase(label, command_text, &block)
  log ''
  log "----- #{label} -----"
  log "$ #{command_text}"
  block.call
end

def read_json_rel(path_rel)
  JSON.parse(File.read(File.join(WORKSPACE, path_rel)))
end

def sha256_file(path)
  Digest::SHA256.file(path).hexdigest
end

started_at = Time.now.utc
log '======================================================================'
log 'ApprovedZipView scenario — 虚拟归档目录的已批准快照'
log "question_id: FB-20261203-WORK-57114 / uid 57114"
log "started_at_utc: #{started_at.iso8601}"
log "ruby: #{RUBY_VERSION} (#{RbConfig.ruby})"
log "workspace: #{WORKSPACE}"
log '======================================================================'

# Clean previous generated evidence so the delivery is a fresh, reproducible run.
FileUtils.rm_rf(EVIDENCE)
FileUtils.mkdir_p([ARCHIVES, STORE, OPEN_CASES, OPENED])
log "prepared clean evidence directory: #{REL_EVIDENCE}/"

# Phase 1 — build the small archive with only ordinary nested members.
run_cli('Phase 1 · 构建只有几项的小归档 v1（无显式目录条目）',
        ['create-v1', '--zip', LIVE_ZIP_REL])

# Phase 2 — enumerate the v1 directory view -> 旧清册.
enum_v1 = run_cli('Phase 2 · 枚举 v1 目录视图，生成旧清册',
                  ['enumerate', '--zip', LIVE_ZIP_REL, '--out', OLD_MANIFEST_REL])
old_manifest = read_json_rel(OLD_MANIFEST_REL)
v1_digest = old_manifest['view_digest']
v1_dirs = old_manifest['directories'].map { |d| d['path'] }
v1_files = old_manifest['files'].map { |f| f['path'] }
log "旧清册 view_digest=#{v1_digest}"
log "旧清册目录节点: #{v1_dirs.inspect}"
log "旧清册真实成员: #{v1_files.inspect}"

record_check(
  'v1-small-archive',
  '归档只有少量真实成员（5 项）',
  5, old_manifest['file_count'], old_manifest['file_count'] == 5
)
synthesized = old_manifest['directories'].select { |d| d['synthesized_from_descendants'] }.map { |d| d['path'] }
record_check(
  'v1-synthesized-parents',
  '列表包含由后代路径合成的父目录 docs / docs/notes / assets，且无显式目录条目',
  %w[assets docs docs/notes], synthesized.sort,
  synthesized.sort == %w[assets docs docs/notes] &&
    old_manifest['directories'].all? { |d| !d['explicit_zip_directory_entry'] }
)
guide_v1 = old_manifest['files'].find { |f| f['path'] == RENAME_FROM }
record_check(
  'v1-rename-target-present',
  '待改名成员 docs/guide.txt 在旧清册中且有内容指纹',
  true, !guide_v1.nil? && !guide_v1['sha256'].nil?, !guide_v1.nil?
)

# Phase 3 — approve the one v1 list; approval is bound to the view digest.
run_cli('Phase 3 · 审阅批准旧清册一次（批准绑定当时目录视图）',
        ['approve', '--manifest', OLD_MANIFEST_REL, '--store', "#{REL_EVIDENCE}/approval-store",
         '--approver', APPROVER,
         '--note', '批准 v1 虚拟目录视图（含合成父目录）；仅对该 view_digest 版本有效',
         '--out', APPROVAL_V1_REL])
approval_v1 = read_json_rel(APPROVAL_V1_REL)
apv1 = approval_v1['approval_id']
record_check(
  'approval-v1-bound-to-view',
  '批准记录的绑定摘要等于旧清册 view_digest',
  v1_digest, approval_v1['policy']['bound_view_digest'],
  approval_v1['policy']['bound_view_digest'] == v1_digest
)

# Phase 4 — positive baseline: the fresh approval opens the approved member.
run_cli('Phase 4 · 用 v1 批准在更新前打开 docs/guide.txt（基线放行）',
        ['open', '--zip', LIVE_ZIP_REL, '--store', "#{REL_EVIDENCE}/approval-store",
         '--approval', apv1, '--path', RENAME_FROM,
         '--case', 'O1-v1-approval-before-update', '--target-role', 'live-archive@v1-before-update',
         '--out', "#{REL_EVIDENCE}/open-cases/O1.json", '--save-bytes', "#{REL_EVIDENCE}/opened"],
        expect_exit: 0)
o1 = read_json_rel("#{REL_EVIDENCE}/open-cases/O1.json")
record_check('O1-allowed-baseline', '批准后、更新前，旧批准打开已批准成员应放行',
             true, o1['allowed'], o1['allowed'] == true && o1['reason_code'] == 'APPROVED_VIEW_VERSION_MATCH')
record_check('O1-content-identity', 'O1 实际打开内容的 sha256 与旧清册一致',
             guide_v1['sha256'], o1['opened']&.[]('sha256'),
             o1['opened']&.[]('sha256') == guide_v1['sha256'])

# Phase 5 — preserve the exact approved archive bytes as the versioned v1.
run_shell_phase('Phase 5 · 保留批准时的归档版本 archive-v1.zip（旧版本可追溯）',
               "cp #{LIVE_ZIP_REL} #{V1_ZIP_REL}") do
  FileUtils.cp(File.join(WORKSPACE, LIVE_ZIP_REL), File.join(WORKSPACE, V1_ZIP_REL))
end
v1_copy_sha = sha256_file(File.join(WORKSPACE, V1_ZIP_REL))
live_v1_sha = sha256_file(File.join(WORKSPACE, LIVE_ZIP_REL))
record_check('preserved-v1-bytes', '保留的 v1 副本与批准时 live 归档字节一致',
             live_v1_sha, v1_copy_sha, v1_copy_sha == live_v1_sha)

# Phase 6 — a SEPARATE update process renames the member in place.
run_cli('Phase 6 · 另一个更新过程：把 docs/guide.txt 改名为 docs/guide-renamed.txt',
        ['update-rename', '--zip', LIVE_ZIP_REL, '--from', RENAME_FROM, '--to', RENAME_TO])

# Phase 7 — enumerate the new view -> 新枚举.
run_cli('Phase 7 · 改名后重新枚举，生成新枚举',
        ['enumerate', '--zip', LIVE_ZIP_REL, '--out', NEW_ENUM_REL])
new_enum = read_json_rel(NEW_ENUM_REL)
v2_digest = new_enum['view_digest']
v2_files = new_enum['files'].map { |f| f['path'] }
v2_dirs = new_enum['directories'].map { |d| d['path'] }
log "新枚举 view_digest=#{v2_digest}"
log "新枚举目录节点: #{v2_dirs.inspect}"
log "新枚举真实成员: #{v2_files.inspect}"

renamed = new_enum['files'].find { |f| f['path'] == RENAME_TO }
record_check('rename-result', '更新后旧路径消失、新路径出现，且为纯改名（内容指纹不变）',
             { old_absent: true, new_present: true, content_same: true },
             { old_absent: !v2_files.include?(RENAME_FROM), new_present: v2_files.include?(RENAME_TO),
               content_same: renamed && renamed['sha256'] == guide_v1['sha256'] },
             !v2_files.include?(RENAME_FROM) && v2_files.include?(RENAME_TO) &&
               renamed['sha256'] == guide_v1['sha256'])
record_check('v2-synthesized-parents-still-listed',
             '改名后合成父目录 docs 仍由新后代路径合成，旧清册中的目录视图仍可查',
             %w[assets docs docs/notes], v2_dirs.sort, v2_dirs.sort == %w[assets docs docs/notes])
record_check('view-digest-changed', '两次目录视图摘要不同（版本已变化）',
             'different', { v1: v1_digest, v2: v2_digest }, v1_digest != v2_digest)

# Phase 8 — approve the new enumeration once (the new review cycle).
run_cli('Phase 8 · 对新枚举重新批准（新的批准绑定 v2 视图）',
        ['approve', '--manifest', NEW_ENUM_REL, '--store', "#{REL_EVIDENCE}/approval-store",
         '--approver', APPROVER,
         '--note', '批准改名后的 v2 目录视图；旧 apv-v1 保持可查但对当前视图失效',
         '--out', APPROVAL_V2_REL])
approval_v2 = read_json_rel(APPROVAL_V2_REL)
apv2 = approval_v2['approval_id']
record_check('approval-v2-bound-to-new-view', '新批准绑定新枚举摘要',
             v2_digest, approval_v2['policy']['bound_view_digest'],
             approval_v2['policy']['bound_view_digest'] == v2_digest && apv2 != apv1)

# Phase 9 — the decisive open matrix against the changed archive.
open_cases = [
  {
    id: 'O2-stale-approval-old-path-after-rename',
    label: '★ 旧批准 + 当前(v2)归档 + 旧成员路径 docs/guide.txt（已改名）',
    approval: apv1, zip: LIVE_ZIP_REL, path: RENAME_FROM, role: 'live-archive@v2-after-rename',
    expect_exit: 2, expect_allow: false, expect_code: 'STALE_APPROVAL_MEMBER_RENAMED_OR_REMOVED'
  },
  {
    id: 'O3-stale-approval-new-path',
    label: '旧批准 + 当前(v2)归档 + 改名后的新路径 docs/guide-renamed.txt',
    approval: apv1, zip: LIVE_ZIP_REL, path: RENAME_TO, role: 'live-archive@v2-after-rename',
    expect_exit: 2, expect_allow: false, expect_code: 'STALE_APPROVAL_PATH_NOT_IN_APPROVED_VIEW'
  },
  {
    id: 'O4-old-approval-preserved-v1-archive',
    label: '旧批准 + 保留的 v1 旧版本归档 + 旧路径（版本一致的审计性打开）',
    approval: apv1, zip: V1_ZIP_REL, path: RENAME_FROM, role: 'preserved-approved-version-v1',
    expect_exit: 0, expect_allow: true, expect_code: 'APPROVED_VIEW_VERSION_MATCH', save_bytes: true
  },
  {
    id: 'O5-new-approval-v2-renamed-member',
    label: '新批准(v2) + 当前(v2)归档 + 改名后的成员',
    approval: apv2, zip: LIVE_ZIP_REL, path: RENAME_TO, role: 'live-archive@v2-after-rename',
    expect_exit: 0, expect_allow: true, expect_code: 'APPROVED_VIEW_VERSION_MATCH', save_bytes: true
  },
  {
    id: 'O6-new-approval-v2-old-path',
    label: '新批准(v2) + 当前(v2)归档 + 已不存在的旧路径（同一视图版本内路径不在清册）',
    approval: apv2, zip: LIVE_ZIP_REL, path: RENAME_FROM, role: 'live-archive@v2-after-rename',
    expect_exit: 2, expect_allow: false, expect_code: 'PATH_NOT_COVERED_BY_APPROVAL'
  }
]

case_results = []
open_cases.each do |case_spec|
  args = ['open', '--zip', case_spec[:zip], '--store', "#{REL_EVIDENCE}/approval-store",
          '--approval', case_spec[:approval], '--path', case_spec[:path],
          '--case', case_spec[:id], '--target-role', case_spec[:role],
          '--out', "#{REL_EVIDENCE}/open-cases/#{case_spec[:id]}.json"]
  args += ['--save-bytes', "#{REL_EVIDENCE}/opened"] if case_spec[:save_bytes]
  run_cli(case_spec[:label], args, expect_exit: case_spec[:expect_exit])
  result = read_json_rel("#{REL_EVIDENCE}/open-cases/#{case_spec[:id]}.json")
  case_results << result
  checks_passed = result['allowed'] == case_spec[:expect_allow] &&
                  result['reason_code'] == case_spec[:expect_code]
  record_check(
    case_spec[:id],
    case_spec[:label],
    { allowed: case_spec[:expect_allow], reason_code: case_spec[:expect_code], exit: case_spec[:expect_exit] },
    { allowed: result['allowed'], reason_code: result['reason_code'] },
    checks_passed
  )
end

# The headline security property stated by the task.
headline = case_results.find { |r| r['case_id'] == 'O2-stale-approval-old-path-after-rename' }
record_check(
  'headline-old-approval-cannot-open-replaced-member',
  '版本变化后，旧批准不得打开已换掉（改名）的成员 —— O2 必须拒绝且原因为改名/移除',
  'deny / STALE_APPROVAL_MEMBER_RENAMED_OR_REMOVED',
  "#{headline['decision']} / #{headline['reason_code']}",
  headline['allowed'] == false &&
    headline['reason_code'] == 'STALE_APPROVAL_MEMBER_RENAMED_OR_REMOVED'
)

# Phase 10 — old list and old approval remain queryable from the registry.
run_cli('Phase 10 · 旧清册与旧批准在变更后仍可查询（append-only 注册表）',
        ['query', '--store', "#{REL_EVIDENCE}/approval-store"])
query_stdout = run_cli('Phase 10b · 查询 apv-v1 批准记录',
                       ['query', '--store', "#{REL_EVIDENCE}/approval-store", '--approval', apv1])
apv1_query = JSON.parse(query_stdout[:stdout])
query_digest = run_cli('Phase 10c · 按旧摘要查询冻结清册',
                       ['query', '--store', "#{REL_EVIDENCE}/approval-store", '--digest', v1_digest])
old_manifest_query = JSON.parse(query_digest[:stdout])
File.write(File.join(WORKSPACE, REGISTRY_QUERY_REL),
           JSON.pretty_generate({
             'approval_v1_query' => apv1_query,
             'old_manifest_query' => old_manifest_query,
             'store_files' => Dir.glob(File.join(STORE, '**', '*')).select { |f| File.file?(f) }
                                   .map { |f| f.sub("#{EVIDENCE}/", "#{REL_EVIDENCE}/") }.sort
           }) + "\n")
record_check('old-approval-still-queryable', '旧批准记录仍可从注册表读出且绑定旧摘要',
             apv1, apv1_query['approval_id'],
             apv1_query['approval_id'] == apv1 &&
               apv1_query['policy']['bound_view_digest'] == v1_digest)
record_check('old-manifest-still-queryable', '旧清册快照仍可按摘要查询，且仍列出合成父目录',
             v1_digest, old_manifest_query['view_digest'],
             old_manifest_query['view_digest'] == v1_digest &&
               old_manifest_query['directories'].map { |d| d['path'] }.sort == %w[assets docs docs/notes])

# Aggregate the actual open results into the single delivery artifact.
open_results = {
  'schema' => 'azv.open-results-bundle/1',
  'generated_at_utc' => Time.now.utc.iso8601,
  'question_id' => 'FB-20261203-WORK-57114',
  'scenario' => {
    'archive' => 'approved-snapshot-demo/evidence/archives/archive.zip',
    'renamed_member' => { 'from' => RENAME_FROM, 'to' => RENAME_TO },
    'approval_v1' => apv1,
    'approval_v2' => apv2,
    'view_digest_v1' => v1_digest,
    'view_digest_v2' => v2_digest
  },
  'cases' => [o1] + case_results
}
File.write(File.join(WORKSPACE, OPEN_RESULTS_REL), JSON.pretty_generate(open_results) + "\n")

passed = CHECKS.all? { |c| c['pass'] }
verdict = {
  'schema' => 'azv.scenario-verdict/1',
  'generated_at_utc' => Time.now.utc.iso8601,
  'question_id' => 'FB-20261203-WORK-57114',
  'overall_pass' => passed,
  'check_count' => CHECKS.length,
  'passed_count' => CHECKS.count { |c| c['pass'] },
  'failed_count' => CHECKS.count { |c| !c['pass'] },
  'checks' => CHECKS,
  'deliverables' => {
    'old_manifest' => OLD_MANIFEST_REL,
    'new_enumeration' => NEW_ENUM_REL,
    'open_results' => OPEN_RESULTS_REL,
    'approval_v1' => APPROVAL_V1_REL,
    'approval_v2' => APPROVAL_V2_REL,
    'registry_query' => REGISTRY_QUERY_REL,
    'transcript' => TRANSCRIPT_REL
  }
}
File.write(File.join(WORKSPACE, VERDICT_REL), JSON.pretty_generate(verdict) + "\n")

log ''
log '======================================================================'
log "VERDICT: #{passed ? 'PASS' : 'FAIL'} (#{verdict['passed_count']}/#{verdict['check_count']} checks passed)"
log "旧清册: #{OLD_MANIFEST_REL}"
log "新枚举: #{NEW_ENUM_REL}"
log "实际打开结果: #{OPEN_RESULTS_REL}"
log "校验结论: #{VERDICT_REL}"
log '======================================================================'

File.write(File.join(WORKSPACE, TRANSCRIPT_REL), TRANSCRIPT_LINES.join("\n") + "\n")

exit(passed ? 0 : 1)
