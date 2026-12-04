#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end acceptance harness for the YARD provenance index delivery.
#
# Scenario covered (see release_audit/README.md):
#   00  registration-only parse of file 1 (what is missing before completion)
#   01  full fixture, load order A: extension_registration.rb -> target_definitions.rb
#   02  same complete input, load order B: target_definitions.rb -> extension_registration.rb
#   03  parity: identical canonical identity and sources across orders
#   04  change exactly one comment, reuse the previous index (JSON lineage +
#       YARD .yardoc incremental reuse), reopen and inspect update vs reused
#   05  remove the target file: related references stay queryable as pending
#
# Exit code is 0 only when every assertion passes.

require 'json'
require 'fileutils'
require 'open3'
require 'rbconfig'
require 'time'

AUDIT_DIR = File.dirname(File.expand_path(__FILE__))
WORKSPACE = File.dirname(AUDIT_DIR)
FIXTURE_DIR = File.join(AUDIT_DIR, 'fixture')
RUNS_DIR = File.join(AUDIT_DIR, 'runs')
CLI = File.join(AUDIT_DIR, 'bin', 'yard-provenance')
RUBY = RbConfig.ruby

OLD_SUMMARY = 'Charges an invoice through the target pipeline.'
NEW_SUMMARY = 'Charges an invoice through the target pipeline with release-audit wording.'
EXT_FILE = 'extension_registration.rb'
TARGET_FILE = 'target_definitions.rb'
CHARGE_PATH = 'ReleaseAudit::InvoiceClient#charge'
TARGET_CALL_PATH = 'ReleaseAudit::ChargeTarget#call'

CliResult = Struct.new(:label, :args, :exit, :stdout, :stderr, keyword_init: true)

class AcceptanceRunner
  def initialize
    @checks = []
    @cli_calls = []
    FileUtils.rm_rf(RUNS_DIR)
    FileUtils.mkdir_p(RUNS_DIR)
    @transcript = File.open(File.join(RUNS_DIR, 'transcript.txt'), 'w')
    log("yard-provenance acceptance run at #{Time.now.utc.iso8601}")
    log("ruby=#{RUBY} #{RUBY_VERSION}")
    log("workspace=#{WORKSPACE}")
    log("audit_dir=#{AUDIT_DIR}")
  end

  def log(message = '')
    puts message
    @transcript.puts(message)
    @transcript.flush
  end

  def check(name, condition, detail = {})
    passed = condition ? true : false
    @checks << { 'name' => name, 'pass' => passed, 'detail' => detail }
    log("#{passed ? 'PASS' : 'FAIL'}  #{name}")
    unless passed
      log("        detail: #{JSON.generate(detail)}")
    end
    passed
  end

  def stage_dir(name)
    dir = File.join(RUNS_DIR, name)
    FileUtils.mkdir_p(dir)
    dir
  end

  def copy_fixture(dest_parent, name = 'project')
    dest = File.join(dest_parent, name)
    FileUtils.cp_r(FIXTURE_DIR, dest)
    dest
  end

  # Run the CLI, log the full exchange to the transcript, return a result hash.
  def cli(args, label)
    cmd = [RUBY, CLI] + args
    log("\n$ yard-provenance #{args.map { |arg| arg.include?(' ') ? arg.inspect : arg }.join(' ')}   [#{label}]")
    stdout, stderr, status = Open3.capture3(*cmd, chdir: WORKSPACE)
    @transcript.puts("$ #{cmd.join(' ')}")
    @transcript.puts(stdout) if stdout && !stdout.empty?
    @transcript.puts("STDERR:\n#{stderr}") if stderr && !stderr.empty?
    @transcript.flush
    result = CliResult.new(label: label, args: args, exit: status.exitstatus,
                           stdout: stdout, stderr: stderr)
    @cli_calls << result
    if status.exitstatus != 0
      log("  CLI exited #{status.exitstatus} for #{label}: #{stderr.lines.last(3).join.strip}")
    end
    result
  end

  def read_json(path)
    JSON.parse(File.read(path))
  rescue JSON::ParserError => e
    { '__parse_error__' => e.message, '__path__' => path }
  end

  def parse_cli_json(result)
    JSON.parse(result.stdout)
  rescue JSON::ParserError
    start = result.stdout.index('{')
    finish = result.stdout.rindex('}')
    return nil if start.nil? || finish.nil?
    JSON.parse(result.stdout[start..finish])
  end

  def write_json(path, payload)
    File.write(path, JSON.pretty_generate(payload) + "\n")
  end

  def run
    run_stage_00_registration_only
    run_stage_01_order_a
    run_stage_02_order_b_and_parity
    run_stage_04_incremental
    run_stage_05_missing_target
    write_final_report
    summary = @checks.group_by { |check| check['pass'] }.transform_values(&:size)
    log("\n#{ '=' * 78}")
    log("ACCEPTANCE SUMMARY: #{summary[true] || 0} passed, #{summary[false] || 0} failed, #{@cli_calls.size} CLI calls")
    log("Artifacts under: #{RUNS_DIR}")
    @transcript.close
    @success = @checks.none? { |check| !check['pass'] } && @cli_calls.all? { |call| call[:exit] == 0 }
    @success
  ensure
    @transcript&.close unless @transcript&.closed?
  end

  # ------------------------------------------------------------------ stage 00
  def run_stage_00_registration_only
    dir = stage_dir('00_registration_only')
    project = copy_fixture(dir)
    index_path = File.join(dir, 'index.json')
    yardoc_path = File.join(dir, 'index.yardoc')

    result = cli([
      'build', '--project', project,
      '--order', EXT_FILE,
      '--out', index_path, '--yardoc', yardoc_path,
      '--label', '00-registration-only'
    ], '00 build extension-only')
    check('00 build exits 0', result[:exit] == 0, stderr: result[:stderr][-500..])

    index = read_json(index_path)
    charge = find_object(index, CHARGE_PATH)
    check('00 charge object registered from extension file', !charge.nil?, paths: index['yard']&.[]('native_registry_paths'))
    if charge
      defn = charge['display']['definition_source']
      check('00 charge definition is the @!method registration site',
            defn&.[]('role') == 'directive_registration' && defn['file'] == EXT_FILE && defn['line'] == 20,
            definition_source: defn)
      check('00 charge has no explicit ruby_def site yet',
            charge['evidence']['definition_sites'].none? { |site| site['role'] == 'ruby_def' },
            sites: charge['evidence']['definition_sites'].map { |s| [s['role'], s['file'], s['line']] })
      pending_raws = charge['references'].select { |r| r['target']['status'] == 'pending' }.map { |r| r['raw'] }
      check('00 extension references are pending before file 2 exists',
            %w[ReleaseAudit::ChargeTarget#call ReleaseAudit::ChargeRequest ReleaseAudit::ChargeReceipt]
              .all? { |raw| pending_raws.include?(raw) }, pending_raws: pending_raws)
      pending = index['references'].select { |r| r['target']['status'] == 'pending' }
      check('00 every pending reference carries structured missing evidence',
            pending.all? { |r| r['target']['missing_evidence'].any? { |e| e['check'] == 'target_identity' } &&
                                 r['target']['missing_evidence'].any? { |e| e['check'] == 'source_definition_site' } },
            pending_count: pending.size)
    end

    query = cli(['query', '--index', index_path, '--refs', '--status', 'pending', '--json'], '00 query pending JSON')
    query_payload = parse_cli_json(query)
    check('00 pending references are queryable via CLI (JSON)',
          query.exit == 0 && query_payload.is_a?(Array) && query_payload.size == index['references'].count { |r| r['target']['status'] == 'pending' } &&
            query_payload.all? { |r| r['target']['status'] == 'pending' },
          query_size: query_payload&.size)

    text_query = cli(['query', '--index', index_path, '--refs', '--status', 'pending'], '00 query pending text')
    File.write(File.join(dir, 'pending-query.txt'), text_query.stdout)
    check('00 pending text query names the missing target and evidence',
          text_query.stdout.include?('ReleaseAudit::ChargeTarget#call') && text_query.stdout.include?('缺失[') &&
            text_query.stdout.include?('reference(s) matched'),
          stdout_tail: text_query.stdout[-300..])

    reopen_yardoc = cli(['yardoc-reopen', '--yardoc-dir', yardoc_path, '--path', CHARGE_PATH], '00 yardoc reopen')
    yardoc_payload = parse_cli_json(reopen_yardoc)
    reopened = yardoc_payload&.[]('objects')&.first
    check('00 native YARD .yardoc reopens the registered charge with directive summary',
          reopen_yardoc.exit == 0 && reopened && reopened['path'] == CHARGE_PATH &&
            reopened['summary'] == 'Preliminary registration description carried by the extension file.',
          reopened: reopened&.slice('path', 'summary', 'files'))
  end

  # ------------------------------------------------------------------ stage 01
  def run_stage_01_order_a
    dir = stage_dir('01_order_a')
    project = copy_fixture(dir)
    index_path = File.join(dir, 'index.json')
    yardoc_path = File.join(dir, 'index.yardoc')

    result = cli([
      'build', '--project', project,
      '--order', "#{EXT_FILE},#{TARGET_FILE}",
      '--out', index_path, '--yardoc', yardoc_path,
      '--label', '01-order-a-extension-first'
    ], '01 build order A')
    check('01 order A build exits 0', result[:exit] == 0, stderr: result[:stderr][-500..])

    index = read_json(index_path)
    write_json(File.join(dir, 'index-summary.json'), summarize_index(index))
    expected_paths = [
      'ReleaseAudit', 'ReleaseAudit::InvoiceClient', CHARGE_PATH,
      TARGET_CALL_PATH, 'ReleaseAudit::ChargeTarget', 'ReleaseAudit::ChargeRequest', 'ReleaseAudit::ChargeReceipt'
    ]
    check('01 complete input indexes all seven objects',
          expected_paths.all? { |path| find_object(index, path) },
          paths: index['objects'].map { |o| o['identity']['path'] })

    charge = find_object(index, CHARGE_PATH)
    defn = charge['display']['definition_source']
    doc = charge['display']['displayed_doc_source']
    check('01 displayed definition is the real def in file 2',
          defn&.[]('role') == 'ruby_def' && defn['file'] == TARGET_FILE && defn['line'] == 38 &&
            defn['signature'] == 'def charge(request)', definition_source: defn)
    check('01 displayed description comes from the file 2 def comment',
          doc&.[]('role') == 'definition_comment' && doc['file'] == TARGET_FILE && doc['start_line'] == 29 &&
            charge['display']['summary'] == OLD_SUMMARY,
          displayed_doc_source: doc, summary: charge['display']['summary'])
    directive_site = charge['evidence']['definition_sites'].find { |s| s['role'] == 'directive_registration' }
    directive_body = charge['evidence']['doc_contributions'].find { |c| c['role'] == 'directive_doc_body' }
    check('01 extension registration evidence is retained alongside the canonical def',
          directive_site && directive_site['file'] == EXT_FILE && directive_site['line'] == 20 &&
            directive_body && directive_body['file'] == EXT_FILE && directive_body['start_line'] == 21,
          sites: charge['evidence']['definition_sites'].map { |s| [s['role'], s['file'], s['line']] },
          contribs: charge['evidence']['doc_contributions'].map { |c| [c['role'], c['file'], c['start_line']] })

    check('01 all 13 references resolve for the complete input',
          index['references'].size == 13 && index['references'].all? { |r| r['target']['status'] == 'resolved' },
          counts: index['references'].group_by { |r| r['target']['status'] }.transform_values(&:size))

    ext_see = index['references'].find do |r|
      r['from_object'] == CHARGE_PATH && r['kind'] == 'see_tag' && r['source']['file'] == EXT_FILE && r['source']['line'] == 24
    end
    check('01 extension @see absolute reference resolves to the file 2 target at its def site',
          ext_see && ext_see['target']['status'] == 'resolved' &&
            ext_see['target']['resolved_path'] == TARGET_CALL_PATH &&
            ext_see['target']['declared_at']['file'] == TARGET_FILE &&
            ext_see['target']['declared_at']['line'] == 15,
          ref: ext_see&.dig('target'))

    native = charge['evidence']['yard_native_view']
    check('01 YARD native order-A view anchors the first-registered directive location',
          File.basename(native['primary_file']) == EXT_FILE && native['primary_line'] == 14 &&
            native['doc_summary'] == OLD_SUMMARY,
          native: native.slice('primary_file', 'primary_line', 'doc_summary'))

    reopen_yardoc = cli(['yardoc-reopen', '--yardoc-dir', yardoc_path, '--path', CHARGE_PATH], '01 yardoc reopen A')
    payload = parse_cli_json(reopen_yardoc)
    reopened = payload&.[]('objects')&.first
    check('01 persisted YARD .yardoc reopens with the merged order-A state',
          reopen_yardoc.exit == 0 && reopened && reopened['path'] == CHARGE_PATH &&
            reopened['summary'] == OLD_SUMMARY &&
            reopened['files'].map { |f, _l| File.basename(f) }.sort == [EXT_FILE, TARGET_FILE],
          reopened: reopened&.slice('path', 'summary', 'files'))
  end

  # ------------------------------------------------------------------ stage 02
  def run_stage_02_order_b_and_parity
    dir = stage_dir('02_order_b')
    parity_dir = stage_dir('03_parity')
    project = copy_fixture(dir)
    index_path = File.join(dir, 'index.json')
    yardoc_path = File.join(dir, 'index.yardoc')
    parity_path = File.join(parity_dir, 'parity.json')

    result = cli([
      'build', '--project', project,
      '--order', "#{TARGET_FILE},#{EXT_FILE}",
      '--out', index_path, '--yardoc', yardoc_path,
      '--label', '02-order-b-targets-first'
    ], '02 build order B')
    check('02 order B build exits 0', result[:exit] == 0, stderr: result[:stderr][-500..])

    parity_result = cli([
      'parity', '--a', File.join(RUNS_DIR, '01_order_a', 'index.json'),
      '--b', index_path, '--out-report', parity_path
    ], '03 parity A vs B')
    check('03 parity command exits 0', parity_result[:exit] == 0, stderr: parity_result[:stderr][-500..])
    parity = read_json(parity_path)
    check('03 same complete input yields identical canonical object identity and sources',
          parity['canonical_equal'] == true && parity['object_mismatches'].empty? &&
            parity['reference_mismatches'].empty?,
          object_mismatches: parity['object_mismatches'].first(5),
          reference_mismatches: parity['reference_mismatches'].first(5))
    check('03 both orders index the same object/reference counts',
          parity['object_count_a'] == 7 && parity['object_count_b'] == 7 &&
            parity['reference_count_a'] == 13 && parity['reference_count_b'] == 13,
          counts: parity.slice('object_count_a', 'object_count_b', 'reference_count_a', 'reference_count_b'))

    divergence = parity['native_yard_view_divergence']
    charge_divergence = divergence.find { |d| d['path'] == CHARGE_PATH }
    check('03 raw YARD native view is order-sensitive for the split method (documented, not hidden)',
          charge_divergence && charge_divergence['fields_differ'].include?('primary_file') &&
            charge_divergence['fields_differ'].include?('doc_summary'),
          charge_divergence: charge_divergence&.slice('path', 'fields_differ'))

    index_b = read_json(index_path)
    charge_b = find_object(index_b, CHARGE_PATH)
    native_b = charge_b['evidence']['yard_native_view']
    check('02 order B native charge anchors the real def but keeps the directive wording',
          File.basename(native_b['primary_file']) == TARGET_FILE && native_b['primary_line'] == 38 &&
            native_b['doc_summary'] == 'Preliminary registration description carried by the extension file.',
          native_b: native_b.slice('primary_file', 'primary_line', 'doc_summary'))
    # The canonical record must still point at the completed file-2 description.
    check('02 canonical charge provenance is unchanged under order B',
          charge_b['display']['summary'] == OLD_SUMMARY &&
            charge_b['display']['definition_source']['file'] == TARGET_FILE &&
            charge_b['display']['displayed_doc_source']['file'] == TARGET_FILE,
          summary: charge_b['display']['summary'])

    reopen_yardoc = cli(['yardoc-reopen', '--yardoc-dir', yardoc_path, '--path', CHARGE_PATH], '02 yardoc reopen B')
    payload = parse_cli_json(reopen_yardoc)
    reopened = payload&.[]('objects')&.first
    check('02 order B .yardoc reopens with the order-B merged native wording',
          reopened && reopened['summary'] == 'Preliminary registration description carried by the extension file.',
          reopened_summary: reopened&.[]('summary'))
  end

  # ------------------------------------------------------------------ stage 04
  def run_stage_04_incremental
    dir = stage_dir('04_incremental')
    project = copy_fixture(dir)
    v1 = File.join(dir, 'index-v1.json')
    v1_yardoc = File.join(dir, 'yardoc-v1.yardoc')
    v2 = File.join(dir, 'index-v2.json')
    v2_yardoc = File.join(dir, 'yardoc-v2.yardoc')
    changed_file = File.join(project, TARGET_FILE)

    cli(['build', '--project', project, '--order', "#{EXT_FILE},#{TARGET_FILE}",
         '--out', v1, '--yardoc', v1_yardoc, '--label', '04-incremental-v1'], '04 build v1')
    index_v1 = read_json(v1)
    check('04 v1 baseline charge summary is the original wording',
          find_object(index_v1, CHARGE_PATH)['display']['summary'] == OLD_SUMMARY)
    v1_target_sha = index_v1['input']['files'].find { |f| f['path'] == TARGET_FILE }['sha256']

    original = File.read(changed_file)
    old_pattern = Regexp.new(Regexp.escape(OLD_SUMMARY))
    occurrences = original.scan(old_pattern).size
    updated = original.sub(old_pattern, NEW_SUMMARY)
    raise 'expected exactly one occurrence of the edited comment line' unless occurrences == 1 && updated != original
    File.write(changed_file, updated)

    diff = Open3.capture2e('diff', '-u', File.join(FIXTURE_DIR, TARGET_FILE), changed_file).first
    File.write(File.join(dir, 'change.diff'), diff)
    current_sha = YardProvenanceSha.sha256(File.read(changed_file))
    check('04 exactly one comment line changed in one file',
          diff.include?("-    # #{OLD_SUMMARY}") && diff.include?("+    # #{NEW_SUMMARY}") &&
            diff.lines.count { |line| line.start_with?('+') && !line.start_with?('+++') } == 1 &&
            current_sha != v1_target_sha,
          diff: diff.strip, sha_before: v1_target_sha[0, 12], sha_after: current_sha[0, 12])

    result = cli(['build', '--project', project, '--order', "#{EXT_FILE},#{TARGET_FILE}",
                  '--out', v2, '--yardoc', v2_yardoc,
                  '--reuse', v1, '--reuse-yardoc', v1_yardoc,
                  '--label', '04-incremental-v2-reused'], '04 incremental build v2 reusing v1 index')
    check('04 incremental build exits 0', result[:exit] == 0, stderr: result[:stderr][-800..])

    index_v2 = read_json(v2)
    reuse_meta = index_v2['yard']['index_reuse']
    check('04 YARD native .yardoc was reused and only the changed file reparsed',
          reuse_meta&.[]('mode')&.include?('reused-yardoc') &&
            reuse_meta['reparsed_files'] == [TARGET_FILE], reuse: reuse_meta)

    report = index_v2['change_report']
    updated_paths = report['updated_objects'].map { |obj| obj['path'] }
    check('04 change report marks exactly the charge description as updated',
          updated_paths == [CHARGE_PATH], updated_paths: updated_paths)
    charge_v2 = find_object(index_v2, CHARGE_PATH)
    summary_change = report['updated_objects'].first['changes'].find { |c| c['field'] == 'display.summary' }
    check('04 reopened index records the exact old -> new description and source line',
          summary_change && summary_change['before'] == OLD_SUMMARY && summary_change['after'] == NEW_SUMMARY &&
            summary_change['source']['file'] == TARGET_FILE && summary_change['source']['start_line'] == 29,
          change: summary_change)
    check('04 charge record carries updated reuse state and verification lineage',
          charge_v2['reuse']['state'] == 'updated' && charge_v2['verification']['source_verified'] == true &&
            charge_v2['verification']['first_verified_at'] == index_v1['generated_at'],
          reuse: charge_v2['reuse'].slice('state'), verification: charge_v2['verification'])

    reused_ids = report['reused_objects'].map { |obj| obj['id'] }
    expected_reused = [
      'ypi:method:ReleaseAudit::ChargeTarget#call',
      'ypi:class:ReleaseAudit::InvoiceClient',
      'ypi:class:ReleaseAudit::ChargeTarget',
      'ypi:class:ReleaseAudit::ChargeRequest',
      'ypi:class:ReleaseAudit::ChargeReceipt',
      'ypi:module:ReleaseAudit'
    ]
    check('04 six unchanged objects reuse their verified sources and fingerprints',
          report['reused_objects'].size == 6 && expected_reused.all? { |id| reused_ids.include?(id) },
          reused_ids: reused_ids)
    target_call_record = find_object(index_v2, TARGET_CALL_PATH)
    check('04 reused target definition keeps the same fingerprint/source',
          target_call_record['reuse']['state'] == 'reused' &&
            target_call_record['evidence']['definition_sites'].any? { |s| s['file'] == TARGET_FILE && s['line'] == 15 },
          reuse: target_call_record['reuse'])
    check('04 all 13 references remain resolved and reused',
          index_v2['references'].all? { |r| r['target']['status'] == 'resolved' } &&
            report['reused_reference_count'] == 13,
          reused_refs: report['reused_reference_count'])

    reopen_text = cli(['reopen', '--index', v2], '04 reopen text report')
    File.write(File.join(dir, 'reopen-report.txt'), reopen_text.stdout)
    check('04 reopen report visibly states the updated wording and reused sources',
          reopen_text.stdout.include?(NEW_SUMMARY) && reopen_text.stdout.include?(OLD_SUMMARY) &&
            reopen_text.stdout.include?('本次确实更新的说明 (1 个对象)') &&
            reopen_text.stdout.include?('沿用已验证来源的对象 (6 个') &&
            reopen_text.stdout.include?('ReleaseAudit::ChargeTarget#call') &&
            reopen_text.stdout.include?('extension_registration.rb:20') &&
            reopen_text.stdout.include?('[本次更新]') &&
            reopen_text.stdout.include?('[沿用已验证]') &&
            reopen_text.stdout.include?('定义证据[directive_registration] extension_registration.rb:20'),
          report_excerpt: reopen_text.stdout.lines.grep(/charge|本次更新|沿用已验证|directive_registration/).first(20).join)

    reopen_json = cli(['reopen', '--index', v2, '--json', '--out-report', File.join(dir, 'reopen-report.json')],
                      '04 reopen JSON report')
    report_payload = parse_cli_json(reopen_json)
    check('04 reopen JSON report exposes updated and reused sections',
          reopen_json.exit == 0 && report_payload && report_payload['updated_objects'].size == 1 &&
            report_payload['reused_object_ids'].size == 6,
          keys: report_payload&.keys)

    query_charge = cli(['query', '--index', v2, '--object', 'InvoiceClient#charge', '--json'], '04 query charge')
    query_payload = parse_cli_json(query_charge)
    check('04 query finds the reopened charge with the new summary',
          query_charge.exit == 0 && query_payload.is_a?(Array) &&
            query_payload.any? { |record| record['identity']['path'] == CHARGE_PATH &&
              record['display']['summary'] == NEW_SUMMARY },
          query_size: query_payload&.size)

    yardoc_reopen = cli(['yardoc-reopen', '--yardoc-dir', v2_yardoc, '--path', CHARGE_PATH], '04 yardoc v2 reopen')
    yardoc_payload = parse_cli_json(yardoc_reopen)
    reopened = yardoc_payload&.[]('objects')&.first
    check('04 incrementally reused YARD .yardoc reopens with the revised comment',
          yardoc_reopen.exit == 0 && reopened && reopened['summary'] == NEW_SUMMARY,
          reopened_summary: reopened&.[]('summary'))
  end

  # ------------------------------------------------------------------ stage 05
  def run_stage_05_missing_target
    dir = stage_dir('05_missing_target')
    project = copy_fixture(dir)
    File.delete(File.join(project, TARGET_FILE))
    index_path = File.join(dir, 'index-missing.json')
    yardoc_path = File.join(dir, 'index-missing.yardoc')
    prev_index = File.join(RUNS_DIR, '01_order_a', 'index.json')

    result = cli(['build', '--project', project, '--order', EXT_FILE,
                  '--out', index_path, '--yardoc', yardoc_path,
                  '--reuse', prev_index, '--label', '05-missing-target-pending'], '05 build without target file')
    check('05 missing-target build exits 0', result[:exit] == 0, stderr: result[:stderr][-800..])

    index = read_json(index_path)
    paths = index['objects'].map { |o| o['identity']['path'] }
    check('05 only extension-side objects remain after removing target file',
          paths.include?('ReleaseAudit') && paths.include?('ReleaseAudit::InvoiceClient') &&
            paths.include?(CHARGE_PATH) &&
            !paths.include?(TARGET_CALL_PATH) && !paths.include?('ReleaseAudit::ChargeTarget') &&
            !paths.include?('ReleaseAudit::ChargeRequest') && !paths.include?('ReleaseAudit::ChargeReceipt'),
          paths: paths)

    counts = index['references'].group_by { |r| r['target']['status'] }.transform_values(&:size)
    pending = index['references'].select { |r| r['target']['status'] == 'pending' }
    check('05 related references survive as queryable pending state (5 pending, 1 self-resolved)',
          index['references'].size == 6 && counts['pending'] == 5 && counts['resolved'] == 1,
          counts: counts)

    pending_raws = pending.map { |r| [r['raw'], r['source']['file'], r['source']['line']] }
    expected_pending = [
      ['ReleaseAudit::ChargeTarget#call', EXT_FILE, 8],
      ['ReleaseAudit::ChargeTarget#call', EXT_FILE, 22],
      ['ReleaseAudit::ChargeTarget#call', EXT_FILE, 24],
      ['ReleaseAudit::ChargeRequest', EXT_FILE, 25],
      ['ReleaseAudit::ChargeReceipt', EXT_FILE, 26]
    ]
    check('05 every cross-file reference from the extension file is pending at its exact source line',
          expected_pending.all? { |entry| pending_raws.include?(entry) }, pending_raws: pending_raws)

    evidence_check_names = %w[target_identity yard_registry_at yard_proxy_resolution
                              source_definition_site release_verification_gap]
    evidence_by_key = pending.to_h do |ref|
      [[ref['raw'], ref['source']['line']], ref['target']['missing_evidence'] || []]
    end
    see_evidence = evidence_by_key[[TARGET_CALL_PATH, 24]] || []
    see_site = see_evidence.find { |e| e['check'] == 'source_definition_site' }
    param_evidence = evidence_by_key[['ReleaseAudit::ChargeRequest', 25]] || []
    param_site = param_evidence.find { |e| e['check'] == 'source_definition_site' }
    all_evidence_complete = pending.all? do |ref|
      names = (ref['target']['missing_evidence'] || []).map { |e| e['check'] }
      identity = (ref['target']['missing_evidence'] || []).find { |e| e['check'] == 'target_identity' }
      site = (ref['target']['missing_evidence'] || []).find { |e| e['check'] == 'source_definition_site' }
      names == evidence_check_names && identity && identity['expected_path'] == ref['raw'] &&
        site && site['input_files'] == [EXT_FILE]
    end
    check('05 pending references record which evidence is missing',
          all_evidence_complete &&
            see_site && see_site['owner_site_observed'] == false && see_site['member_site_observed'] == false &&
            param_site && param_site['member_site_observed'] == false,
          see_site: see_site, param_site: param_site)

    transitions = index['change_report']['reference_transitions']
    see_transition = transitions.find { |t| t['raw'] == TARGET_CALL_PATH && t['source']['line'] == 24 }
    check('05 reuse lineage records resolved -> pending transition for the @see reference',
          see_transition && see_transition['from_status'] == 'resolved' && see_transition['to_status'] == 'pending',
          transitions: transitions.map { |t| [t['raw'], t['source']['line'], t['from_status'], t['to_status']] })
    removed = index['change_report']['removed_objects'].map { |o| o['path'] }
    check('05 change report lists the four removed target objects',
          removed.sort == [TARGET_CALL_PATH, 'ReleaseAudit::ChargeReceipt', 'ReleaseAudit::ChargeRequest', 'ReleaseAudit::ChargeTarget'].sort,
          removed: removed)

    query_text = cli(['query', '--index', index_path, '--refs', '--status', 'pending'], '05 pending query text')
    File.write(File.join(dir, 'pending-query.txt'), query_text.stdout)
    check('05 CLI pending query lists all five references with missing-evidence detail',
          query_text.exit == 0 && query_text.stdout.scan(/\[pending\]/).size == 5 &&
            query_text.stdout.include?('ReleaseAudit::ChargeRequest') &&
            query_text.stdout.include?('ReleaseAudit::ChargeReceipt') &&
            query_text.stdout.include?('release_verification_gap'),
          tail: query_text.stdout[-400..])

    query_json = cli(['query', '--index', index_path, '--refs', '--status', 'pending', '--json'], '05 pending query JSON')
    payload = parse_cli_json(query_json)
    File.write(File.join(dir, 'pending-refs.json'), JSON.pretty_generate(payload) + "\n")
    check('05 pending references are available as structured JSON',
          payload.is_a?(Array) && payload.size == 5 && payload.all? { |r| r['target']['status'] == 'pending' })

    reopen = cli(['reopen', '--index', index_path], '05 reopen missing report')
    File.write(File.join(dir, 'missing-reopen-report.txt'), reopen.stdout)
    check('05 reopened index report has a pending section',
          reopen.stdout.include?('待确认引用') && reopen.stdout.include?('ReleaseAudit::ChargeTarget#call'))

    yardoc = cli(['yardoc-reopen', '--yardoc-dir', yardoc_path], '05 yardoc reopen all')
    yardoc_payload = parse_cli_json(yardoc)
    check('05 native yardoc for the reduced project reopens with the extension-only objects',
          yardoc.exit == 0 && yardoc_payload && yardoc_payload['registry_path_count'] == 4 &&
            yardoc_payload['objects'].any? { |o| o['path'] == CHARGE_PATH },
          path_count: yardoc_payload&.[]('registry_path_count'))
  end

  # ------------------------------------------------------------------ report
  def find_object(index, path)
    index['objects'].find { |record| record['identity']['path'] == path }
  end

  def summarize_index(index)
    {
      'label' => index['label'],
      'generated_at' => index['generated_at'],
      'objects' => index['objects'].map do |record|
        {
          'path' => record['identity']['path'],
          'id' => record['identity']['id'],
          'definition_source' => record['display']['definition_source'],
          'displayed_doc_source' => record['display']['displayed_doc_source'],
          'summary' => record['display']['summary']
        }
      end,
      'references' => index['references'].map do |ref|
        { 'ref_id' => ref['ref_id'], 'from' => ref['from_object'], 'kind' => ref['kind'],
          'raw' => ref['raw'], 'source' => ref['source'], 'status' => ref['target']['status'],
          'resolved_path' => ref['target']['resolved_path'] }
      end
    }
  end

  def write_final_report
    passed = @checks.count { |check| check['pass'] }
    failed = @checks.count { |check| !check['pass'] }
    report = {
      'question_id' => 'FB-20261205-WORK-57211',
      'generated_at' => Time.now.utc.iso8601,
      'ruby' => RUBY_VERSION,
      'ruby_executable' => RUBY,
      'yard_version' => begin
        require File.join(WORKSPACE, 'lib', 'yard', 'version')
        YARD::VERSION
      rescue StandardError
        'unknown'
      end,
      'total_checks' => @checks.size,
      'passed' => passed,
      'failed' => failed,
      'all_cli_calls_succeeded' => @cli_calls.all? { |call| call[:exit] == 0 },
      'checks' => @checks,
      'cli_calls' => @cli_calls.map { |call| { label: call[:label], exit: call[:exit], args: call[:args] } },
      'artifacts' => {
        'transcript' => File.join(RUNS_DIR, 'transcript.txt'),
        'stage_00' => File.join(RUNS_DIR, '00_registration_only'),
        'stage_01' => File.join(RUNS_DIR, '01_order_a', 'index.json'),
        'stage_02' => File.join(RUNS_DIR, '02_order_b', 'index.json'),
        'parity' => File.join(RUNS_DIR, '03_parity', 'parity.json'),
        'incremental_v2' => File.join(RUNS_DIR, '04_incremental', 'index-v2.json'),
        'incremental_report' => File.join(RUNS_DIR, '04_incremental', 'reopen-report.txt'),
        'missing_index' => File.join(RUNS_DIR, '05_missing_target', 'index-missing.json'),
        'missing_pending_query' => File.join(RUNS_DIR, '05_missing_target', 'pending-query.txt')
      }
    }
    write_json(File.join(RUNS_DIR, 'acceptance-report.json'), report)

    md = []
    md << '# Yard 跨文件索引出处核验 · 验收报告'
    md << ''
    md << "- 生成时间: #{report['generated_at']}"
    md << "- Ruby: #{RUBY_VERSION} (#{RUBY})"
    md << "- YARD: #{report['yard_version']} (仓库内 `lib/yard`)"
    md << "- 断言: **#{passed} 通过 / #{failed} 失败**（共 #{@checks.size}）"
    md << "- CLI 调用: #{@cli_calls.size} 次，全部退出码 0: #{report['all_cli_calls_succeeded']}"
    md << ''
    md << '## 断言明细'
    md << ''
    @checks.each do |check|
      md << "- #{check['pass'] ? '✅ PASS' : '❌ FAIL'}  #{check['name']}"
    end
    md << ''
    md << '## 关键产物'
    md << ''
    report['artifacts'].each { |key, path| md << "- `#{key}`: `#{path.sub(WORKSPACE + '/', '')}`" }
    md << ''
    md << '## 复跑'
    md << ''
    md << '```sh'
    md << 'sh release_audit/run_acceptance.sh'
    md << '```'
    md << ''
    File.write(File.join(RUNS_DIR, 'acceptance-report.md'), md.join("\n"))
    File.write(File.join(AUDIT_DIR, 'ACCEPTANCE_REPORT.md'), md.join("\n"))
  end
end

# Tiny SHA helper so the runner does not load the tool library (it exercises
# the CLI as a black box).
module YardProvenanceSha
  require 'digest'
  def self.sha256(content)
    Digest::SHA256.hexdigest(content)
  end
end

runner = AcceptanceRunner.new
success = runner.run
exit(success ? 0 : 1)
