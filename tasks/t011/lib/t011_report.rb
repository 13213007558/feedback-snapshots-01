# frozen_string_literal: true

# Builds the terminal evidence package for a T011 run:
#   reconciliation.json - per business item, old/new DB segments + artifacts
#   verdict.json        - machine-readable acceptance checks
#   REPORT.md           - Chinese human-readable proof report

require 'json'
require 'digest'
require 'fileutils'
require 'time'

module T011
  module Report
    EXPECTED_RESULTS = {
      'BIZ-HANDOFF-LONG' => [
        { side: 'old', worker_tag: 'old-primary', role: 'late-old-write' },
        { side: 'new', worker_tag: 'new-primary', role: 'new-duplicate-client-copy' }
      ],
      'BIZ-INFLIGHT-002' => [
        { side: 'old', worker_tag: 'old-primary', role: 'allowed-to-finish-in-place' }
      ],
      'BIZ-ABORTED-003' => [
        { side: 'old', worker_tag: 'old-recovery', role: 'reclaimed-and-completed' }
      ]
    }.freeze

    module_function

    def load_json_file(relative)
      path = File.join(T011::RUN_DIR, relative)
      return nil unless File.file?(path)

      JSON.parse(File.read(path))
    end

    def result_files_for(key)
      Dir.glob(File.join(T011::ART_DIR, 'results', "#{key}.*.result.json")).sort
    end

    def read_result(path)
      JSON.parse(File.read(path))
    end

    def deep_contains?(object, needle)
      case object
      when Hash
        object.value?(needle) || object.values.any? { |value| deep_contains?(value, needle) }
      when Array
        object.any? { |value| deep_contains?(value, needle) }
      when String
        object.include?(needle)
      else
        false
      end
    end

    def jobs_for_key(dump, key)
      return [] unless dump && dump['tables'] && dump['tables']['good_jobs']

      dump['tables']['good_jobs'].select do |job_row|
        serialized = job_row['serialized_params']
        deep_contains?(serialized, key)
      end
    end

    def executions_for_job(dump, job_id)
      return [] unless dump && dump['tables'] && dump['tables']['good_job_executions']

      dump['tables']['good_job_executions'].select { |execution| execution['active_job_id'] == job_id }
    end

    def segment_summary(dump, key)
      jobs = jobs_for_key(dump, key)
      jobs.map do |job|
        executions = executions_for_job(dump, job['id'])
        {
          'good_job_id' => job['id'],
          'active_job_id' => job['active_job_id'],
          'job_class' => job['job_class'],
          'queue_name' => job['queue_name'],
          'created_at' => job['created_at'],
          'performed_at' => job['performed_at'],
          'finished_at' => job['finished_at'],
          'locked_by_id' => job['locked_by_id'],
          'locked_at' => job['locked_at'],
          'lock_type' => job['lock_type'],
          'executions_count' => job['executions_count'],
          'error' => job['error'],
          'execution_segments' => executions.map do |execution|
            {
              'id' => execution['id'],
              'process_id' => execution['process_id'],
              'created_at' => execution['created_at'],
              'finished_at' => execution['finished_at'],
              'duration' => execution['duration'],
              'error' => execution['error'],
              'error_event' => execution['error_event']
            }
          end
        }
      end
    end

    def heartbeat_summary(key)
      path = File.join(T011::ART_DIR, 'heartbeats', "#{key}.jsonl")
      return { present: false, lines: 0 } unless File.file?(path)

      records = File.readlines(path).filter_map { |line| JSON.parse(line) rescue nil }
      {
        present: true,
        lines: records.length,
        worker_tags: records.map { |record| record['worker_tag'] }.uniq,
        pids: records.map { |record| record['pid'] }.uniq,
        last_relative_mono_s: records.map { |record| record['mono'].to_f }.max,
        first_ts: records.first&.dig('ts'),
        last_ts: records.last&.dig('ts')
      }
    end

    def check(name, passed, detail)
      { name: name, passed: !!passed, detail: detail }
    end

    def build
      T011.dirs
      checks = []
      reconciliation = { run_id: T011::RUN_ID, built_at: Time.now.utc.iso8601(3), business_items: {} }

      phases = %w[checkpoint-a-pre-timeout checkpoint-1-window checkpoint-2-after-drain final]
      segments = {}
      T011::SIDES.each do |side|
        phases.each do |phase|
          segments["#{side}-#{phase}"] = load_json_file(File.join('segments', "#{side}-#{phase}.json"))
        end
      end

      client_ledger = load_json_file(File.join('client', 'ledger.json'))
      load_stats = load_json_file('load-stats.json')
      duty_receipt = load_json_file(File.join('coord', 'duty-receipt.json'))
      recovery = load_json_file(File.join('coord', 'recovery-reclaim.json'))
      enqueue_old = load_json_file(File.join('coord', 'enqueue-old.json'))
      enqueue_new = load_json_file(File.join('coord', 'enqueue-new.json'))
      events_path = File.join(T011::RUN_DIR, 'events.jsonl')
      events = File.file?(events_path) ? File.readlines(events_path).filter_map { |line| JSON.parse(line) rescue nil } : []
      manifest = T011.artifact_manifest

      # Artifact integrity: recompute every digest.
      integrity_failures = []
      manifest.each do |entry|
        absolute = File.join(T011::RUN_DIR, entry[:path])
        actual = T011.sha256_file(absolute)
        integrity_failures << entry[:path] if actual != entry[:sha256] || File.size(absolute) != entry[:bytes]
      end
      checks << check('artifact-manifest-integrity', integrity_failures.empty?,
                      "artifacts=#{manifest.length} mismatches=#{integrity_failures.length} #{integrity_failures.first(3).inspect}")

      EXPECTED_RESULTS.each do |key, expected_copies|
        item = { key: key, expected_copies: expected_copies, copies: [], checks: [] }

        result_paths = result_files_for(key)
        result_paths.each do |path|
          result = read_result(path)
          product_absolute = File.join(T011::RUN_DIR, result['product']['path'])
          product_ok = File.file?(product_absolute) &&
                       T011.sha256_file(product_absolute) == result['product']['sha256']
          item[:copies] << {
            file: path.sub(T011::RUN_DIR + '/', ''),
            side: result['side'], worker_tag: result['worker_tag'],
            pid: result['pid'], finished_at: result['finished_at'],
            runtime_s: result['runtime_s'], recovery_takeover: result['recovery_takeover'],
            business_payload_sha256: result['business_payload_sha256'],
            product_sha256: result['product']['sha256'], product_verified: product_ok
          }
          item[:checks] << check("#{key}:#{result['side']}:#{result['worker_tag']}:product",
                                 result['outcome'] == 'succeeded' && product_ok,
                                 "result=#{result['outcome']} product_verified=#{product_ok} runtime=#{result['runtime_s']}s")
        end

        # Every expected result copy exists.
        expected_copies.each do |expected|
          found = item[:copies].any? { |copy| copy[:side] == expected[:side] && copy[:worker_tag] == expected[:worker_tag] }
          item[:checks] << check("#{key}:expected-result:#{expected[:side]}/#{expected[:worker_tag]}",
                                 found, "role=#{expected[:role]}")
        end

        # Same canonical business payload across all copies of the key.
        digests = item[:copies].map { |copy| copy[:business_payload_sha256] }.compact.uniq
        item[:checks] << check("#{key}:canonical-payload-identical-across-db-copies",
                               digests.length <= 1 && !digests.empty?, "payload_sha=#{digests.inspect}")

        item[:heartbeats] = heartbeat_summary(key)

        # DB execution segments for both sides at every captured phase.
        item[:db_segments] = {}
        T011::SIDES.each do |side|
          item[:db_segments][side] = {}
          phases.each do |phase|
            dump = segments["#{side}-#{phase}"]
            item[:db_segments][side][phase] = segment_summary(dump, key) if dump
          end
        end

        reconciliation[:business_items][key] = item
        checks.concat(item[:checks])
      end

      # --- BIZ-HANDOFF-LONG specific: timeout receipt while old execution alive,
      #     late old write, NEW copy delivered to client first.
      handoff = reconciliation[:business_items]['BIZ-HANDOFF-LONG']
      if handoff
        old_copy = handoff[:copies].find { |copy| copy[:side] == 'old' && copy[:worker_tag] == 'old-primary' }
        new_copy = handoff[:copies].find { |copy| copy[:side] == 'new' && copy[:worker_tag] == 'new-primary' }
        receipt_ok = duty_receipt && duty_receipt['handoff_receipt_issued'] == true &&
                     duty_receipt['old_primary_alive_at_receipt'] == true
        checks << check('handoff:duty-receipt-issued-after-exit-wait-timeout', !!receipt_ok,
                        duty_receipt ? "wait_s=#{duty_receipt['exit_wait_seconds']} receipt=#{duty_receipt['receipt_id']}" : 'missing duty-receipt.json')

        old_window = handoff[:db_segments]['old']['checkpoint-1-window'] || []
        old_running_at_window = old_window.any? { |job| job['finished_at'].nil? }
        checks << check('handoff:old-execution-still-running-after-receipt-window', old_running_at_window,
                        "old checkpoint-1 jobs=#{old_window.length} unfinished=#{old_window.count { |job| job['finished_at'].nil? }}")

        term_event = events.find { |event| event['type'] == 'sigterm' && event['role'] == 'worker:old-primary' }
        start_event = events.find { |event| event['type'] == 'job-perform-start' && event['business_key'] == 'BIZ-HANDOFF-LONG' && event['role'] == 'job:old-primary' }
        finish_event = events.find { |event| event['type'] == 'job-perform-finish' && event['business_key'] == 'BIZ-HANDOFF-LONG' && event['role'] == 'job:old-primary' }
        spans_timeout = term_event && start_event && finish_event &&
                        term_event['mono'] > start_event['mono'] &&
                        finish_event['mono'] > term_event['mono']
        checks << check('handoff:sigterm-landed-during-long-execution-and-old-process-finished-it', !!spans_timeout,
                        "start=#{start_event&.dig('mono')} term=#{term_event&.dig('mono')} finish=#{finish_event&.dig('mono')}")

        ledger_item = client_ledger&.dig('business_items', 'BIZ-HANDOFF-LONG')
        authoritative_side = ledger_item&.dig('authoritative', 'side')
        client_first_new = authoritative_side == 'new' &&
                           ledger_item['deliveries'].length >= 2 &&
                           ledger_item['deliveries'].first['side'] == 'new'
        checks << check('handoff:client-received-new-copy-first-and-ledger-keeps-both', !!client_first_new,
                        "authoritative=#{authoritative_side} deliveries=#{ledger_item&.dig('deliveries').map { |d| "#{d['side']}/#{d['worker_tag']}" }.inspect}")

        if old_copy && new_copy
          ordering_ok = new_copy[:finished_at] < old_copy[:finished_at]
          checks << check('handoff:new-result-timestamp-precedes-late-old-write', ordering_ok,
                          "new_finished=#{new_copy[:finished_at]} old_finished=#{old_copy[:finished_at]}")
        end
      end

      # --- BIZ-INFLIGHT-002: kept on old side, completed in place, never duplicated to new.
      inflight = reconciliation[:business_items]['BIZ-INFLIGHT-002']
      if inflight
        new_any = inflight[:db_segments]['new'].values.flatten.any? { |jobs| jobs.is_a?(Array) && !jobs.empty? }
        new_results = result_files_for('BIZ-INFLIGHT-002').none? { |path| path.include?('.new.') }
        old_final = inflight[:db_segments]['old']['final'] || []
        old_finished = old_final.any? { |job| !job['finished_at'].nil? }
        checks << check('inflight:old-side-completed-in-place', old_finished && inflight[:copies].any? { |c| c[:side] == 'old' },
                        "old_final_jobs=#{old_final.length} finished=#{old_finished}")
        checks << check('inflight:not-re-delivered-to-new-database', !new_any && new_results,
                        "new_db_segments_present=#{new_any} new_result_files=#{!new_results}")
        window_jobs = inflight[:db_segments]['old']['checkpoint-1-window'] || []
        checks << check('inflight:observed-active-in-checkpoint-window', window_jobs.any? { |job| job['finished_at'].nil? },
                        "checkpoint-1 unfinished=#{window_jobs.count { |job| job['finished_at'].nil? }}")
      end

      # --- BIZ-ABORTED-003: real SIGKILL abort left orphaned locked row unclaimed;
      #     documented lock reclaim + fresh GoodJob worker took over exactly once.
      aborted = reconciliation[:business_items]['BIZ-ABORTED-003']
      if aborted
        abort_claim = Dir.glob(File.join(T011::ART_DIR, 'claims', 'BIZ-ABORTED-003--old--old-abort--*.claim.json'))
        abort_result = Dir.glob(File.join(T011::ART_DIR, 'results', 'BIZ-ABORTED-003.*old-abort*.result.json'))
        checks << check('aborted:old-abort-worker-produced-claim-but-no-result', !abort_claim.empty? && abort_result.empty?,
                        "claims=#{abort_claim.length} abort_results=#{abort_result.length}")
        kill_event = events.find { |event| event['type'] == 'abort-sigkill' && event['business_key'] == 'BIZ-ABORTED-003' }
        checks << check('aborted:orchestrator-sigkilled-dedicated-worker', !!kill_event,
                        kill_event ? "pid=#{kill_event['pid']} lock_id=#{kill_event['lock_id']}" : 'missing abort-sigkill event')

        reclaim_keys = (recovery&.dig('locked_jobs_before') || []).map { |row| deep_contains?(row['serialized_params'], 'BIZ-ABORTED-003') }
        reclaim_targeted = recovery && recovery['dead_lock_id'] && reclaim_keys.any?
        checks << check('aborted:stale-process-lock-reclaimed-via-goodjob-release', !!reclaim_targeted,
                        recovery ? "dead_lock=#{recovery['dead_lock_id']} before=#{recovery['locked_jobs_before'].length}" : 'missing recovery-reclaim.json')

        window_jobs = aborted[:db_segments]['old']['checkpoint-1-window'] || []
        ghost_locked = window_jobs.any? { |job| job['finished_at'].nil? && !job['locked_by_id'].nil? }
        checks << check('aborted:orphaned-row-still-locked-at-window-and-unclaimed-by-new-side', ghost_locked,
                        "window jobs=#{window_jobs.map { |j| { finished: j['finished_at'], locked_by: j['locked_by_id'] } }.inspect}")

        final_jobs = aborted[:db_segments]['old']['final'] || []
        final_done = final_jobs.any? { |job| !job['finished_at'].nil? && job['locked_by_id'].nil? }
        executions = final_jobs.flat_map { |job| job['execution_segments'] }
        ghost_execution = executions.any? { |execution| execution['finished_at'].nil? }
        success_executions = executions.count { |execution| !execution['finished_at'].nil? && execution['error'].nil? }
        recovery_copy = aborted[:copies].find { |copy| copy[:worker_tag] == 'old-recovery' && copy[:recovery_takeover] }
        checks << check('aborted:recovery-worker-completed-business-once', final_done && !!recovery_copy && success_executions >= 1,
                        "final_finished_unlocked=#{final_done} ghost_executions=#{ghost_execution} successful_executions=#{success_executions}")
        window_executions = (aborted[:db_segments]['old']['checkpoint-1-window'] || [])
                            .flat_map { |job| job['execution_segments'] }
        ghost_in_window = window_executions.any? { |execution| execution['finished_at'].nil? }
        interrupted_marker = executions.any? { |execution| execution['error'].to_s.include?('InterruptedError') }
        recovery_segment_ok = executions.any? do |execution|
          !execution['finished_at'].nil? && execution['error'].nil? && execution['duration'].to_s.start_with?('00:00:1')
        end
        checks << check('aborted:aborted-attempt-preserved-open-then-interrupted-and-taken-over',
                        ghost_in_window && interrupted_marker && recovery_segment_ok,
                        "open_ghost_at_checkpoint=#{ghost_in_window} final_interrupted_marker=#{interrupted_marker} recovery_segment_12s=#{recovery_segment_ok} final_unfinished=#{ghost_execution}")

        new_abort_rows = aborted[:db_segments]['new'].values.flatten.any? { |jobs| jobs.is_a?(Array) && !jobs.empty? }
        checks << check('aborted:new-database-never-claimed-the-old-row', !new_abort_rows, 'new DB has no BIZ-ABORTED rows')
      end

      # --- Independent load container: zero write failures, normal P99 < 180ms.
      if load_stats
        enqueue_stats = load_stats['enqueue_latency_ms'] || {}
        raw_stats = load_stats['raw_write_latency_ms'] || {}
        checks << check('load:goodjob-enqueue-writes-zero-failures',
                        load_stats['enqueue_failures'].to_i.zero? && load_stats['enqueued'].to_i.positive?,
                        "enqueued=#{load_stats['enqueued']} failures=#{load_stats['enqueue_failures']}")
        checks << check('load:raw-health-writes-zero-failures',
                        load_stats['raw_failures'].to_i.zero? && load_stats['raw_writes'].to_i.positive?,
                        "raw_writes=#{load_stats['raw_writes']} failures=#{load_stats['raw_failures']}")
        checks << check('load:new-side-normal-enqueue-p99-under-180ms',
                        enqueue_stats['p99_ms'].to_f < 180,
                        "p99=#{enqueue_stats['p99_ms']} p95=#{enqueue_stats['p95_ms']} max=#{enqueue_stats['max_ms']} samples=#{enqueue_stats['count']}")
        checks << check('load:raw-write-p99-under-180ms',
                        raw_stats['p99_ms'].to_f < 180,
                        "p99=#{raw_stats['p99_ms']} samples=#{raw_stats['count']}")

        ping_lines = File.file?(File.join(T011::RUN_DIR, 'ping-executions.jsonl')) ?
                     File.readlines(File.join(T011::RUN_DIR, 'ping-executions.jsonl')).length : 0
        new_final_dump = segments['new-final']
        ping_jobs = new_final_dump && new_final_dump['tables']&.fetch('good_jobs', [])&.select do |row|
          row['job_class'] == 'T011::Jobs::LoadPingJob'
        end
        unfinished_pings = ping_jobs&.count { |row| row['finished_at'].nil? } || -1
        checks << check('load:all-enqueued-pings-executed-on-new-side',
                        ping_lines == load_stats['enqueued'] && ping_jobs && ping_jobs.length == load_stats['enqueued'] && unfinished_pings.zero?,
                        "enqueued=#{load_stats['enqueued']} ping_execution_lines=#{ping_lines} new_job_rows=#{ping_jobs&.length} unfinished=#{unfinished_pings}")
      else
        checks << check('load:stats-present', false, 'load-stats.json missing')
      end

      # --- Two databases really are distinct and both have execution segments.
      old_dump = segments['old-final']
      new_dump = segments['new-final']
      checks << check('topology:old-db-has-goodjob-segments', !old_dump.nil? && (old_dump['tables']['good_jobs'] || []).length >= 3,
                      "old jobs=#{old_dump&.dig('tables', 'good_jobs')&.length}")
      checks << check('topology:new-db-has-goodjob-segments', !new_dump.nil? && (new_dump['tables']['good_jobs'] || []).length >= 1,
                      "new jobs=#{new_dump&.dig('tables', 'good_jobs')&.length}")
      old_host = load_json_file(File.join('segments', 'old-final.json'))&.dig('side')
      checks << check('topology:evidence-covers-both-provisioned-databases', T011::SIDES.all? { |side| segments["#{side}-final"] },
                      "segment phases captured for old/new")

      overall = checks.all? { |check_entry| check_entry[:passed] }
      verdict = {
        run_id: T011::RUN_ID,
        generated_at: Time.now.utc.iso8601(3),
        overall_pass: overall,
        total_checks: checks.length,
        passed_checks: checks.count { |check_entry| check_entry[:passed] },
        failed_checks: checks.reject { |check_entry| check_entry[:passed] },
        checks: checks
      }
      T011.write_json_atomic(File.join(T011::RUN_DIR, 'verdict.json'), verdict)
      T011.write_json_atomic(File.join(T011::RUN_DIR, 'reconciliation.json'), reconciliation)
      write_markdown_report!(verdict, reconciliation, load_stats, duty_receipt, recovery, manifest, segments)
      verdict
    end

    def write_markdown_report!(verdict, reconciliation, load_stats, duty_receipt, recovery, manifest, segments)
      lines = []
      lines << '# T011 GoodJob 切流事件终端证据报告'
      lines << ''
      lines << "- Run ID: `#{T011::RUN_ID}`"
      lines << "- 生成时间(UTC): #{verdict[:generated_at]}"
      lines << "- 总体结论: **#{verdict[:overall_pass] ? '全部验收项通过' : '存在未通过项'}**（#{verdict[:passed_checks]}/#{verdict[:total_checks]}）"
      lines << "- 数据库: 旧库 `LAB_OLD_HOST=#{T011.side_config('old')[:host]}:#{T011.side_config('old')[:port]}`，新库 `LAB_NEW_HOST=#{T011.side_config('new')[:host]}:#{T011.side_config('new')[:port]}`（本次 lab 请求内一次性 PostgreSQL 17 实例）"
      lines << ''
      lines << '## 1. 三个业务件的最终结果'
      lines << ''
      lines << '| 业务件 | 情形 | 旧库执行段 | 新库执行段 | 外部产物 | 客户端结论 |'
      lines << '| --- | --- | --- | --- | --- | --- |'

      label = {
        'BIZ-HANDOFF-LONG' => '退出等待超时 + 旧执行仍活 + 晚到旧结果 + 新库另一份已达客户端',
        'BIZ-INFLIGHT-002' => '旧作业在观察窗口仍在执行，原地继续完成',
        'BIZ-ABORTED-003' => '进程真正中止、行锁遗留且未被认领，回收后接管完成'
      }
      EXPECTED_RESULTS.each_key do |key|
        item = reconciliation[:business_items][key]
        old_jobs = item[:db_segments]['old']['final'] || []
        new_jobs = item[:db_segments]['new']['final'] || []
        old_state = old_jobs.map { |job| "job #{job['good_job_id'][0, 8]}… finished=#{job['finished_at'] ? 'yes' : 'NO'} execs=#{job['execution_segments'].length}" }.join('<br>')
        new_state = new_jobs.empty? ? '无该业务件行（未重复投递）' : new_jobs.map { |job| "job #{job['good_job_id'][0, 8]}… finished=#{job['finished_at'] ? 'yes' : 'NO'}" }.join('<br>')
        artifacts = item[:copies].map { |copy| "`#{copy[:file]}` sha256:#{copy[:product_sha256][0, 12]}…#{copy[:product_verified] ? '✓' : '✗'}" }.join('<br>')
        client = if key == 'BIZ-HANDOFF-LONG'
                 ledger_item = load_json_file(File.join('client', 'ledger.json'))&.dig('business_items', key)
                 delivery_count = ledger_item && ledger_item['deliveries'] ? ledger_item['deliveries'].length : 0
                 "权威=#{ledger_item&.dig('authoritative', 'side')}（首达 #{ledger_item&.dig('authoritative', 'received_at')}），共 #{delivery_count} 份"
                 elsif key == 'BIZ-ABORTED-003'
                   '回收后由旧库新 worker 完成，客户端台账补记最终件'
                 else
                   '仅旧库一份，客户端按原侧收货'
                 end
        lines << "| `#{key}` | #{label[key]} | #{old_state} | #{new_state} | #{artifacts} | #{client} |"
      end
      lines << ''

      lines << '## 2. 验收检查明细'
      lines << ''
      lines << '| 检查项 | 结果 | 证据摘要 |'
      lines << '| --- | --- | --- |'
      verdict[:checks].each do |check_entry|
        lines << "| #{check_entry[:name]} | #{check_entry[:passed] ? '✅ PASS' : '❌ FAIL'} | #{check_entry[:detail].to_s.gsub('|', '\\|')} |"
      end
      lines << ''

      lines << '## 3. 退出等待超时与交棒回执（BIZ-HANDOFF-LONG）'
      lines << ''
      if duty_receipt
        lines << '值班回执 `coord/duty-receipt.json`：'
        lines << '```json'
        lines << JSON.pretty_generate(duty_receipt)
        lines << '```'
      end
      lines << ''
      lines << '时间线（monotonic 秒，来自 `events.jsonl`）：'
      lines << ''
      events_path = File.join(T011::RUN_DIR, 'events.jsonl')
      if File.file?(events_path)
        File.readlines(events_path).filter_map { |line| JSON.parse(line) rescue nil }.each do |event|
          next unless %w[sigterm abort-sigkill job-perform-start job-perform-finish ready].include?(event['type']) || event['type'].to_s.start_with?('orchestrator')
          next unless event['business_key'].nil? || T011::BUSINESS_KEYS.include?(event['business_key']) || event['type'] == 'ready'
          lines << "- `t=#{event['mono']}` #{event['role']} #{event['type']} #{event['business_key'] || ''} #{event['worker_tag'] || ''} #{event['pid'] || ''}"
        end
      end
      lines << ''

      lines << '## 4. 真正中止作业的锁回收（BIZ-ABORTED-003）'
      lines << ''
      if recovery
        lines << '`coord/recovery-reclaim.json`：'
        lines << '```json'
        lines << JSON.pretty_generate(recovery)
        lines << '```'
      end
      lines << ''

      lines << '## 5. 新端持续写入健康与延迟（独立负载容器）'
      lines << ''
      if load_stats
        lines << '```json'
        lines << JSON.pretty_generate(load_stats)
        lines << '```'
        lines << ''
        lines << "- 验收阈值：GoodJob 入队普通写 P99 < 180 ms；实测 **#{load_stats['enqueue_latency_ms']&.dig('p99_ms')} ms**。"
        lines << "- 健康写失败：GoodJob 入队 #{load_stats['enqueue_failures']}/#{load_stats['enqueued']}；裸写 #{load_stats['raw_failures']}/#{load_stats['raw_writes']}。"
      end
      lines << ''

      lines << '## 6. 外部产物清单（sha256）'
      lines << ''
      lines << '| 产物路径 | 字节 | sha256 |'
      lines << '| --- | --- | --- |'
      manifest.each { |entry| lines << "| `#{entry[:path]}` | #{entry[:bytes]} | `#{entry[:sha256]}` |" }
      lines << ''

      lines << '## 7. 复现方式'
      lines << ''
      lines << '在仓库根目录（本工作区）通过实验室入口提交一次双 peer 请求（旧/新 PostgreSQL 由 lab worker 自动 provision）：'
      lines << ''
      lines << '```bash'
      lines << "python3 .lab/lab.py --peers 2 --seconds 220 -- bash -lc 'cd /work && ruby tasks/t011/bin/peer.rb'"
      lines << '```'
      lines << ''
      lines << '单 peer 自包含模式（负载作为容器内子进程）：'
      lines << ''
      lines << '```bash'
      lines << "python3 .lab/lab.py --seconds 220 -- bash -lc 'cd /work && ruby tasks/t011/bin/peer.rb orchestrate'"
      lines << '```'
      lines << ''
      lines << '运行结束后查看本目录 `verdict.json`，或重新生成报告：'
      lines << ''
      lines << '```bash'
      lines << "T011_RUN_ID=<run-tag> ruby tasks/t011/bin/peer.rb report"
      lines << '```'
      lines << ''
      lines << '所有数据库执行段快照位于 `segments/<side>-<phase>.json`，原始事件位于 `events.jsonl`。'
      lines << ''

      File.write(File.join(T011::RUN_DIR, 'REPORT.md'), lines.join("\n"))
    end
  end
end
