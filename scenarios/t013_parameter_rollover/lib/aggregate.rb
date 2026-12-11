# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"

module ArchiveScene
  # Cross-container final verification. Runs in the peer-0 (old-side) container
  # after the workload window and independently reads both PostgreSQL databases
  # and the shared artifact directory.
  module Aggregate
    module_function

    def run
      ArchiveScene.ensure_dirs
      wait_for_peers
      peers = (0..3).map { |peer| ArchiveScene.read_peer_result(peer) }

      checks = []
      add(checks, "peers", "四个客户端角色都完成并写出结果", peers.all? { |p| p && p["status"] != "failed" },
          peers: peers.map { |p| p ? { peer: p["peer"], role: p["role"], status: p["status"] } : nil })

      ledger = load_ledger
      audit_ledger_files(checks, ledger)
      audit_pair_numbers(checks, ledger)
      audit_seeded_batches(checks, ledger)
      audit_archive_queues(checks)
      audit_rejections(checks)
      audit_cross_generation(checks, ledger)
      audit_reload(checks, ledger)
      audit_benchmark(checks, peers)

      passed = checks.all? { |check| check[:result] == "met" }
      report = {
        question_id: "feedback-20261210-system-storage-400-T013",
        title: "ActiveJob 参数版本滚动切换",
        experiment: ArchiveScene.experiment,
        generated_at: Time.now.utc.iso8601(3),
        passed: passed,
        checks: checks,
        peers: peers,
        ledger_count: ledger.size,
        artifact_root: ArchiveScene.artifacts_root,
      }
      ArchiveScene.write_json_atomic(File.join(ArchiveScene.run_dir, "report.json"), report)
      write_markdown(report)
      package_evidence(report)
      print_summary(report)
      report
    end

    # Copy the verdict and per-peer receipts into a tracked (non-gitignored)
    # evidence directory so the result survives cleanup of the ephemeral run dir.
    def package_evidence(report)
      evidence_dir = File.join(SCENARIO_ROOT, "evidence", ArchiveScene.experiment)
      FileUtils.mkdir_p(File.join(evidence_dir, "results"))
      FileUtils.cp(File.join(ArchiveScene.run_dir, "report.json"), File.join(evidence_dir, "report.json"))
      FileUtils.cp(File.join(ArchiveScene.run_dir, "REPORT.md"), File.join(evidence_dir, "REPORT.md"))
      Dir[File.join(ArchiveScene.results_dir, "peer-*.json")].each do |path|
        FileUtils.cp(path, File.join(evidence_dir, "results", File.basename(path)))
      end
      ArchiveScene.log("evidence packaged at #{evidence_dir}")
    end

    def wait_for_peers
      deadline = ArchiveScene.monotonic + 100
      (1..3).each do |peer|
        until ArchiveScene.read_peer_result(peer)
          break if ArchiveScene.monotonic > deadline
          sleep 0.5
        end
      end
    end

    def add(checks, id, requirement, passed, details = {})
      checks << { id: id, requirement: requirement, result: passed ? "met" : "unmet", **details }
      ArchiveScene.log("CHECK #{passed ? "PASS" : "FAIL"} #{id}: #{requirement}")
      passed
    end

    def pg_exec(side, sql, params = [])
      conn = ArchiveScene.pg_conn(side)
      begin
        conn.exec_params(sql, params).to_a
      ensure
        conn.close
      end
    end

    def load_ledger
      rows = {}
      %w[old new].each do |side|
        pg_exec(side, "SELECT * FROM t013_archive_artifacts").each do |row|
          key = [row["side"], row["request_no"], row["generation"]]
          rows[key] = row
        end
      end
      rows
    end

    def digest_ok?(row, generation, request_no)
      row["args_digest"] == ArchiveScene::Canonical.args_digest(generation, request_no) &&
        row["artifact_sha256"] == ArchiveScene::Canonical.artifact_sha256(generation, request_no)
    end

    def audit_ledger_files(checks, ledger)
      mismatches = []
      ledger.each_value do |row|
        path = row["artifact_path"]
        if File.file?(path)
          actual = Digest::SHA256.file(path).hexdigest
          expected_bytes = ArchiveScene::Canonical.artifact_bytes(row["generation"], row["request_no"])
          expected_sha = Digest::SHA256.hexdigest(expected_bytes)
          mismatches << { path: path, reason: "sha mismatch", row_sha: row["artifact_sha256"], file_sha: actual, expected_sha: expected_sha } unless actual == row["artifact_sha256"] && actual == expected_sha
        else
          mismatches << { path: path, reason: "artifact file missing" }
        end
      end
      add(checks, "artifact-files",
          "台账中每个产物文件都存在，且字节摘要与该代原件的确定性产物一致",
          mismatches.empty? && !ledger.empty?,
          ledger_rows: ledger.size, mismatches: mismatches.first(10))
    end

    def audit_pair_numbers(checks, ledger)
      failures = []
      evidence = []
      ArchiveScene::Canonical::PAIR_NUMBERS.each do |no|
        old_row = ledger[["old", no, "legacy"]]
        new_row = ledger[["new", no, "new"]]
        old_ok = old_row && digest_ok?(old_row, "legacy", no)
        new_ok = new_row && digest_ok?(new_row, "new", no)
        old_cross = File.exist?(File.join(ArchiveScene.artifacts_root, "old", "#{no}__new.bin"))
        new_cross = File.exist?(File.join(ArchiveScene.artifacts_root, "new", "#{no}__legacy.bin"))
        evidence << { request_no: no, old_legacy: old_ok, new_new: new_ok, cross_file_old_has_new: old_cross, cross_file_new_has_legacy: new_cross }
        failures << { no: no, old: old_ok, new: new_ok, cross: old_cross || new_cross } unless old_ok && new_ok && !old_cross && !new_cross
      end
      add(checks, "same-number-pairs",
          "20 个同号请求在两库分别按旧版/新版参数产出与原件相符的摘要，且不跨代落文件",
          failures.empty?, pairs: ArchiveScene::Canonical::PAIR_NUMBERS.size, failures: failures.first(10), evidence: evidence.first(5))
    end

    def audit_seeded_batches(checks, ledger)
      new_batch = ArchiveScene::Canonical::NEW_BATCH.map do |no|
        row = ledger[["new", no, "new"]]
        row && digest_ok?(row, "new", no)
      end
      legacy_migration = ArchiveScene::Canonical::MIGRATION_LEGACY.map do |no|
        row = ledger[["new", no, "legacy"]]
        row && digest_ok?(row, "legacy", no)
      end
      add(checks, "seeded-batches",
          "目标库预置的一批新版（24）与新 worker 兼容读取的旧版迁移批（10）全部与原件相符",
          new_batch.all? && legacy_migration.all?,
          new_batch_count: new_batch.size, new_batch_ok: new_batch.count(true),
          legacy_migration_count: legacy_migration.size, legacy_migration_ok: legacy_migration.count(true))
    end

    def audit_archive_queues(checks)
      summaries = {}
      ok = true
      detail = {}
      %w[old new].each do |side|
        rows = pg_exec(side, <<~SQL)
          SELECT queue_name,
                 count(*) AS total,
                 count(*) FILTER (WHERE finished_at IS NOT NULL) AS finished,
                 count(*) FILTER (WHERE error IS NOT NULL) AS errored,
                 count(*) FILTER (WHERE executions_count = 1) AS exec_once
          FROM good_jobs
          WHERE queue_name = 'archive'
          GROUP BY queue_name
        SQL
        summary = rows.first || {}
        summaries[side] = summary
        side_ok = summary["total"].to_i > 0 && summary["finished"].to_i == summary["total"].to_i &&
                  summary["errored"].to_i == 0 && summary["exec_once"].to_i == summary["total"].to_i
        ok &&= side_ok
        detail[side] = summary
      end
      add(checks, "continuous-delivery",
          "两套库 archive 队列的合法旧版/新版持续投递全部完成、零错误且各执行一次",
          ok, summaries: detail)
    end

    def reject_rows(side, queue, tags)
      placeholders = tags.each_with_index.map { |_tag, index| "$#{index + 2}" }.join(",")
      sql = <<~SQL
        SELECT id, queue_name, error, executions_count,
               (finished_at IS NOT NULL) AS finished,
               serialized_params->>'_t013_tag' AS tag
        FROM good_jobs
        WHERE queue_name = $1
          AND serialized_params->>'_t013_tag' IN (#{placeholders})
        ORDER BY tag
      SQL
      pg_exec(side, sql, [queue] + tags)
    end

    def audit_rejections(checks)
      expected = {
        "old" => [
          ["reject", %w[REJ-OLD-FUTURE REJ-OLD-MALFORMED REJ-OLD-LEGACY-BAD REJ-OLD-NEW-FORMAT]],
        ],
        "new" => [
          ["reject2", %w[REJ2-FUTURE REJ2-MALFORMED REJ2-LEGACY-BAD REJ2-NEW-BAD]],
        ],
      }
      all_rows = []
      failures = []
      expected.each do |side, queues|
        queues.each do |queue, tags|
          rows = reject_rows(side, queue, tags)
          all_rows.concat(rows.map { |r| r.merge("side" => side) })
          tags.each do |tag|
            row = rows.find { |r| r["tag"] == tag }
            if row.nil?
              failures << { tag: tag, reason: "row missing" }
              next
            end
            correct_error = row["error"].to_s.start_with?("GoodJob::Job::UnsupportedParameterFormatError")
            terminal = row["finished"] == "t" || row["finished"] == true
            once = row["executions_count"].to_i == 1
            failures << { tag: tag, error: row["error"], correct_error: correct_error, terminal: terminal, executions_count: row["executions_count"] } unless correct_error && terminal && once
          end
        end
      end
      add(checks, "deterministic-rejection",
          "未知格式、结构损坏、解码器契约失败和错代格式都被确定拒绝：专属错误、终态、仅一次执行",
          failures.empty?, rejected_rows: all_rows.size, failures: failures)
    end

    def audit_cross_generation(checks, ledger)
      numbers = ArchiveScene::Canonical::CROSS_PAIR_NUMBERS
      legacy_artifacts = numbers.map { |no| row = ledger[["new", no, "legacy"]]; row && digest_ok?(row, "legacy", no) }
      new_artifacts_absent = numbers.none? { |no| ledger[["new", no, "new"]] }

      rows = pg_exec("new", <<~SQL)
        SELECT id, error, executions_count, (finished_at IS NOT NULL) AS finished, serialized_params
        FROM good_jobs WHERE queue_name = 'cross' ORDER BY created_at
      SQL
      rejected_new = []
      rows.each do |row|
        data = JSON.parse(row["serialized_params"])
        format_id = data.dig("_good_job", "parameter_format")
        next unless format_id == ArchiveScene::NEW_FORMAT

        rejected_new << {
          job_id: data["job_id"],
          request_no: data.dig("arguments", "archive_params", "requestNumber"),
          error_class: row["error"].to_s.split(": ", 2).first,
          names_format: row["error"].to_s.include?(ArchiveScene::NEW_FORMAT),
          terminal: row["finished"] == "t" || row["finished"] == true,
          executions_count: row["executions_count"],
        }
      end
      rejection_ok = rejected_new.size == numbers.size &&
                     rejected_new.all? { |r| r[:error_class] == "GoodJob::Job::UnsupportedParameterFormatError" && r[:names_format] && r[:terminal] && r[:executions_count].to_i == 1 }

      add(checks, "same-number-cross-generation",
          "同号 CROSS 请求交旧代 worker 时：旧版各出正确产物，新版被清晰拒绝而非反解成默认对象或串用旧产物",
          legacy_artifacts.all? && new_artifacts_absent && rejection_ok,
          legacy_artifacts_ok: legacy_artifacts.count(true), new_ledger_rows: ledger.select { |k, _| k[0] == "new" && k[1].to_s.start_with?("CROSS-") && k[2] == "new" }.size,
          rejected_new: rejected_new)
    end

    def audit_reload(checks, ledger)
      numbers = ArchiveScene::Canonical::CROSS2_NUMBERS
      expected_keys = numbers.flat_map { |no| %w[legacy new].map { |generation| ["new", no, generation] } }
      artifacts_ok = expected_keys.all? do |key|
        row = ledger[key]
        generation = key[2]
        row && digest_ok?(row, generation, key[1])
      end
      rows = pg_exec("new", <<~SQL)
        SELECT count(*) AS total,
               count(*) FILTER (WHERE finished_at IS NOT NULL) AS finished,
               count(*) FILTER (WHERE error IS NOT NULL) AS errored,
               count(*) FILTER (WHERE executions_count = 1) AS exec_once
        FROM good_jobs WHERE queue_name = 'cross2'
      SQL
      summary = rows.first || {}
      queue_ok = summary["total"].to_i == expected_keys.size &&
                 summary["finished"].to_i == summary["total"].to_i &&
                 summary["errored"].to_i == 0 && summary["exec_once"].to_i == summary["total"].to_i
      add(checks, "smooth-reload",
          "重载为同时注册两代解码器的 worker 后，同号两代 CROSS2 作业全部零失败且产物相符",
          artifacts_ok && queue_ok, expected: expected_keys.size, summary: summary)
    end

    def audit_benchmark(checks, peers)
      bench_peer = peers.find { |p| p && p["role"] == "bench" }
      bench = bench_peer&.dig("benchmark") || {}
      ratio = bench["ratio_p95"]
      ratio_ok = ratio.is_a?(Numeric) && ratio <= 1.25 &&
                 bench["baseline"]&.dig("count").to_i >= 200 && bench["switch"]&.dig("count").to_i >= 200
      add(checks, "enqueue-p95",
          "目标侧健康入队 P95（带版本标记的新版路径）不超过切换前标准入队 P95 的 1.25 倍",
          ratio_ok, benchmark: bench, threshold: 1.25)
    end

    def write_markdown(report)
      lines = []
      lines << "# T013 ActiveJob 参数版本滚动切换 — 场景验收报告"
      lines << ""
      lines << "- 实验: `#{report[:experiment]}`"
      lines << "- 时间(UTC): #{report[:generated_at]}"
      lines << "- 总结: **#{report[:passed] ? "ALL CHECKS MET" : "CHECKS FAILED"}**"
      lines << ""
      lines << "| 检查 | 结果 | 验收要点 |"
      lines << "| --- | --- | --- |"
      report[:checks].each do |check|
        lines << "| `#{check[:id]}` | #{check[:result] == "met" ? "✅ met" : "❌ unmet"} | #{check[:requirement]} |"
      end
      lines << ""
      bench = report[:peers].find { |p| p&.dig("role") == "bench" }&.dig("benchmark")
      if bench
        lines << "## 入队 P95"
        lines << ""
        lines << "- 切换前标准路径 P95: #{bench["baseline"]["p95_ms"]} ms (n=#{bench["baseline"]["count"]})"
        lines << "- 切换期版本参数路径 P95: #{bench["switch"]["p95_ms"]} ms (n=#{bench["switch"]["count"]})"
        lines << "- 比值: #{bench["ratio_p95"]} (预算 ≤ 1.25)"
        lines << ""
      end
      File.write(File.join(ArchiveScene.run_dir, "REPORT.md"), lines.join("\n"))
    end

    def print_summary(report)
      puts "=" * 72
      puts "T013 SCENE REPORT #{report[:passed] ? "ALL_CHECKS_PASSED" : "SOME_CHECKS_FAILED"}"
      report[:checks].each { |c| puts format("  [%s] %-28s %s", c[:result].upcase, c[:id], c[:requirement]) }
      bench = report[:peers].find { |p| p&.dig("role") == "bench" }&.dig("benchmark")
      puts "  P95 ratio=#{bench&.dig("ratio_p95")} (baseline=#{bench&.dig("baseline")&.dig("p95_ms")}ms switch=#{bench&.dig("switch")&.dig("p95_ms")}ms)" if bench
      puts "REPORT_JSON=#{File.join(ArchiveScene.run_dir, "report.json")}"
      puts "=" * 72
    end
  end
end
