# frozen_string_literal: true

# Entry point for the T013 two-database, multi-container scene.
#
# Full run from the workspace (macOS host) through the Linux laboratory:
#
#   python3 .lab/lab.py --peers 4 --seconds 220 -- \
#     bash -lc 'ruby /work/scenarios/t013_parameter_rollover/run_scene.rb'
#
# With no ARGV role, LAB_PEER selects:
#   0 -> old side workload + final cross-DB aggregation/report
#   1 -> new side workload (seeded new batch + compatible legacy reads)
#   2 -> deterministic rejection / cross-generation / smooth reload probes
#   3 -> enqueue P95 benchmark
#
# Fast single-container smoke against LAB_OLD:
#   python3 .lab/lab.py --seconds 150 -- \
#     bash -lc 'ruby /work/scenarios/t013_parameter_rollover/run_scene.rb smoke'

require_relative "lib/archive_scene"
require_relative "lib/aggregate"

module Roles
  module Smoke
    module_function

    def run
      ArchiveScene.ensure_dirs
      ArchiveScene.bootstrap_good_job!
      ENV["SCENE_SIDE"] = "old"
      ArchiveScene.setup_schema!("old")

      ArchiveScene.enqueue_versioned(LegacyArchiveExportJob, "legacy", "SMOKE-0001")
      ArchiveScene.enqueue_versioned(NewArchiveExportJob, "new", "SMOKE-0001")
      stats = ArchiveScene.run_worker!("archive", ArchiveScene.monotonic + 60,
                                       generations: %w[legacy new], idle_timeout: 8)
      puts "SMOKE worker stats=#{stats.inspect}"

      rows = T013ArchiveArtifact.where(request_no: "SMOKE-0001").index_by(&:generation)
      raise "smoke: expected legacy artifact" unless rows["legacy"]
      raise "smoke: expected new artifact" unless rows["new"]
      raise "smoke: legacy digest mismatch" unless rows["legacy"].args_digest == ArchiveScene::Canonical.args_digest("legacy", "SMOKE-0001")
      raise "smoke: new digest mismatch" unless rows["new"].args_digest == ArchiveScene::Canonical.args_digest("new", "SMOKE-0001")
      raise "smoke: artifact file missing" unless File.file?(rows["legacy"].artifact_path) && File.file?(rows["new"].artifact_path)

      bad = ArchiveScene.raw_envelope(job_class: "ArchiveExportJob", job_id: SecureRandom.uuid,
                                      arguments: [], format: ArchiveScene::FUTURE_FORMAT, generation: "future-v9")
      bad["_t013_tag"] = "SMOKE-FUTURE"
      ArchiveScene.seed_raw_payload!("reject", bad, "SMOKE-FUTURE")
      rej = ArchiveScene.run_worker!("reject", ArchiveScene.monotonic + 40,
                                     generations: [], idle_timeout: 6)
      puts "SMOKE reject stats=#{rej.inspect}"
      row = GoodJob::Job.where(queue_name: "reject").first
      raise "smoke: rejection row missing" unless row
      raise "smoke: wrong error #{row.error}" unless row.error.to_s.start_with?("GoodJob::Job::UnsupportedParameterFormatError")
      raise "smoke: rejection retried #{row.executions_count}" unless row.executions_count == 1
      puts "SMOKE_OK report_dir=#{ArchiveScene.run_dir}"
    end
  end

  module OldSide
    module_function

    def run
      ArchiveScene.ensure_dirs
      ArchiveScene.bootstrap_good_job!
      ENV["SCENE_SIDE"] = "old"
      ArchiveScene.setup_schema!("old")

      ArchiveScene::Canonical::PAIR_NUMBERS.each do |request_no|
        ArchiveScene.enqueue_versioned(LegacyArchiveExportJob, "legacy", request_no)
      end
      seed_old_rejections

      start = ArchiveScene.monotonic
      producer_stop = start + ArchiveScene::WINDOW_SECONDS
      worker_deadline = start + ArchiveScene::WORK_SECONDS
      producer = Thread.new do
        ArchiveScene.run_producer!(generation: "legacy", prefix: "ARCH-CONT-OLD",
                                   stop_at: producer_stop, rate_hz: 5)
      end
      worker_stats = ArchiveScene.run_worker!("archive,reject", worker_deadline,
                                              generations: ["legacy"], idle_timeout: 12)
      producer_stats = producer.value

      db_summary = side_db_summary("old", %w[archive reject])
      result = {
        role: "old", peer: 0, side: "old", status: "ok",
        seeded_pair_numbers: ArchiveScene::Canonical::PAIR_NUMBERS.size,
        seeded_rejections: 4,
        producer: producer_stats, worker: worker_stats, db_summary: db_summary,
      }
      ArchiveScene.write_peer_result(0, result)
      ArchiveScene.log("old side complete: #{result[:producer].inspect} #{result[:worker].inspect}")

      report = ArchiveScene::Aggregate.run
      exit(report[:passed] ? 0 : 2)
    rescue StandardError => e
      ArchiveScene.log("OLD FATAL #{e.class}: #{e.message}\n#{e.backtrace.first(15).join("\n")}")
      ArchiveScene.write_peer_result(0, { role: "old", peer: 0, status: "failed",
                                            error: "#{e.class}: #{e.message}", backtrace: e.backtrace.first(20) })
      raise
    end

    def seed_old_rejections
      variants = [
        ["REJ-OLD-FUTURE", ArchiveScene::FUTURE_FORMAT, "future-v9", []],
        ["REJ-OLD-MALFORMED", nil, nil, "not-an-array"],
        ["REJ-OLD-LEGACY-BAD", ArchiveScene::LEGACY_FORMAT, "legacy", {}],
        ["REJ-OLD-NEW-FORMAT", ArchiveScene::NEW_FORMAT, "new",
         { "archive_params" => { "requestNumber" => "REJ-OLD-NEW-FORMAT", "profile" => "x", "bundle" => "y" } }],
      ]
      variants.each do |tag, format, generation, arguments|
        data = ArchiveScene.raw_envelope(job_class: "ArchiveExportJob", job_id: SecureRandom.uuid,
                                         arguments: arguments, format: format, generation: generation)
        data["_t013_tag"] = tag
        ArchiveScene.seed_raw_payload!("reject", data, tag)
      end
    end

    def side_db_summary(side, queues)
      conn = ArchiveScene.pg_conn(side)
      begin
        sql = <<~SQL
          SELECT queue_name, count(*) AS total,
                 count(*) FILTER (WHERE finished_at IS NOT NULL) AS finished,
                 count(*) FILTER (WHERE error IS NOT NULL) AS errored
          FROM good_jobs WHERE queue_name IN (#{queues.map { |q| "'#{q}'" }.join(",")})
          GROUP BY queue_name ORDER BY queue_name
        SQL
        conn.exec(sql).to_a
      ensure
        conn.close
      end
    end
  end

  module NewSide
    module_function

    def run
      ArchiveScene.ensure_dirs
      ArchiveScene.bootstrap_good_job!
      ENV["SCENE_SIDE"] = "new"
      ArchiveScene.setup_schema!("new")

      ArchiveScene::Canonical::PAIR_NUMBERS.each do |request_no|
        ArchiveScene.enqueue_versioned(NewArchiveExportJob, "new", request_no)
      end
      ArchiveScene::Canonical::NEW_BATCH.each do |request_no|
        ArchiveScene.enqueue_versioned(NewArchiveExportJob, "new", request_no)
      end
      ArchiveScene::Canonical::MIGRATION_LEGACY.each do |request_no|
        ArchiveScene.enqueue_versioned(LegacyArchiveExportJob, "legacy", request_no)
      end

      start = ArchiveScene.monotonic
      producer_stop = start + ArchiveScene::WINDOW_SECONDS
      worker_deadline = start + ArchiveScene::WORK_SECONDS
      producer = Thread.new do
        ArchiveScene.run_producer!(generation: "new", prefix: "ARCH-CONT-NEW",
                                   stop_at: producer_stop, rate_hz: 5)
      end
      worker_stats = ArchiveScene.run_worker!("archive", worker_deadline,
                                              generations: %w[legacy new], idle_timeout: 12)
      producer_stats = producer.value

      db_summary = OldSide.side_db_summary("new", ["archive"])
      ledger_count = T013ArchiveArtifact.count
      result = {
        role: "new", peer: 1, side: "new", status: "ok",
        seeded_pair_numbers: ArchiveScene::Canonical::PAIR_NUMBERS.size,
        seeded_new_batch: ArchiveScene::Canonical::NEW_BATCH.size,
        seeded_migration_legacy: ArchiveScene::Canonical::MIGRATION_LEGACY.size,
        ledger_count: ledger_count, producer: producer_stats, worker: worker_stats, db_summary: db_summary,
      }
      ArchiveScene.write_peer_result(1, result)
      ArchiveScene.log("new side complete: #{result[:producer].inspect} #{result[:worker].inspect}")
    rescue StandardError => e
      ArchiveScene.log("NEW FATAL #{e.class}: #{e.message}\n#{e.backtrace.first(15).join("\n")}")
      ArchiveScene.write_peer_result(1, { role: "new", peer: 1, status: "failed",
                                          error: "#{e.class}: #{e.message}", backtrace: e.backtrace.first(20) })
      raise
    end
  end

  module ReloadProbes
    module_function

    def run
      ArchiveScene.ensure_dirs
      ArchiveScene.bootstrap_good_job!
      ENV["SCENE_SIDE"] = "new"
      unless ArchiveScene.wait_for_marker("schema-new", timeout: 120)
        raise "new schema marker never appeared"
      end
      ArchiveScene.connect_ar!("new")

      phase_a = rejection_phase
      phase_b = cross_generation_phase
      phase_c = reload_phase

      result = { role: "reload", peer: 2, side: "new", status: "ok",
                phases: { reject2: phase_a, cross_legacy_only: phase_b, cross2_reloaded: phase_c } }
      ArchiveScene.write_peer_result(2, result)
      ArchiveScene.log("reload probes complete")
    rescue StandardError => e
      ArchiveScene.log("RELOAD FATAL #{e.class}: #{e.message}\n#{e.backtrace.first(15).join("\n")}")
      ArchiveScene.write_peer_result(2, { role: "reload", peer: 2, status: "failed",
                                          error: "#{e.class}: #{e.message}", backtrace: e.backtrace.first(20) })
      raise
    end

    def rejection_phase
      variants = [
        ["REJ2-FUTURE", ArchiveScene::FUTURE_FORMAT, "future-v9", []],
        ["REJ2-MALFORMED", nil, nil, "broken-arguments"],
        ["REJ2-LEGACY-BAD", ArchiveScene::LEGACY_FORMAT, "legacy", {}],
        ["REJ2-NEW-BAD", ArchiveScene::NEW_FORMAT, "new", {}],
      ]
      variants.each do |tag, format, generation, arguments|
        data = ArchiveScene.raw_envelope(job_class: "ArchiveExportJob", job_id: SecureRandom.uuid,
                                         arguments: arguments, format: format, generation: generation)
        data["_t013_tag"] = tag
        ArchiveScene.seed_raw_payload!("reject2", data, tag)
      end
      stats = ArchiveScene.run_worker!("reject2", ArchiveScene.monotonic + 45,
                                       generations: %w[legacy new], idle_timeout: 6)
      rows = GoodJob::Job.where(queue_name: "reject2").pluck(:error, :executions_count)
      { worker: stats, rows: rows.map { |error, executions| { error: error.to_s[0, 160], executions_count: executions } } }
    end

    def cross_generation_phase
      ArchiveScene::Canonical::CROSS_PAIR_NUMBERS.each do |request_no|
        ArchiveScene.enqueue_versioned(LegacyArchiveExportJob, "legacy", request_no, queue: "cross")
        ArchiveScene.enqueue_versioned(NewArchiveExportJob, "new", request_no, queue: "cross")
      end
      stats = ArchiveScene.run_worker!("cross", ArchiveScene.monotonic + 60,
                                       generations: ["legacy"], idle_timeout: 8)
      rows = GoodJob::Job.where(queue_name: "cross").pluck(:job_class, :error, :executions_count)
      { worker: stats, rows: rows.map { |klass, error, executions| { job_class: klass, error: error.to_s[0, 200], executions_count: executions } } }
    end

    def reload_phase
      ArchiveScene::Canonical::CROSS2_NUMBERS.each do |request_no|
        ArchiveScene.enqueue_versioned(LegacyArchiveExportJob, "legacy", request_no, queue: "cross2")
        ArchiveScene.enqueue_versioned(NewArchiveExportJob, "new", request_no, queue: "cross2")
      end
      stats = ArchiveScene.run_worker!("cross2", ArchiveScene.monotonic + 60,
                                       generations: %w[legacy new], idle_timeout: 8)
      { worker: stats, ledger_count: T013ArchiveArtifact.where("request_no LIKE 'CROSS2-%'").count }
    end
  end

  module Benchmark
    module_function

    def run
      ArchiveScene.ensure_dirs
      ArchiveScene.bootstrap_good_job!
      ENV["SCENE_SIDE"] = "new"
      unless ArchiveScene.wait_for_marker("schema-new", timeout: 120)
        raise "new schema marker never appeared"
      end
      ArchiveScene.connect_ar!("new")

      warmup(40)
      # Alternate baseline (standard ActiveJob envelope) and switch (versioned
      # stamped envelope) rounds so both P95 samples see the same background
      # load from the other containers.
      baseline_samples = []
      switch_samples = []
      rounds = 4
      per_round = 100
      rounds.times do |round|
        baseline_samples.concat(measure_standard_samples(per_round, "bench-base-r#{round}"))
        switch_samples.concat(measure_versioned_samples(per_round, "bench-switch-r#{round}", "new"))
        sleep 0.2
      end
      baseline = summarize(baseline_samples, baseline_samples.size)
      switch = summarize(switch_samples, switch_samples.size)
      ratio = (switch[:p95_ms] / baseline[:p95_ms]).round(4) if baseline[:p95_ms].positive?

      correctness = correctness_pair

      result = {
        role: "bench", peer: 3, side: "new", status: "ok",
        benchmark: { baseline: baseline, switch: switch, ratio_p95: ratio, threshold: 1.25,
                     rounds: rounds, per_round: per_round, note: "alternating rounds under concurrent NEW-side load" },
        correctness: correctness,
      }
      ArchiveScene.write_peer_result(3, result)
      ArchiveScene.log("benchmark p95 baseline=#{baseline[:p95_ms]}ms switch=#{switch[:p95_ms]}ms ratio=#{ratio}")
    rescue StandardError => e
      ArchiveScene.log("BENCH FATAL #{e.class}: #{e.message}\n#{e.backtrace.first(15).join("\n")}")
      ArchiveScene.write_peer_result(3, { role: "bench", peer: 3, status: "failed",
                                          error: "#{e.class}: #{e.message}", backtrace: e.backtrace.first(20) })
      raise
    end

    def warmup(count)
      count.times do |index|
        job = ArchiveExportJob.new("WARM-#{index}", ArchiveScene::Canonical.params("new", "WARM-#{index}"))
        job.queue_name = "bench-warm"
        GoodJob::Job.enqueue(job)
      end
    end

    def measure_standard_samples(count, queue)
      samples = []
      count.times do |index|
        job = ArchiveExportJob.new("BENCH-#{queue}-#{index}", ArchiveScene::Canonical.params("new", "BENCH-#{queue}-#{index}"))
        job.queue_name = queue
        start = ArchiveScene.monotonic
        GoodJob::Job.enqueue(job)
        samples << (ArchiveScene.monotonic - start) * 1000.0
      end
      samples
    end

    def measure_versioned_samples(count, queue, generation)
      job_class = generation == "legacy" ? LegacyArchiveExportJob : NewArchiveExportJob
      samples = []
      count.times do |index|
        request_no = "BENCH-#{queue}-#{index}"
        job = job_class.new(*ArchiveScene::Canonical.args(generation, request_no))
        job.queue_name = queue
        start = ArchiveScene.monotonic
        GoodJob::Job.enqueue(job)
        samples << (ArchiveScene.monotonic - start) * 1000.0
      end
      samples
    end

    def summarize(samples, count)
      {
        count: count,
        p50_ms: ArchiveScene.percentile(samples, 0.50).round(3),
        p95_ms: ArchiveScene.percentile(samples, 0.95).round(3),
        p99_ms: ArchiveScene.percentile(samples, 0.99).round(3),
        mean_ms: (samples.sum / samples.length).round(3),
        max_ms: samples.max.round(3),
      }
    end

    def correctness_pair
      ArchiveScene.enqueue_versioned(LegacyArchiveExportJob, "legacy", "BENCHOK-0001", queue: "bench-ok")
      ArchiveScene.enqueue_versioned(NewArchiveExportJob, "new", "BENCHOK-0002", queue: "bench-ok")
      stats = ArchiveScene.run_worker!("bench-ok", ArchiveScene.monotonic + 30,
                                       generations: %w[legacy new], idle_timeout: 6)
      rows = T013ArchiveArtifact.where(request_no: %w[BENCHOK-0001 BENCHOK-0002]).pluck(:request_no, :generation, :args_digest)
      { worker: stats, ledger: rows }
    end
  end
end

role = ARGV[0] || { "0" => "old", "1" => "new", "2" => "reload", "3" => "bench" }.fetch(ENV["LAB_PEER"].to_s, "smoke")

case role
when "smoke" then Roles::Smoke.run
when "old" then Roles::OldSide.run
when "new" then Roles::NewSide.run
when "reload" then Roles::ReloadProbes.run
when "bench" then Roles::Benchmark.run
when "aggregate" then report = ArchiveScene::Aggregate.run; exit(report[:passed] ? 0 : 2)
else
  warn "unknown role: #{role}"
  exit 64
end
