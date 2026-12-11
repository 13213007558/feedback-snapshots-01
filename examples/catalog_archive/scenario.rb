#!/usr/bin/env ruby
# frozen_string_literal: true

# End-to-end reference scenario for Faktory archive catalog cutover (task T021).
#
# Topology provided by the laboratory:
#   LAB_OLD_HOST/LAB_OLD_PORT  - independent Faktory broker "old"
#   LAB_NEW_HOST/LAB_NEW_PORT  - independent Faktory broker "new"
#   LAB_PEER                   - 0..N-1 index of this production container
#   LAB_EXPERIMENT             - shared run id for all peers of one request
#
# Run with three production containers:
#   python3 .lab/lab.py --peers 3 --seconds 220 -- \
#     ruby examples/catalog_archive/scenario.rb
#
# Peer 0 directs the cutover/rollback timeline and also runs a page worker
# thread; peers 1 and 2 run page worker loops. All three containers share the
# run directory on the mounted /work filesystem and coordinate through the
# locked JSON ledger.
require "json"
require "fileutils"
require "time"
require "securerandom"
require "faktory"

$stdout.sync = true

QUEUE = "archive-pages"
BENCH_QUEUE = "bench-p95"
CATALOG_NUMBER = "0007"
OLD_SOURCE = "archive-a"
NEW_SOURCE = "archive-b"
SLOW_SEQ = 8
SLOW_DELAY_MS = 5000

# Old catalog (source A, number 0007, accepted on the old broker) keeps
# deriving pages from already-read directory entries across the cutover.
OLD_WAVE_PRE_SWITCH = [1, 2, 3, 4]
OLD_WAVE_DURING_CUTOVER = [5, 6, 7, SLOW_SEQ]
OLD_WAVE_AFTER_ROLLBACK = [9, 10, 11, 12]
# New catalog (source B, same number 0007, accepted on the new broker).
NEW_WAVE_TRIAL_1 = [1, 2, 3, 4, 5, 6]
NEW_WAVE_TRIAL_2 = [7, 8, 9, 10, 11, 12]

ROOT = File.expand_path("../..", __dir__)
RUN_ID = ENV["LAB_EXPERIMENT"] || "local-#{Process.pid}-#{Time.now.to_i}"
RUN_DIR = File.join(ROOT, "examples", "catalog_archive", "runs", RUN_ID)
ART_DIR = File.join(RUN_DIR, "artifacts")
LEDGER_PATH = File.join(RUN_DIR, "ledger.json")
STOP_PATH = File.join(RUN_DIR, "STOP")
PHASE_PATH = File.join(RUN_DIR, "phase.json")
VERDICT_PATH = File.join(RUN_DIR, "verdict.json")
EVENTS_LOG = File.join(RUN_DIR, "events.log")
FileUtils.mkdir_p(ART_DIR)

OLD_HOST = ENV.fetch("LAB_OLD_HOST") { "127.0.0.1" }
OLD_PORT = (ENV["LAB_OLD_PORT"] || "7419").to_i
NEW_HOST = ENV.fetch("LAB_NEW_HOST") { "127.0.0.1" }
NEW_PORT = (ENV["LAB_NEW_PORT"] || "7419").to_i

def broker_url(host, port)
  "tcp://#{host}:#{port}"
end

def log_line(message)
  stamp = "#{Time.now.strftime("%H:%M:%S")}.#{(Time.now.usec / 1000).to_s.rjust(3, "0")}"
  line = "[#{stamp}] peer=#{ENV["LAB_PEER"] || "local"} #{message}"
  puts line
  File.open(EVENTS_LOG, "a") { |io| io.puts(line) }
rescue StandardError
  warn("log write failed: #{$! .message}")
end

def write_json_atomic(path, object)
  tmp = "#{path}.tmp-#{Process.pid}-#{Thread.current.object_id}"
  File.write(tmp, JSON.pretty_generate(object))
  File.rename(tmp, path)
end

def write_phase(phase, extra = {})
  write_json_atomic(PHASE_PATH, { phase: phase, at: Time.now.utc.iso8601 }.merge(extra))
  log_line("PHASE #{phase} #{extra.inspect}")
end

def artifact_basename(catalog_id, seq)
  format("art-%s-p%04d.json", catalog_id[0, 8], seq.to_i)
end

# Idempotent product construction: a redelivered page reuses its artifact.
def produce_artifact(catalog_id, page_key, seq)
  name = artifact_basename(catalog_id, seq)
  path = File.join(ART_DIR, name)
  unless File.exist?(path) && !File.zero?(path)
    product = {
      "schema" => "catalog-page-artifact/1",
      "page_key" => page_key,
      "catalog_id" => catalog_id,
      "catalog_number" => CATALOG_NUMBER,
      "seq" => seq,
      "produced_by_peer" => ENV["LAB_PEER"] || "local",
      "produced_at" => Time.now.utc.iso8601
    }
    tmp = "#{path}.tmp-#{Process.pid}-#{Thread.current.object_id}"
    File.write(tmp, JSON.pretty_generate(product))
    File.rename(tmp, path)
  end
  name
end

def percentile(values, fraction)
  sorted = values.sort
  return 0.0 if sorted.empty?
  index = (fraction * sorted.size).ceil - 1
  sorted[[index, 0].max]
end

def p95(values)
  percentile(values, 0.95)
end

##
# Production page worker loop. Consumes the shared archive-pages queue from
# BOTH independent brokers, records one idempotent result per page and a unique
# artifact, then acknowledges. Exits on the director STOP marker or deadline.
def run_worker(peer_id, deadline_monotonic)
  ledger = Faktory::Archive.file_ledger(LEDGER_PATH)
  clients = [
    Faktory::Client.new(url: broker_url(OLD_HOST, OLD_PORT), timeout: 10),
    Faktory::Client.new(url: broker_url(NEW_HOST, NEW_PORT), timeout: 10)
  ]
  processed = 0
  failed = 0
  alive_path = File.join(RUN_DIR, "worker-peer-#{peer_id}-alive.json")
  final_path = File.join(RUN_DIR, "worker-peer-#{peer_id}.json")
  last_alive = 0.0
  log_line("worker #{peer_id} starting against old=#{OLD_HOST}:#{OLD_PORT} new=#{NEW_HOST}:#{NEW_PORT}")

  until File.exist?(STOP_PATH) || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline_monotonic
    clients.each_with_index do |client, side_index|
      break if File.exist?(STOP_PATH)
      job =
        begin
          client.fetch(QUEUE)
        rescue StandardError => e
          log_line("FETCH_ERROR side=#{side_index} #{e.class}: #{e.message[0, 160]}")
          sleep(0.2)
          nil
        end
      next unless job

      processed += 1
      custom = job["custom"] || {}
      catalog = custom["archive_catalog"] || {}
      page = custom["archive_page"] || {}
      catalog_id = catalog["id"]
      page_key = page["page_key"]
      seq = (page["seq"] || 0).to_i
      hint = job["args"].is_a?(Array) ? job["args"][2] : nil
      delay_ms = hint.is_a?(Hash) ? hint["delay_ms"].to_i : 0

      begin
        sleep(delay_ms / 1000.0) if delay_ms.positive?
        artifact = produce_artifact(catalog_id, page_key, seq)
        ledger.record_result!(catalog_id, page_key, status: "succeeded", artifact: artifact, jid: job["jid"])
        client.ack(job["jid"])
        log_line("PAGE_OK side=#{side_index} catalog=#{catalog["source"]}/#{catalog["side"]}##{catalog["number"]} " \
                 "seq=#{seq} delay=#{delay_ms}ms key=#{page_key.to_s[0, 44]} jid=#{job["jid"][0, 8]}")
      rescue StandardError => e
        failed += 1
        log_line("PAGE_FAIL jid=#{job["jid"]} #{e.class}: #{e.message[0, 220]}")
        begin
          client.fail(job["jid"], e)
        rescue StandardError => fail_error
          log_line("FAIL_REPORT_ERROR #{fail_error.class}: #{fail_error.message[0, 160]}")
        end
        begin
          ledger.record_result!(catalog_id, page_key, status: "failed", detail: e.message[0, 500], jid: job["jid"])
        rescue StandardError => ledger_error
          log_line("LEDGER_RECORD_ERROR #{ledger_error.class}: #{ledger_error.message[0, 200]}")
        end
      end
    end

    now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    if now - last_alive > 1.0
      write_json_atomic(alive_path, peer: peer_id, pid: Process.pid, processed: processed, failed: failed, at: Time.now.utc.iso8601)
      last_alive = now
    end
    sleep(0.05)
  end

  report = { peer: peer_id, pid: Process.pid, processed: processed, failed: failed, finished_at: Time.now.utc.iso8601 }
  write_json_atomic(final_path, report)
  log_line("worker #{peer_id} done processed=#{processed} failed=#{failed}")
  clients.each { |client| client.close rescue nil }
  report
end

class ScenarioChecks
  def initialize
    @items = []
  end

  def add(name, ok, detail = "")
    @items << { "name" => name, "ok" => !!ok, "detail" => detail.to_s[0, 2000] }
    log_line("CHECK #{ok ? "PASS" : "FAIL"} #{name} #{detail.to_s[0, 300]}")
  end

  def all_passed?
    @items.all? { |item| item["ok"] }
  end

  attr_reader :items
end

def push_wave(catalog, sequences, spacing:, slow: false)
  sequences.each do |seq|
    options = {}
    options[:delay_ms] = SLOW_DELAY_MS if slow && seq == SLOW_SEQ
    page = catalog.push_page(seq, **options)
    log_line("PUSH #{catalog.ref.location} seq=#{seq} key=#{page.page_key[0, 48]}")
    sleep(spacing) if spacing.positive?
  end
end

def wait_for_completion(ledger, catalog_id, timeout_seconds)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout_seconds
  loop do
    record = ledger.catalog(catalog_id)
    missing = record["members"].count { |member| !record["results"].key?(member["page_key"]) }
    return record if missing.zero?
    if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      pending = record["members"].reject { |m| record["results"].key?(m["page_key"]) }.map { |m| m["page_key"] }
      raise "catalog #{catalog_id[0, 8]} did not complete; pending=#{pending.first(8).inspect}"
    end
    sleep(0.25)
  end
end

def finalize_and_reconcile(catalog, checks, label)
  catalog.close!
  receipt = catalog.finalize!
  report = catalog.reconcile(artifacts_dir: ART_DIR)
  checks.add("#{label}: completion receipt matches members and artifacts", report["ok"], report["problems"].join("; "))
  receipt
end

def benchmark_raw(client, count:, warmup:)
  warmup.times { |i| client.push("jid" => SecureRandom.hex(12), "jobtype" => "BenchProbe", "args" => [i], "queue" => BENCH_QUEUE) }
  latencies = []
  successes = 0
  count.times do |i|
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = client.push("jid" => SecureRandom.hex(12), "jobtype" => "BenchProbe", "args" => [i], "queue" => BENCH_QUEUE)
    latencies << (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000.0
    successes += 1 if result.is_a?(String)
  end
  { "n" => count, "warmup" => warmup, "successes" => successes,
    "p50_ms" => percentile(latencies, 0.5).round(3), "p95_ms" => p95(latencies).round(3),
    "p99_ms" => percentile(latencies, 0.99).round(3), "max_ms" => latencies.max.round(3) }
end

def benchmark_archive(catalog, count:, warmup:)
  warmup.times { |i| catalog.push_page(i + 1, queue: BENCH_QUEUE, jobtype: "BenchProbeJob") }
  latencies = []
  count.times do |i|
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    catalog.push_page(warmup + i + 1, queue: BENCH_QUEUE, jobtype: "BenchProbeJob")
    latencies << (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000.0
  end
  { "n" => count, "warmup" => warmup, "successes" => count,
    "p50_ms" => percentile(latencies, 0.5).round(3), "p95_ms" => p95(latencies).round(3),
    "p99_ms" => percentile(latencies, 0.99).round(3), "max_ms" => latencies.max.round(3) }
end

def collect_worker_reports
  reports = []
  Dir.glob(File.join(RUN_DIR, "worker-peer-*.json")).each do |path|
    next if path.end_with?("-alive.json")
    reports << JSON.parse(File.read(path))
  end
  reports.sort_by { |report| report["peer"].to_s }
end

def run_director
  checks = ScenarioChecks.new
  ledger = Faktory::Archive.file_ledger(LEDGER_PATH)
  old_client = Faktory::Client.new(url: broker_url(OLD_HOST, OLD_PORT), timeout: 10)
  new_client = Faktory::Client.new(url: broker_url(NEW_HOST, NEW_PORT), timeout: 10)

  worker_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 170
  bg_worker = Thread.new { run_worker("0-bg", worker_deadline) }

  write_phase("start", run_id: RUN_ID, old: "#{OLD_HOST}:#{OLD_PORT}", new: "#{NEW_HOST}:#{NEW_PORT}")
  log_line("director peer=0 orchestrating; run_dir=#{RUN_DIR}")

  old_catalog = Faktory::Archive::Catalog.open(
    number: CATALOG_NUMBER, source: OLD_SOURCE, side: "old", ledger: ledger, client: old_client
  )
  new_catalog = Faktory::Archive::Catalog.open(
    number: CATALOG_NUMBER, source: NEW_SOURCE, side: "new", ledger: ledger, client: new_client
  )
  write_json_atomic(File.join(RUN_DIR, "topology.json"), {
    run_id: RUN_ID,
    old_broker: { host: OLD_HOST, port: OLD_PORT },
    new_broker: { host: NEW_HOST, port: NEW_PORT },
    old_catalog: old_catalog.ref.to_h,
    new_catalog: new_catalog.ref.to_h
  })
  File.write(File.join(ART_DIR, "cover-old.json"), JSON.pretty_generate(kind: "cover", catalog: old_catalog.ref.to_h))
  File.write(File.join(ART_DIR, "cover-new.json"), JSON.pretty_generate(kind: "cover", catalog: new_catalog.ref.to_h))
  log_line("catalogs accepted with same business number #{CATALOG_NUMBER}: " \
           "old=#{old_catalog.ref.id[0, 8]} (#{OLD_SOURCE}) new=#{new_catalog.ref.id[0, 8]} (#{NEW_SOURCE})")

  # Pre-switch wave: old directory has already read these entries.
  push_wave(old_catalog, OLD_WAVE_PRE_SWITCH, spacing: 0.06)
  sleep(1.0)

  # Dual-write trial cutover: the migrating side points at the new broker,
  # where a different source already opened a same-number catalog.
  write_phase("cutover")
  push_wave(new_catalog, NEW_WAVE_TRIAL_1, spacing: 0.04)
  # The old catalog is still alive and keeps deriving pages; seq 8 is slow and
  # its result returns last.
  push_wave(old_catalog, OLD_WAVE_DURING_CUTOVER, spacing: 0.12, slow: true)
  sleep(1.5)

  write_phase("dual-write-trial")
  push_wave(new_catalog, NEW_WAVE_TRIAL_2, spacing: 0.04)
  sleep(0.5)

  # Rollback: routing returns to the old broker; the still-open old catalog
  # accepts its remaining committed pages.
  write_phase("rollback")
  push_wave(old_catalog, OLD_WAVE_AFTER_ROLLBACK, spacing: 0.06)

  # The new catalog (different source, same number) finishes its own summary
  # first, while the slow old page is still outstanding.
  wait_for_completion(ledger, new_catalog.ref.id, 60)
  new_receipt = finalize_and_reconcile(new_catalog, checks, "new-broker catalog #{NEW_SOURCE}")

  # The old catalog waits for its already-accepted slow page; that late result
  # has a reserved member slot in the old summary.
  wait_for_completion(ledger, old_catalog.ref.id, 90)

  slow_page = old_catalog.page(SLOW_SEQ)
  prior = ledger.result(old_catalog.ref.id, slow_page.page_key)
  duplicate = old_catalog.record_result(
    slow_page.page_key, status: prior["status"], artifact: prior["artifact"], jid: prior["jid"]
  )
  old_result_count = ledger.catalog(old_catalog.ref.id)["results"].size
  checks.add(
    "already-received late page keeps one unique result",
    duplicate == prior && old_result_count == 12 && prior["status"] == "succeeded",
    "slow_key=#{slow_page.page_key} results=#{old_result_count} artifact=#{prior["artifact"]}"
  )

  old_receipt = finalize_and_reconcile(old_catalog, checks, "old-broker catalog #{OLD_SOURCE}")

  # Membership purity and the exact collision counterexample.
  records = ledger.all_catalogs
  same_number_records = records.select { |record| record["ref"]["number"] == CATALOG_NUMBER }
  checks.add(
    "two independent catalog instances share number #{CATALOG_NUMBER}",
    same_number_records.size == 2 && same_number_records.map { |r| r["ref"]["id"] }.uniq.size == 2,
    same_number_records.map { |r| "#{r["ref"]["source"]}/#{r["ref"]["side"]}##{r["ref"]["number"]}:#{r["ref"]["id"][0, 8]}" }.inspect
  )

  [old_receipt, new_receipt].each do |receipt|
    foreign = receipt["members"].reject { |member| member["page_key"].split(":", 2).first == receipt["catalog_id"] }
    checks.add("receipt #{receipt["side"]} contains only its own accepted pages", foreign.empty?,
               "members=#{receipt["member_count"]} foreign=#{foreign.size}")
  end

  slow_key = slow_page.page_key
  checks.add(
    "late old page is slotted in the old summary and absent from the new one",
    old_receipt["members"].any? { |m| m["page_key"] == slow_key } &&
      new_receipt["members"].none? { |m| m["page_key"] == slow_key },
    slow_key
  )
  checks.add(
    "equal total deliveries (12 old + 12 new)",
    old_receipt["member_count"] == 12 && new_receipt["member_count"] == 12,
    "old=#{old_receipt["member_count"]} new=#{new_receipt["member_count"]}"
  )

  artifact_files = Dir.glob(File.join(ART_DIR, "art-*.json"))
  checks.add("one unique artifact per delivered page (24)", artifact_files.size == 24, "artifact_files=#{artifact_files.size}")
  artifact_names = [old_receipt, new_receipt].flat_map { |r| r["members"].map { |m| m["artifact"] } }
  checks.add("receipt artifacts are unique and all present",
             artifact_names.size == 24 && artifact_names.uniq.size == 24 &&
               artifact_names.all? { |name| File.file?(File.join(ART_DIR, name)) },
             "unique=#{artifact_names.uniq.size}")

  naive_members = same_number_records.flat_map do |record|
    record["members"].map do |member|
      { "catalog_id" => record["ref"]["id"], "source" => record["ref"]["source"], "page_key" => member["page_key"] }
    end
  end
  naive_catalog_count = naive_members.map { |member| member["catalog_id"] }.uniq.size
  checks.add(
    "naive number-only aggregation would mix both catalogs (hazard demonstrated)",
    naive_members.size == 24 && naive_catalog_count == 2,
    "naive_members=#{naive_members.size} distinct_catalogs=#{naive_catalog_count}"
  )

  # Let the three production worker containers drain and write their reports.
  File.write(STOP_PATH, Time.now.utc.iso8601)
  bg_worker.join(15) rescue nil
  20.times do
    break if File.exist?(File.join(RUN_DIR, "worker-peer-1.json")) && File.exist?(File.join(RUN_DIR, "worker-peer-2.json"))
    sleep(0.5)
  end
  worker_reports = collect_worker_reports
  total_processed = worker_reports.sum { |report| report["processed"].to_i }
  total_failed = worker_reports.sum { |report| report["failed"].to_i }
  worker_peers = worker_reports.map { |report| report["peer"] }
  expected_workers = (ENV["LAB_PEERS"] || "1").to_i
  checks.add(
    "#{expected_workers} production container(s) run page workers and all 24 pages succeed",
    worker_reports.size >= expected_workers && total_processed == 24 && total_failed.zero?,
    "expected_containers=#{expected_workers} workers=#{worker_peers.inspect} processed=#{total_processed} failed=#{total_failed}"
  )

  # Enqueue P95 overhead: raw Client#push versus the archive admitted path.
  raw_client = Faktory::Client.new(url: broker_url(OLD_HOST, OLD_PORT), timeout: 10)
  archive_bench_client = Faktory::Client.new(url: broker_url(OLD_HOST, OLD_PORT), timeout: 10)
  bench_catalog = Faktory::Archive::Catalog.open(
    number: "bench-p95", source: "bench", side: "old", ledger: ledger, client: archive_bench_client
  )
  raw_stats = benchmark_raw(raw_client, count: 120, warmup: 20)
  archive_stats = benchmark_archive(bench_catalog, count: 120, warmup: 20)
  delta_p95 = (archive_stats["p95_ms"] - raw_stats["p95_ms"]).round(3)
  checks.add(
    "healthy enqueue all succeed",
    raw_stats["successes"] == 120 && archive_stats["successes"] == 120,
    "raw=#{raw_stats["successes"]}/120 archive=#{archive_stats["successes"]}/120"
  )
  checks.add(
    "enqueue P95 increase below 60 ms",
    delta_p95 < 60.0,
    "raw_p95=#{raw_stats["p95_ms"]}ms archive_p95=#{archive_stats["p95_ms"]}ms delta=#{delta_p95}ms"
  )
  log_line("BENCH_RESULT raw=#{raw_stats.inspect} archive=#{archive_stats.inspect} delta_p95=#{delta_p95}ms")

  verdict = {
    "schema" => "faktory-archive-scenario/1",
    "run_id" => RUN_ID,
    "at" => Time.now.utc.iso8601,
    "role" => "director",
    "laboratory_peer" => ENV["LAB_PEER"],
    "topology" => {
      "old_broker" => { "host" => OLD_HOST, "port" => OLD_PORT },
      "new_broker" => { "host" => NEW_HOST, "port" => NEW_PORT },
      "production_peers" => ENV["LAB_PEERS"]
    },
    "checks" => checks.items,
    "receipts" => { "old" => old_receipt, "new" => new_receipt },
    "worker_reports" => worker_reports,
    "naive_collision" => { "member_count" => naive_members.size, "distinct_catalogs" => naive_catalog_count },
    "benchmark" => { "raw_push" => raw_stats, "archive_push" => archive_stats, "delta_p95_ms" => delta_p95, "threshold_ms" => 60 },
    "pass" => checks.all_passed?
  }
  write_json_atomic(VERDICT_PATH, verdict)
  raw_client.close rescue nil
  archive_bench_client.close rescue nil
  old_client.close rescue nil
  new_client.close rescue nil

  if checks.all_passed?
    log_line("SCENARIO_PASS run=#{RUN_ID} verdict=#{VERDICT_PATH}")
    puts "SCENARIO_RESULT #{JSON.generate("pass" => true, "run_id" => RUN_ID, "delta_p95_ms" => delta_p95, "checks" => checks.items.size)}"
    exit(0)
  else
    failures = checks.items.reject { |item| item["ok"] }
    log_line("SCENARIO_FAIL #{failures.map { |f| f["name"] }.inspect}")
    puts "SCENARIO_RESULT #{JSON.generate("pass" => false, "run_id" => RUN_ID, "failures" => failures)}"
    exit(1)
  end
end

def run_worker_role
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 170
  peer_id = ENV["LAB_PEER"] || "worker"
  report = run_worker(peer_id, deadline)
  exit(report["failed"].to_i.zero? ? 0 : 1)
end

if __FILE__ == $PROGRAM_NAME
  begin
    role = ARGV[0]
    if role == "director" || (role.nil? && ENV["LAB_PEER"] == "0")
      run_director
    elsif role == "worker" || (role.nil? && ENV["LAB_PEER"] && ENV["LAB_PEER"] != "0")
      run_worker_role
    else
      # Standalone one-process mode (no LAB_PEER): director plus two worker
      # threads against the brokers named in the environment.
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 170
      threads = [Thread.new { run_worker("standalone-1", deadline) }, Thread.new { run_worker("standalone-2", deadline) }]
      run_director
      threads.each(&:join)
    end
  rescue StandardError => e
    log_line("DIRECTOR_FATAL #{e.class}: #{e.message}\n#{e.backtrace.first(12).join("\n")}")
    begin
      write_json_atomic(VERDICT_PATH, { "schema" => "faktory-archive-scenario/1", "run_id" => RUN_ID, "pass" => false, "fatal" => "#{e.class}: #{e.message}", "backtrace" => e.backtrace.first(20) })
      File.write(STOP_PATH, "fatal")
    rescue StandardError
      nil
    end
    puts "SCENARIO_RESULT #{JSON.generate("pass" => false, "fatal" => "#{e.class}: #{e.message}")}"
    exit(1)
  end
end
