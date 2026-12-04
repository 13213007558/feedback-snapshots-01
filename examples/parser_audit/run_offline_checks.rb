#!/usr/bin/env ruby
# frozen_string_literal: true

# Offline dual-entry verification for registered YARD parser extensions.
#
# Scenario (fully offline, no network):
#
#   1. seed-both-cold   : two marker extensions BOTH approved, cold `.yardoc`
#                         -> both parsers execute and create marker objects.
#   2. narrow-alpha     : only marker_alpha approved, reusing a COPY of the
#                         seed index; a new alpha input outside the cached
#                         checksum set forces a real this-run call and a new
#                         object, while unchanged files are checksum-skipped
#                         and the unapproved beta's old marker survives.
#   3. warm-both-unchanged: both approved again but every input is unchanged
#                         and the warm checksum map is reused -> YARD skips
#                         parsing, so both approved extensions are NOT executed.
#
# Every phase runs twice: once through the real command-line entry
# (`bin/yardoc` subprocess with the `-e` audit bootstrap) and once through
# the Ruby entry (`YARD::CLI::Yardoc.new.run` in this process with the same
# bootstrap argv). The runner correlates decisions / traces / registry
# objects from persisted evidence and asserts identical dispositions.
#
# Run from the repository root with the task environment:
#   sh .feedback/ruby-env.sh ruby examples/parser_audit/run_offline_checks.rb

require "fileutils"
require "json"
require "open3"
require "rbconfig"
require "digest"

AUDIT_DIR = File.expand_path(__dir__)
ROOT = File.expand_path("../..", AUDIT_DIR)
$LOAD_PATH.unshift(File.join(ROOT, "lib")) unless $LOAD_PATH.include?(File.join(ROOT, "lib"))

require "yard/parser_audit"

WORK = File.join(AUDIT_DIR, "_audit_work")
BOOTSTRAP = File.join(AUDIT_DIR, "yardoc_bootstrap.rb")
YARDOC_BIN = File.join(ROOT, "bin", "yardoc")
POLICIES_DIR = File.join(AUDIT_DIR, "approvals")
STABLE_REPORT = File.join(AUDIT_DIR, "AUDIT_REPORT.md")
SUMMARY_PATH = File.join(WORK, "summary.json")

PHASES = [
  {
    key: "seed-both-cold",
    title: "阶段一：两个扩展均批准，冷建缓存",
    policy_file: "both.json",
    reuse_seed: false,
    extra_growth_input: false
  },
  {
    key: "narrow-alpha-reuse",
    title: "阶段二：仅批准 alpha，复用阶段一缓存",
    policy_file: "alpha-only.json",
    reuse_seed: true,
    extra_growth_input: true
  },
  {
    key: "warm-both-unchanged",
    title: "阶段三：两个均批准，暖缓存且输入不变（未执行见证）",
    policy_file: "both-warm.json",
    reuse_seed: true,
    extra_growth_input: false
  }
].freeze

ENTRIES = [
  { key: "cli", label: "命令行入口 bin/yardoc（子进程）", driver: :subprocess },
  { key: "ruby", label: "Ruby 入口 YARD::CLI::Yardoc（进程内）", driver: :inprocess }
].freeze

MARKER_FIXTURES = %w[alpha.mkalpha beta.mkbeta].freeze

# @return [Hash] policy document
def load_policy(file_name)
  JSON.parse(File.read(File.join(POLICIES_DIR, file_name)), symbolize_names: true)
end

# @param entry [Hash]
# @param phase [Hash]
# @return [Hash] filesystem paths for an entry/phase cell
def cell_paths(entry, phase)
  base = File.join(WORK, entry[:key], phase[:key])
  run_id = "#{entry[:key]}-#{phase[:key]}"
  {
    base: base,
    workdir: File.join(base, "workdir"),
    evidence: File.join(base, "evidence"),
    inputs: File.join(base, "inputs"),
    db: File.join(base, "cache.yardoc"),
    run_id: run_id,
    trace: File.join(base, "evidence", "invocations-#{run_id}.jsonl")
  }
end

def prepare_cell(entry, phase)
  paths = cell_paths(entry, phase)
  FileUtils.mkdir_p([paths[:workdir], paths[:evidence], paths[:inputs]])

  if phase[:reuse_seed]
    seed_paths = cell_paths(entry, PHASES.first)
    raise "seed cache missing for #{entry[:key]}" unless File.directory?(seed_paths[:db])

    FileUtils.cp_r(seed_paths[:db], paths[:db])
  end

  if phase[:extra_growth_input]
    growth = File.join(paths[:inputs], "alpha_narrow.mkalpha")
    File.write(
      growth,
      "AUDIT_MARKER extension=marker_alpha fixture=alpha_narrow.mkalpha " \
      "role=narrow-new-input run=#{paths[:run_id]}\n"
    )
  end
  paths
end

# @param paths [Hash]
# @param phase [Hash]
# @return [Array<String>] absolute input files for the phase
def input_files_for(paths, phase)
  files = MARKER_FIXTURES.map { |name| YARD::ParserAudit::Catalogue.fixture_path(name) }
  if phase[:extra_growth_input]
    files << File.join(paths[:inputs], YARD::ParserAudit::Catalogue.entry(:marker_alpha)[:growth_fixture])
  end
  files
end

# argv shared by the subprocess and in-process YARD entries. Positionals are
# placed first and the optional `-c [FILE]` is last so it never consumes a
# source path; `-b` pins the registry database.
def yardoc_argv(paths, input_files)
  [
    *input_files,
    "-q",
    "-n",
    "-e", BOOTSTRAP,
    "-b", paths[:db],
    "-c"
  ]
end

def audit_env(paths, policy)
  {
    "YARD_AUDIT_RUN_ID" => paths[:run_id],
    "YARD_AUDIT_EVIDENCE_DIR" => paths[:evidence],
    "YARD_AUDIT_APPROVE" => policy[:approved_extensions].join(","),
    "YARD_AUDIT_POLICY" => policy[:policy].to_s,
    "YARD_AUDIT_QUIET" => "1"
  }
end

# Runs the real command-line entry in a fresh subprocess.
def run_cli_entry(paths, argv, env)
  command_env = ENV.to_h.merge(env)
  output = +""
  Open3.popen2e(command_env, RbConfig.ruby, YARDOC_BIN, *argv, { chdir: paths[:workdir] }) do |_stdin, out, wait_thread|
    output << out.read
    status = wait_thread.value
    File.write(File.join(paths[:evidence], "yardoc-stdout-stderr.log"), output)
    unless status.success?
      raise "CLI entry failed for #{paths[:run_id]} (exit #{status.exitstatus}):\n#{output}"
    end
  end
end

# Runs the same YARD command class in-process via the Ruby entry.
def run_ruby_entry(paths, argv, env)
  previous_env = ENV.to_h
  env.each { |key, value| ENV[key] = value }
  begin
    YARD::Logger.instance.level = YARD::Logger::ERROR
    Dir.chdir(paths[:workdir]) do
      YARD::CLI::Yardoc.new.run(*argv)
    end
  ensure
    ENV.replace(previous_env)
  end
rescue SystemExit => error
  raise "Ruby entry called exit(#{error.status}) for #{paths[:run_id]}" if error.status != 0
end

# Snapshots the pre-run registry (empty for a cold cell).
def snapshot_baseline(paths)
  objects, checksums = YARD::ParserAudit::RegistryIndex.snapshot(paths[:db])
  File.write(
    File.join(paths[:evidence], "baseline-#{paths[:run_id]}.json"),
    JSON.pretty_generate(run_id: paths[:run_id], objects: objects, checksums: checksums)
  )
  [objects, checksums]
end

# Builds the correlated phase report strictly from persisted evidence and the
# on-disk final registry, so both entries are judged by the same artifacts.
def collect_report(entry, phase, paths, baseline_objects, baseline_checksums, input_files)
  decision_document = YARD::ParserAudit::DecisionGate.read_decisions(paths[:evidence])
  trace_records = YARD::ParserAudit::InvocationSink.read_trace(paths[:trace], paths[:run_id])
  final_objects, = YARD::ParserAudit::RegistryIndex.snapshot(paths[:db])

  YARD::ParserAudit::Evidence.build_phase(
    run_id: paths[:run_id],
    entry_kind: entry[:key],
    phase: phase[:key],
    phase_title: phase[:title],
    db_path: paths[:db],
    evidence_dir: paths[:evidence],
    baseline_objects: baseline_objects,
    baseline_checksums: baseline_checksums,
    final_objects: final_objects,
    decision_document: decision_document,
    trace_records: trace_records,
    input_files: input_files
  )
end

def extension_report(report, extension_id)
  report[:extensions].find { |ext| ext[:extension_id] == extension_id.to_s }
end

def disposition_vector(report)
  YARD::ParserAudit::Catalogue.ids.map do |id|
    ext = extension_report(report, id)
    [
      id.to_s,
      ext[:status],
      ext[:decision_outcome],
      ext[:invocation_count],
      ext[:fresh_objects].sort,
      ext[:regenerated_objects].sort,
      ext[:stale_objects].sort
    ]
  end
end

def assert_contracts(reports_by_entry, failures)
  seed = reports_by_entry.transform_values { |cells| cells["seed-both-cold"] }
  narrow = reports_by_entry.transform_values { |cells| cells["narrow-alpha-reuse"] }
  warm = reports_by_entry.transform_values { |cells| cells["warm-both-unchanged"] }

  ENTRIES.each do |entry|
    tag = entry[:key]

    seed_alpha = extension_report(seed[tag], :marker_alpha)
    seed_beta = extension_report(seed[tag], :marker_beta)
    check(seed_alpha[:status] == YARD::ParserAudit::Evidence::STATUS_EXECUTED,
          failures, "[#{tag}/seed] marker_alpha should be executed, got #{seed_alpha[:status]}")
    check(seed_beta[:status] == YARD::ParserAudit::Evidence::STATUS_EXECUTED,
          failures, "[#{tag}/seed] marker_beta should be executed, got #{seed_beta[:status]}")
    check(seed_alpha[:fresh_objects].include?("MARK_ALPHA_ALPHA_MKALPHA"),
          failures, "[#{tag}/seed] alpha primary object missing from fresh: #{seed_alpha[:fresh_objects].inspect}")
    check(seed_beta[:fresh_objects].include?("MARK_BETA_BETA_MKBETA"),
          failures, "[#{tag}/seed] beta primary object missing from fresh: #{seed_beta[:fresh_objects].inspect}")

    narrow_alpha = extension_report(narrow[tag], :marker_alpha)
    narrow_beta = extension_report(narrow[tag], :marker_beta)
    check(narrow_alpha[:status] == YARD::ParserAudit::Evidence::STATUS_EXECUTED,
          failures, "[#{tag}/narrow] marker_alpha should be executed, got #{narrow_alpha[:status]}")
    check(narrow_beta[:status] == YARD::ParserAudit::Evidence::STATUS_NOT_APPROVED,
          failures, "[#{tag}/narrow] marker_beta should be not_approved, got #{narrow_beta[:status]}")
    check(narrow_beta[:decision_outcome] == "denied",
          failures, "[#{tag}/narrow] beta decision should be denied, got #{narrow_beta[:decision_outcome]}")
    check(narrow_alpha[:invocation_count] == 1,
          failures, "[#{tag}/narrow] alpha should have exactly 1 call (new growth file), got #{narrow_alpha[:invocation_count]}")
    check(narrow_beta[:invocation_count] == 0,
          failures, "[#{tag}/narrow] beta should have 0 calls, got #{narrow_beta[:invocation_count]}")
    check(narrow_alpha[:fresh_objects].include?("MARK_ALPHA_ALPHA_NARROW_MKALPHA"),
          failures, "[#{tag}/narrow] alpha growth object should be fresh: #{narrow_alpha[:fresh_objects].inspect}")
    check(narrow_alpha[:stale_objects].include?("MARK_ALPHA_ALPHA_MKALPHA"),
          failures, "[#{tag}/narrow] alpha seed object should remain stale: #{narrow_alpha[:stale_objects].inspect}")
    check(narrow_beta[:stale_objects].include?("MARK_BETA_BETA_MKBETA"),
          failures, "[#{tag}/narrow] beta seed object should remain stale: #{narrow_beta[:stale_objects].inspect}")
    check(narrow_beta[:fresh_objects].empty?,
          failures, "[#{tag}/narrow] unapproved beta must not gain fresh objects")

    warm_alpha = extension_report(warm[tag], :marker_alpha)
    warm_beta = extension_report(warm[tag], :marker_beta)
    check(warm_alpha[:status] == YARD::ParserAudit::Evidence::STATUS_NOT_RUN,
          failures, "[#{tag}/warm] marker_alpha should be approved_not_executed, got #{warm_alpha[:status]}")
    check(warm_beta[:status] == YARD::ParserAudit::Evidence::STATUS_NOT_RUN,
          failures, "[#{tag}/warm] marker_beta should be approved_not_executed, got #{warm_beta[:status]}")
    check(warm_alpha[:invocation_count] == 0 && warm_beta[:invocation_count] == 0,
          failures, "[#{tag}/warm] warm unchanged run must record zero parser calls")
    check(warm_alpha[:stale_objects].include?("MARK_ALPHA_ALPHA_MKALPHA"),
          failures, "[#{tag}/warm] alpha object should be stale")
    check(warm_beta[:stale_objects].include?("MARK_BETA_BETA_MKBETA"),
          failures, "[#{tag}/warm] beta object should be stale")
  end
end

def check(condition, failures, message)
  return if condition

  failures << message
  warn "ASSERT FAIL: #{message}"
end

def build_consistency(reports_by_entry)
  phases = PHASES.map do |phase|
    cli_report = reports_by_entry["cli"][phase[:key]]
    ruby_report = reports_by_entry["ruby"][phase[:key]]
    cli_vector = disposition_vector(cli_report)
    ruby_vector = disposition_vector(ruby_report)
    comparisons = YARD::ParserAudit::Catalogue.ids.map do |id|
      cli_ext = extension_report(cli_report, id)
      ruby_ext = extension_report(ruby_report, id)
      {
        extension_id: id.to_s,
        cli_status: cli_ext[:status],
        ruby_status: ruby_ext[:status],
        cli_outcome: cli_ext[:decision_outcome],
        ruby_outcome: ruby_ext[:decision_outcome],
        cli_calls: cli_ext[:invocation_count],
        ruby_calls: ruby_ext[:invocation_count],
        consistent: cli_vector.assoc(id.to_s) == ruby_vector.assoc(id.to_s)
      }
    end
    {
      phase: phase[:key],
      title: phase[:title],
      consistent: cli_vector == ruby_vector,
      comparisons: comparisons
    }
  end
  { phases: phases, all_consistent: phases.all? { |phase| phase[:consistent] } }
end

def print_console_matrix(reports_by_entry)
  puts ""
  puts "=== Offline YARD parser-extension audit matrix ==="
  PHASES.each do |phase|
    ENTRIES.each do |entry|
      report = reports_by_entry[entry[:key]][phase[:key]]
      puts YARD::ParserAudit::Evidence.render_phase_text(report)
      puts ""
    end
  end
end

def main
  FileUtils.rm_rf(WORK)
  FileUtils.mkdir_p(WORK)

  reports_by_entry = {}
  failures = []

  ENTRIES.each do |entry|
    reports_by_entry[entry[:key]] = {}
    puts ">> #{entry[:label]}"
    PHASES.each do |phase|
      policy = load_policy(phase[:policy_file])
      paths = prepare_cell(entry, phase)
      files = input_files_for(paths, phase)
      env = audit_env(paths, policy)
      argv = yardoc_argv(paths, files)

      baseline_objects, baseline_checksums = snapshot_baseline(paths)

      if entry[:driver] == :subprocess
        run_cli_entry(paths, argv, env)
      else
        run_ruby_entry(paths, argv, env)
      end

      report = collect_report(entry, phase, paths, baseline_objects, baseline_checksums, files)
      reports_by_entry[entry[:key]][phase[:key]] = report
      puts "   - #{phase[:key]} -> #{report[:run_id]}: " \
           + report[:extensions].map { |ext| "#{ext[:extension_id]}=#{ext[:status]}(calls=#{ext[:invocation_count]})" }.join(", ")
    end
  end

  consistency = build_consistency(reports_by_entry)
  assert_contracts(reports_by_entry, failures)

  matrix = ENTRIES.flat_map { |entry| PHASES.map { |phase| reports_by_entry[entry[:key]][phase[:key]] } }
  markdown = YARD::ParserAudit::Evidence.render_markdown(matrix, consistency)
  File.write(File.join(WORK, "AUDIT_REPORT.md"), markdown)
  File.write(STABLE_REPORT, markdown)
  File.write(
    SUMMARY_PATH,
    JSON.pretty_generate(
      generated_at: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
      all_consistent: consistency[:all_consistent],
      contract_failures: failures,
      consistency: consistency,
      reports: matrix
    )
  )

  print_console_matrix(reports_by_entry)

  puts "Consistency: #{consistency[:all_consistent] ? 'CLI and Ruby dispositions AGREE for every phase' : 'MISMATCH detected'}"
  puts "Contract assertions: #{failures.empty? ? 'all passed' : "#{failures.size} failure(s)"}"
  puts "Report: #{STABLE_REPORT}"
  puts "Raw evidence: #{WORK}"

  if failures.empty? && consistency[:all_consistent]
    puts "RESULT: PASS"
    0
  else
    puts "RESULT: FAIL"
    1
  end
end

exit main if __FILE__ == $PROGRAM_NAME
