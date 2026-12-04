# frozen_string_literal: true

require "json"
require "fileutils"

module YARD
  module ParserAudit
    # Drives one audit phase through the library surface: installs the
    # per-run {DecisionGate}, lets YARD parse the files via
    # {YARD::Parser::SourceParser}, saves the `.yardoc` index and builds the
    # correlated {Evidence} report.
    #
    # This is the Ruby entry used by `bin/yard-parser-audit` and by the
    # RSpec coverage. The dual-entry matrix in
    # `examples/parser_audit/run_offline_checks.rb` additionally drives the
    # real `YARD::CLI::Yardoc` command (in-process and via `bin/yardoc`).
    class Runner
      # @param run_id [String]
      # @param db_path [String] `.yardoc` directory to build or reuse
      # @param evidence_dir [String] directory for evidence artifacts
      # @param approved_ids [Array<Symbol, String>] approvals for this run
      # @param policy_name [String, nil]
      def initialize(run_id:, db_path:, evidence_dir:, approved_ids:, policy_name: nil)
        @run_id = run_id.to_s
        @db_path = db_path
        @evidence_dir = evidence_dir
        @approved_ids = Array(approved_ids)
        @policy_name = policy_name
        FileUtils.mkdir_p(@evidence_dir)
      end

      # Runs the phase.
      #
      # @param files [Array<String>] source files to parse
      # @param use_cache [Boolean] load the existing index/checksums first
      # @param phase [String] phase identifier
      # @param phase_title [String] human readable title
      # @param entry_kind [String] +"ruby-core"+ for this direct runner
      # @return [Hash] the phase report
      def run(files, use_cache: false, phase: "custom", phase_title: phase, entry_kind: "ruby-core")
        baseline_objects, baseline_checksums = snapshot_baseline(use_cache)

        gate = DecisionGate.new(
          @approved_ids, run_id: @run_id,
          evidence_dir: @evidence_dir, policy_name: @policy_name
        )
        gate.install!

        YARD::Registry.yardoc_file = @db_path
        YARD::Registry.clear
        YARD::Registry.load_yardoc(@db_path) if use_cache && File.directory?(@db_path)

        YARD::Logger.instance.enter_level(YARD::Logger::FATAL) do
          YARD::Parser::SourceParser.parse(Array(files))
        end
        YARD::Registry.save(true, @db_path)

        final_objects, = RegistryIndex.snapshot(@db_path)
        decision_document = {
          run_id: @run_id,
          policy_name: @policy_name,
          approved: @approved_ids.map(&:to_sym),
          decisions: gate.decisions
        }
        Evidence.build_phase(
          run_id: @run_id,
          entry_kind: entry_kind,
          phase: phase,
          phase_title: phase_title,
          db_path: @db_path,
          evidence_dir: @evidence_dir,
          baseline_objects: baseline_objects,
          baseline_checksums: baseline_checksums,
          final_objects: final_objects,
          decision_document: decision_document,
          trace_records: gate.sink.records,
          input_files: Array(files)
        )
      end

      private

      def snapshot_baseline(use_cache)
        baseline = if use_cache && File.directory?(@db_path)
                     RegistryIndex.snapshot(@db_path)
                   else
                     [[], {}]
                   end
        File.write(
          File.join(@evidence_dir, "baseline-#{@run_id}.json"),
          JSON.pretty_generate(run_id: @run_id, objects: baseline.first, checksums: baseline.last)
        )
        baseline
      end
    end
  end
end
