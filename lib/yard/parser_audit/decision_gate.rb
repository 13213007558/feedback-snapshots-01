# frozen_string_literal: true

require "json"
require "fileutils"

module YARD
  module ParserAudit
    # Binds the extension approval policy to one concrete run and turns the
    # decision into YARD parser registration.
    #
    # For every catalogue entry the gate records a decision:
    #
    # * +installed+  - approved and present in the catalogue; the extension
    #   file was required and its parser type registered with
    #   {YARD::Parser::SourceParser};
    # * +denied+     - not on this run's approval list; the extension file is
    #   never required and any parser type left over from an earlier in-process
    #   wider run is removed;
    # * +unknown_approval+ - an approved id that no catalogue entry defines;
    #   reported instead of being silently trusted.
    #
    # Decisions are persisted to +decisions.json+ with the run id, giving the
    # "enablement decision" evidence that is independent of both the marker
    # trace and the resulting index.
    class DecisionGate
      DECISIONS_FILE = "decisions.json"

      attr_reader :run_id, :approved_ids, :evidence_dir, :sink, :decisions, :policy_name

      # @param approved_ids [Array<Symbol, String>] ids approved for this run
      # @param run_id [String] correlation id for this run
      # @param evidence_dir [String] directory for decision/trace evidence
      # @param policy_name [String, nil] optional policy file name
      def initialize(approved_ids, run_id:, evidence_dir:, policy_name: nil)
        @approved_ids = Array(approved_ids).map { |id| id.to_sym }
        @run_id = run_id.to_s
        @evidence_dir = evidence_dir
        @policy_name = policy_name
        @decisions = []
        @sink = InvocationSink.new(@run_id, @evidence_dir)
      end

      # Evaluates the catalogue, installs the approved subset and persists
      # the decisions.
      # @return [self]
      def install!
        FileUtils.mkdir_p(@evidence_dir)
        unknown_ids = @approved_ids - Catalogue.ids
        Catalogue.entries.each { |entry| evaluate_entry(entry) }
        unknown_ids.each { |id| record_unknown_approval(id) }
        reconcile_unapproved_registrations
        write_decisions
        self
      end

      # @return [Array<Symbol>] ids whose decision was +installed+
      def installed_ids
        @decisions.select { |decision| decision[:outcome] == "installed" }
                  .map { |decision| decision[:extension_id] }
      end

      # @return [Array<Symbol>] catalogue ids denied for this run
      def denied_ids
        @decisions.select { |decision| decision[:outcome] == "denied" }
                  .map { |decision| decision[:extension_id] }
      end

      # @return [String] path of the persisted decision document
      def decision_path
        File.join(@evidence_dir, DECISIONS_FILE)
      end

      # Reads decisions written by another process/run.
      #
      # @param evidence_dir [String] directory containing +decisions.json+
      # @return [Hash] +{run_id:, policy_name:, approved:, decisions:}+
      def self.read_decisions(evidence_dir)
        path = File.join(evidence_dir, DECISIONS_FILE)
        return { run_id: nil, policy_name: nil, approved: [], decisions: [] } unless File.file?(path)

        data = JSON.parse(File.read(path), symbolize_names: true)
        {
          run_id: data[:run_id],
          policy_name: data[:policy_name],
          approved: Array(data[:approved]).map(&:to_sym),
          decisions: data[:decisions] || []
        }
      end

      private

      def evaluate_entry(entry)
        approved = @approved_ids.include?(entry[:id])
        outcome, error = if approved
                           install_entry(entry)
                         else
                           ["denied", nil]
                         end
        @decisions << decision_record(entry, approved, outcome, error)
      end

      def install_entry(entry)
        require(entry[:require_file])
        parser_class = Catalogue.parser_class(entry)
        parser_class.audit_entry = entry if parser_class.respond_to?(:audit_entry=)
        parser_class.sink = @sink if parser_class.respond_to?(:sink=)
        YARD::Parser::SourceParser.register_parser_type(entry[:id], parser_class, [entry[:extension]])
        ["installed", nil]
      rescue StandardError => error
        ["install_failed", "#{error.class}: #{error.message}"]
      end

      def record_unknown_approval(id)
        @decisions << {
          run_id: @run_id,
          policy_name: @policy_name,
          extension_id: id,
          extension_label: nil,
          require_file: nil,
          extension: nil,
          approved: true,
          outcome: "unknown_approval",
          registered_type: nil,
          error: "approved id is not present in the registered catalogue",
          decided_at: timestamp,
          process_id: Process.pid
        }
      end

      def decision_record(entry, approved, outcome, error)
        {
          run_id: @run_id,
          policy_name: @policy_name,
          extension_id: entry[:id],
          extension_label: entry[:label],
          require_file: entry[:require_file],
          extension: entry[:extension],
          approved: approved,
          outcome: outcome,
          registered_type: outcome == "installed" ? entry[:id] : nil,
          error: error,
          decided_at: timestamp,
          process_id: Process.pid
        }
      end

      # Ensures a long-lived Ruby process cannot carry parser registrations
      # from a wider earlier run into this narrower decision.
      def reconcile_unapproved_registrations
        Catalogue.ids.each do |id|
          next if @approved_ids.include?(id)

          YARD::Parser::SourceParser.parser_types.delete(id)
          YARD::Parser::SourceParser.parser_type_extensions.delete(id)
        end
      end

      def write_decisions
        document = {
          schema: "yard-parser-audit/decisions-v1",
          run_id: @run_id,
          policy_name: @policy_name,
          approved: @approved_ids,
          decided_at: timestamp,
          process_id: Process.pid,
          decisions: @decisions
        }
        File.write(decision_path, JSON.pretty_generate(document))
      end

      def timestamp
        Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ")
      end
    end
  end
end
