# frozen_string_literal: true

require "json"
require "digest"
require "fileutils"

module YARD
  module ParserAudit
    # Ephemeral "actually invoked this run" evidence. Every marker parser call
    # appends one immutable JSON record to an in-memory list and to a
    # newline-delimited JSON trace file named after the run id.
    #
    # The sink never makes an enablement decision; that is the sole job of
    # {DecisionGate}. An empty trace for a run is therefore meaningful: an
    # extension may have been approved and installed yet never reached by
    # the parser (for example because YARD's file checksum gate skipped an
    # unchanged file from a reused index).
    class InvocationSink
      attr_reader :run_id, :evidence_dir, :trace_path, :records

      # @param run_id [String] run identifier used to correlate evidence
      # @param evidence_dir [String] directory for the JSONL trace
      def initialize(run_id, evidence_dir)
        @run_id = run_id.to_s
        @evidence_dir = evidence_dir
        @records = []
        FileUtils.mkdir_p(@evidence_dir)
        @trace_path = File.join(@evidence_dir, "invocations-#{@run_id}.jsonl")
        # Create the trace up front so a run with zero parser calls still
        # leaves an explicit, empty invocation artifact.
        FileUtils.touch(@trace_path)
      end

      # @return [Array<Symbol>] ids of extensions whose parser ran at least once
      def invoked_ids
        records.map { |record| record[:extension_id] }.uniq
      end

      # @param id [Symbol, String] extension id
      # @return [Boolean] whether the extension parser was called in this run
      def invoked?(id)
        records.any? { |record| record[:extension_id] == id.to_sym }
      end

      # Records one parser invocation.
      #
      # @param entry [Hash] catalogue entry of the running extension
      # @param filename [String] file handed to the parser
      # @param source [String] raw file contents
      # @return [Hash] the persisted record
      def record(entry, filename, source)
        record = {
          run_id: @run_id,
          extension_id: entry[:id],
          extension_label: entry[:label],
          extension_class: "YARD::ParserAudit::Extensions::#{entry[:class_name]}",
          file: File.expand_path(filename),
          bytes: source.to_s.bytesize,
          sha1: Digest::SHA1.hexdigest(source.to_s),
          recorded_at: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
          process_id: Process.pid
        }
        @records << record
        File.open(@trace_path, "a") { |io| io.puts(JSON.generate(record)) }
        record
      end

      # Reads a trace produced by any (possibly separate process) run.
      #
      # @param path [String] path to a +.jsonl+ trace
      # @param run_id [String, nil] if given, only records for this run
      # @return [Array<Hash>] invocation records
      def self.read_trace(path, run_id = nil)
        return [] unless File.file?(path)

        records = File.readlines(path).reject { |line| line.strip.empty? }.map do |line|
          JSON.parse(line, symbolize_names: true)
        end
        records.select { |record| run_id.nil? || record[:run_id] == run_id }
      end
    end
  end
end
