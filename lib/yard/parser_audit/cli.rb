# frozen_string_literal: true

require "optparse"
require "json"

module YARD
  module ParserAudit
    # Standalone command-line surface for a single offline audit phase.
    #
    #   bin/yard-parser-audit --db work/cache.yardoc \
    #     --evidence-dir work/evidence --run-id demo \
    #     --approve marker_alpha,marker_beta [--use-cache] \
    #     [--format text|json] FILE [FILE ...]
    #
    # The dual-entry consistency matrix lives in
    # `examples/parser_audit/run_offline_checks.rb`; this CLI is the direct
    # reviewer-facing check over the same {Runner} core.
    class CLI
      attr_reader :options

      def initialize
        @options = { approved: [], use_cache: false, format: "text", policy: nil }
      end

      # @param argv [Array<String>]
      # @return [Integer] exit status
      def run(argv = ARGV)
        files = parse(argv)
        report = Runner.new(
          run_id: @options[:run_id],
          db_path: @options[:db_path],
          evidence_dir: @options[:evidence_dir],
          approved_ids: @options[:approved],
          policy_name: @options[:policy]
        ).run(
          files,
          use_cache: @options[:use_cache],
          phase: @options[:phase] || "single",
          phase_title: @options[:title] || "Single audit run",
          entry_kind: "cli-audit"
        )
        if @options[:format] == "json"
          $stdout.puts(JSON.pretty_generate(report))
        else
          $stdout.puts(Evidence.render_phase_text(report))
        end
        0
      rescue OptionParser::ParseError, ArgumentError => error
        $stderr.puts "yard-parser-audit: #{error.message}"
        2
      rescue StandardError => error
        $stderr.puts "yard-parser-audit: #{error.class}: #{error.message}"
        error.backtrace.first(12).each { |line| $stderr.puts "  #{line}" }
        1
      end

      # @param argv [Array<String>]
      # @return [Array<String>] positional files
      def parse(argv)
        parser = option_parser
        files = parser.parse(argv.to_a)
        raise ArgumentError, "missing --db" if @options[:db_path].nil?
        raise ArgumentError, "missing --evidence-dir" if @options[:evidence_dir].nil?
        raise ArgumentError, "missing --run-id" if @options[:run_id].nil?
        raise ArgumentError, "missing --approve list" if @options[:approved].empty?
        raise ArgumentError, "at least one source file is required" if files.empty?

        files
      end

      private

      def option_parser
        OptionParser.new do |opts|
          opts.banner = "Usage: #{$PROGRAM_NAME} [options] FILE [FILE ...]"
          opts.on("--db PATH", "`.yardoc` registry to build or reuse") { |value| @options[:db_path] = value }
          opts.on("--evidence-dir DIR", "directory receiving decision/trace/report evidence") do |value|
            @options[:evidence_dir] = value
          end
          opts.on("--run-id ID", "correlation id for this run") { |value| @options[:run_id] = value }
          opts.on("--approve IDS", Array, "comma-separated approved extension ids") do |ids|
            @options[:approved] = ids.map(&:strip).reject(&:empty?)
          end
          opts.on("--policy NAME", "approval policy name recorded in decisions") { |value| @options[:policy] = value }
          opts.on("--phase ID", "phase identifier for the report") { |value| @options[:phase] = value }
          opts.on("--title TITLE", "human readable phase title") { |value| @options[:title] = value }
          opts.on("--use-cache", "load the existing registry and checksums before parsing") do
            @options[:use_cache] = true
          end
          opts.on("--format FORMAT", %w[text json], "report format (text or json)") do |value|
            @options[:format] = value
          end
          opts.on("-h", "--help", "show this help") do
            $stdout.puts opts
            exit 0
          end
        end
      end
    end
  end
end
