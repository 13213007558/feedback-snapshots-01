# frozen_string_literal: true

module YardProvenance
  # Command line interface for the provenance index tool.
  class CLI
    def self.run(argv)
      new(argv).run
    end

    def initialize(argv)
      @argv = argv.dup
      @command = @argv.shift
      @options = {}
    end

    def run
      case @command
      when 'build' then command_build
      when 'reopen', 'report' then command_reopen
      when 'query' then command_query
      when 'parity', 'compare-orders' then command_parity
      when 'yardoc-reopen' then command_yardoc_reopen
      when 'help', '-h', '--help', nil then print_help
      else
        warn "Unknown command: #{@command.inspect}"
        print_help
        exit 2
      end
    rescue StandardError => e
      warn "yard-provenance #{@command} failed: #{e.class}: #{e.message}"
      warn e.backtrace.first(12).join("\n") if ENV['YARD_PROVENANCE_DEBUG']
      exit 1
    end

    private

    def parser
      @parser ||= OptionParser.new do |opts|
        opts.banner = "Usage: yard-provenance <command> [options]"
        opts.on('--project DIR', 'Fixture project root containing the Ruby files') { |v| @options[:project] = v }
        opts.on('--order a.rb,b.rb', 'Comma-separated Ruby files in parse/load order') { |v| @options[:order] = v.split(',').map(&:strip).reject(&:empty?) }
        opts.on('--out FILE', 'Output provenance index JSON path') { |v| @options[:out] = v }
        opts.on('--label LABEL', 'Stage label recorded in the index') { |v| @options[:label] = v }
        opts.on('--reuse FILE', 'Previous provenance index JSON to reuse for lineage') { |v| @options[:reuse] = v }
        opts.on('--reuse-yardoc DIR', 'Previous YARD .yardoc directory to reopen') { |v| @options[:reuse_yardoc] = v }
        opts.on('--yardoc DIR', 'Directory to write the native YARD .yardoc index') { |v| @options[:yardoc] = v }
        opts.on('--changed a.rb,b.rb', 'Files changed since the reused yardoc (default: diff vs --reuse)') { |v| @options[:changed] = v.split(',').map(&:strip).reject(&:empty?) }
        opts.on('--index FILE', 'Provenance index JSON to reopen/query') { |v| @options[:index] = v }
        opts.on('--a FILE', 'First index JSON for parity comparison') { |v| @options[:a] = v }
        opts.on('--b FILE', 'Second index JSON for parity comparison') { |v| @options[:b] = v }
        opts.on('--out-report FILE', 'Write report/parity JSON to FILE') { |v| @options[:out_report] = v }
        opts.on('--object SUBSTRING', 'Filter objects by path/id/summary substring') { |v| @options[:object] = v }
        opts.on('--refs', 'List references instead of objects') { @options[:refs] = true }
        opts.on('--status STATUS', 'Filter references by status (resolved|pending|external|all)') { |v| @options[:status] = v }
        opts.on('--from SUBSTRING', 'Filter references by originating object path') { |v| @options[:from] = v }
        opts.on('--yardoc-dir DIR', 'YARD .yardoc directory to reopen') { |v| @options[:yardoc_dir] = v }
        opts.on('--path PATH', 'Object path to inspect in the reopened yardoc') { |v| @options[:path] = v }
        opts.on('--json', 'Emit JSON instead of human text') { @options[:json] = true }
        opts.on('-h', '--help', 'Show help') { @options[:help] = true }
      end
    end

    def parse_options!
      parser.parse!(@argv)
      if @options[:help]
        puts parser
        exit 0
      end
    end

    def command_build
      parse_options!
      require_option(:project, '--project')
      require_option(:order, '--order')
      require_option(:out, '--out')

      changed = @options[:changed]
      if changed.nil? && @options[:reuse] && @options[:reuse_yardoc]
        previous = JSON.parse(File.read(@options[:reuse]))
        previous_shas = previous['input']['files'].to_h { |file| [file['path'], file['sha256']] }
        changed = @options[:order].select do |rel|
          current = SourceScanner.new.scan_file(File.join(@options[:project], rel), rel)
          previous_shas[rel] != current['sha256']
        end
      end

      indexer = Indexer.new(@options[:project], @options[:order])
      index = indexer.build(
        label: @options[:label] || File.basename(@options[:project]),
        reuse_yardoc: @options[:reuse_yardoc],
        changed_files: changed
      )

      if @options[:reuse]
        Merger.merge!(index, @options[:reuse])
      end

      FileUtils.mkdir_p(File.dirname(File.expand_path(@options[:out])))
      File.write(@options[:out], JSON.pretty_generate(index) + "\n")

      if @options[:yardoc]
        indexer.save_yardoc(@options[:yardoc])
      end

      puts JSON.generate(
        'ok' => true,
        'command' => 'build',
        'out' => @options[:out],
        'yardoc' => @options[:yardoc],
        'objects' => index['objects'].size,
        'references' => index['references'].size,
        'status_counts' => Report.status_counts(index),
        'change_report' => index['change_report'] ? {
          'updated_objects' => index['change_report']['updated_objects'].map { |o| o['path'] },
          'reused_objects' => index['change_report']['reused_objects'].size,
          'removed_objects' => index['change_report']['removed_objects'].map { |o| o['path'] },
          'reference_transitions' => index['change_report']['reference_transitions'].size
        } : nil
      )
    end

    def command_reopen
      parse_options!
      require_option(:index, '--index')
      index = JSON.parse(File.read(@options[:index]))
      if @options[:json]
        payload = Report.report_json(index)
        if @options[:out_report]
          File.write(@options[:out_report], JSON.pretty_generate(payload) + "\n")
        end
        puts JSON.pretty_generate(payload)
      else
        text = Report.render_text(index)
        if @options[:out_report]
          File.write(@options[:out_report], text)
          puts "report written to #{@options[:out_report]}"
        else
          puts text
        end
      end
    end

    def command_query
      parse_options!
      require_option(:index, '--index')
      index = JSON.parse(File.read(@options[:index]))
      if @options[:refs]
        refs = Query.filter_refs(index, status: @options[:status] || 'all', from: @options[:from])
        if @options[:json]
          puts JSON.pretty_generate(refs)
        else
          puts Query.render_refs(refs)
          puts "\n#{refs.size} reference(s) matched."
        end
      else
        objects = Query.filter_objects(index, @options[:object])
        if @options[:json]
          puts JSON.pretty_generate(objects.map { |record|
            { 'identity' => record['identity'], 'display' => record['display'],
              'definition_sites' => record['evidence']['definition_sites'] }
          })
        else
          puts Query.render_objects(objects)
          puts "\n#{objects.size} object(s) matched."
        end
      end
    end

    def command_parity
      parse_options!
      require_option(:a, '--a')
      require_option(:b, '--b')
      index_a = JSON.parse(File.read(@options[:a]))
      index_b = JSON.parse(File.read(@options[:b]))
      report = Parity.compare(index_a, index_b)
      if @options[:out_report]
        File.write(@options[:out_report], JSON.pretty_generate(report) + "\n")
      end
      if @options[:json] || !@options[:out_report]
        puts JSON.pretty_generate(report)
      else
        puts "canonical_equal=#{report['canonical_equal']} " \
             "objects=#{report['object_count_a']}/#{report['object_count_b']} " \
             "refs=#{report['reference_count_a']}/#{report['reference_count_b']} " \
             "object_mismatches=#{report['object_mismatches'].size} " \
             "ref_mismatches=#{report['reference_mismatches'].size} " \
             "native_divergence_objects=#{report['native_yard_view_divergence'].size}"
        puts "parity report written to #{@options[:out_report]}"
      end
    end

    def command_yardoc_reopen
      parse_options!
      yardoc_dir = @options[:yardoc_dir] || @options[:yardoc]
      require_option_value(yardoc_dir, '--yardoc-dir DIR')
      YARD::Registry.clear
      YARD::Logger.instance.level = YARD::Logger::ERROR
      loaded = YARD::Registry.load!(File.expand_path(yardoc_dir))
      paths = YARD::Registry.paths.sort
      targets = if @options[:path]
                  [YARD::Registry.at(@options[:path])].compact
                else
                  YARD::Registry.all.sort_by(&:path)
                end
      payload = {
        'ok' => loaded,
        'yardoc_dir' => yardoc_dir,
        'registry_path_count' => paths.size,
        'registry_paths' => paths,
        'objects' => targets.map do |object|
          {
            'path' => object.path,
            'class' => object.class.name,
            'file' => object.file,
            'line' => object.line,
            'files' => object.files.map { |file, line| [file, line] },
            'summary' => object.docstring&.summary
          }
        end
      }
      puts JSON.pretty_generate(payload)
    end

    def require_option(key, flag)
      return if @options[key]
      warn "Missing required option #{flag}"
      print_help
      exit 2
    end

    def require_option_value(value, flag)
      return if value && !value.to_s.empty?
      warn "Missing required option #{flag}"
      print_help
      exit 2
    end

    def print_help
      puts <<~HELP
        yard-provenance #{VERSION} - YARD index provenance / reference audit

        Commands:
          build           Parse a Ruby project with YARD and write the provenance JSON index
          reopen          Reopen an index and render the update/reuse/pending report
          query           Search indexed objects or references (--refs --status pending)
          parity          Compare two order runs for identical identity and canonical sources
          yardoc-reopen   Reload a native YARD .yardoc directory and dump object sources

        Common options are accepted per command; run `yard-provenance <command> --help`
        is not required - see release_audit/README.md for the full scenario walkthrough.

        Environment:
          YARD_PROVENANCE_YARD_LIB  Override the YARD lib directory (defaults to <repo>/lib)
          YARD_PROVENANCE_DEBUG     Print backtraces on failure
      HELP
    end
  end
end
