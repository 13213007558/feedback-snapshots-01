# frozen_string_literal: true

module YardProvenance
  # Builds the deterministic provenance index from a YARD parse plus the
  # independent SourceScanner evidence.
  class Indexer
    include YardProvenance

    def initialize(project_dir, order)
      @project_dir = File.expand_path(project_dir)
      @order = order.map(&:to_s)
      @scanned = {}
      @yard_objects = {}
      @parse_log = ''
      @yardoc_reuse = nil
    end

    attr_reader :project_dir, :order, :scanned, :yard_objects, :parse_log, :yardoc_reuse

    # Parse sources with YARD and assemble the index document.
    #
    # @param label [String] human-readable stage label
    # @param reuse_yardoc [String, nil] directory of a previous .yardoc index
    #   to reopen instead of a fresh Registry
    # @param changed_files [Array<String>, nil] relative files to reparse when
    #   reusing a yardoc
    def build(label:, reuse_yardoc: nil, changed_files: nil)
      scan_sources
      parse_with_yard(reuse_yardoc: reuse_yardoc, changed_files: changed_files)
      snapshot_yard_objects

      records = YARD::Registry.all.sort_by(&:path).filter_map do |yard_object|
        next if yard_object.path == 'root' || yard_object.is_a?(YARD::CodeObjects::Proxy)
        build_object_record(yard_object)
      end

      references = records.flat_map { |record| record['references'] }

      index = {
        'schema' => SCHEMA,
        'index_version' => 1,
        'label' => label,
        'generated_at' => now_iso,
        'tool' => {
          'name' => 'yard-provenance',
          'version' => VERSION,
          'yard_version' => YARD::VERSION,
          'ruby_version' => RUBY_VERSION,
          'yard_lib' => YARD_LIB
        },
        'input' => {
          'project_root' => @project_dir,
          'load_order' => @order,
          'files' => @order.map do |rel|
            data = @scanned[rel]
            { 'path' => rel, 'sha256' => data['sha256'], 'line_count' => data['line_count'] }
          end
        },
        'yard' => {
          'native_registry_paths' => YARD::Registry.paths.sort,
          'parse_log_tail' => @parse_log.lines.last(20).join,
          'index_reuse' => @yardoc_reuse,
          'see_tag_count' => count_see_tags
        },
        'objects' => records,
        'references' => references
      }

      records.each { |record| record['fingerprint'] = Merger.record_fingerprint(record) }
      index
    end

    # Save YARD's native persisted index next to the JSON index.
    def save_yardoc(dir)
      FileUtils.rm_rf(dir)
      YARD::Registry.yardoc_file = File.expand_path(dir)
      YARD::Registry.save(false, File.expand_path(dir))
      dir
    end

    private

    def scan_sources
      @order.each do |rel|
        abs = File.join(@project_dir, rel)
        raise ArgumentError, "input file not found: #{rel} (under #{@project_dir})" unless File.file?(abs)
        @scanned[rel] = SourceScanner.new.scan_file(abs, rel)
      end
    end

    def parse_with_yard(reuse_yardoc:, changed_files:)
      logger = YARD::Logger.instance
      previous_level = logger.level
      capture = StringIO.new
      previous_io = logger.io
      logger.level = YARD::Logger::ERROR
      logger.io = capture
      begin
        YARD::Registry.clear
        if reuse_yardoc && File.directory?(reuse_yardoc)
          YARD::Registry.load!(File.expand_path(reuse_yardoc))
          reparsed = Array(changed_files)
          @yardoc_reuse = {
            'mode' => 'reused-yardoc-and-reparsed-changed-files',
            'yardoc' => reuse_yardoc,
            'reparsed_files' => reparsed
          }
          YARD.parse(reparsed.map { |rel| File.join(@project_dir, rel) }) unless reparsed.empty?
        else
          @yardoc_reuse = { 'mode' => 'full-parse', 'files' => @order.dup }
          YARD.parse(@order.map { |rel| File.join(@project_dir, rel) })
        end
      ensure
        logger.level = previous_level
        logger.io = previous_io
        @parse_log = capture.string
      end
    end

    def snapshot_yard_objects
      @yard_objects = {}
      YARD::Registry.all.each { |object| @yard_objects[object.path] = object }
    end

    def count_see_tags
      YARD::Registry.all.sum { |object| object.tags.count { |tag| tag.tag_name == 'see' } }
    end

    # ---- per-object canonical record -------------------------------------

    def build_object_record(yard_object)
      identity = {
        'id' => "ypi:#{yard_object.type}:#{yard_object.path}",
        'kind' => yard_object.type.to_s,
        'path' => yard_object.path,
        'name' => yard_object.name.to_s,
        'namespace' => yard_object.namespace ? yard_object.namespace.path : nil,
        'scope' => yard_object.respond_to?(:scope) ? yard_object.scope.to_s : nil,
        'stable_key' => "#{yard_object.type}@#{yard_object.path}"
      }

      evidence = collect_evidence(yard_object)
      canonical_def = choose_definition(evidence['definition_sites'])
      displayed_contribution = choose_displayed_doc(canonical_def, evidence['doc_contributions'])

      display = build_display(yard_object, canonical_def, displayed_contribution)
      native_view = build_native_view(yard_object)
      references = build_references(yard_object, evidence['doc_contributions'])

      {
        'identity' => identity,
        'display' => display,
        'evidence' => {
          'definition_sites' => evidence['definition_sites'],
          'doc_contributions' => evidence['doc_contributions'],
          'yard_native_view' => native_view,
          'selection_rule' => selection_rule(canonical_def, displayed_contribution)
        },
        'references' => references
      }
    end

    def collect_evidence(yard_object)
      sites = []
      contributions = []
      seen_site_keys = {}
      seen_contrib_keys = {}
      linked_blocks = []

      add_site = lambda do |site|
        key = [site['file'], site['line'], site['role'], site['kind']].join('|')
        return if seen_site_keys[key]
        seen_site_keys[key] = true
        sites << site
      end
      add_contrib = lambda do |contrib|
        key = [contrib['file'], contrib['start_line'], contrib['end_line'], contrib['role']].join('|')
        return if seen_contrib_keys[key]
        seen_contrib_keys[key] = true
        contributions << contrib
      end

      yard_object.files.each do |abs_file, line|
        rel = YardProvenance.rel_path(abs_file, @project_dir)
        data = @scanned[rel]
        next unless data

        data['definitions'].each do |definition|
          next unless definition['line'] == line
          next unless definition_name_matches?(yard_object, definition)

          role = definition['kind'] == 'def' ? 'ruby_def' : 'namespace_def'
          add_site.call(
            'kind' => definition['kind'],
            'role' => role,
            'name' => definition['name'],
            'file' => rel,
            'line' => definition['line'],
            'end_line' => definition['source_end_line'] || definition['line'],
            'signature' => definition['signature'],
            'source_text' => definition['source_text'],
            'source_sha256' => definition['source_text'] ? YardProvenance.sha256(definition['source_text']) : nil
          )

          block = data['blocks'].find { |block| block['attached_line'] == definition['line'] }
          add_definition_comment(block, rel, yard_object, add_contrib) if block
        end

        block = data['blocks'].find { |block| block['start_line'] == line }
        if block
          linked_blocks << [rel, block]
          add_block_evidence(block, rel, yard_object, add_site, add_contrib)
        end
      end

      # Fallback: directive registrations in any file YARD associates with
      # this object, matched by directive name.
      associated_files = yard_object.files.map { |abs, _line| YardProvenance.rel_path(abs, @project_dir) }.uniq
      associated_files.each do |rel|
        data = @scanned[rel]
        next unless data
        data['blocks'].each do |block|
          directive = block['directive']
          next unless directive && directive['kind'] == 'method'
          next unless yard_object.type.to_s == 'method' && directive['name'] == yard_object.name.to_s
          next if sites.any? { |site| site['file'] == rel && site['line'] == directive['line'] }
          linked_blocks << [rel, block] unless linked_blocks.include?([rel, block])
          add_block_evidence(block, rel, yard_object, add_site, add_contrib)
        end
      end

      sites.sort_by! { |site| [site['file'], site['line']] }
      contributions.sort_by! { |contrib| [contrib['file'], contrib['start_line']] }
      { 'definition_sites' => sites, 'doc_contributions' => contributions, 'linked_blocks' => linked_blocks }
    end

    def definition_name_matches?(yard_object, definition)
      return true if yard_object.type.to_s == 'method' && definition['kind'] == 'def' &&
                     definition['name'] == yard_object.name.to_s
      return true if %w[class module].include?(yard_object.type.to_s) &&
                     %w[class module].include?(definition['kind']) &&
                     definition['name'] == yard_object.name.to_s
      false
    end

    def add_definition_comment(block, rel, yard_object, add_contrib)
      role = yard_object.type.to_s == 'method' ? 'definition_comment' : 'namespace_comment'
      add_contrib.call(
        'role' => role,
        'file' => rel,
        'start_line' => block['start_line'],
        'end_line' => block['end_line'],
        'sha256' => block['sha256'],
        'summary' => YardProvenance.summary_from_comment(block['text']),
        'raw_comment' => block['text'],
        'tags' => YardProvenance.parse_doc_tags(YardProvenance.strip_comment_markers(block['text'])),
        'ref_lines' => block['refs']
      )
    end

    # A comment block may be a plain doc comment or a @!method registration
    # block split into its lead prose and the directive body YARD feeds the
    # registered method object.
    def add_block_evidence(block, rel, yard_object, add_site, add_contrib)
      directive = block['directive']
      if directive && directive['kind'] == 'method' &&
         (yard_object.type.to_s != 'method' || directive['name'] == yard_object.name.to_s)
        add_site.call(
          'kind' => 'directive',
          'role' => 'directive_registration',
          'name' => directive['name'],
          'file' => rel,
          'line' => directive['line'],
          'end_line' => block['end_line'],
          'signature' => directive['signature'],
          'source_text' => block['text'],
          'source_sha256' => block['sha256']
        )

        directive_index = block['text'].lines.each_with_index.find { |line, _idx| line =~ /@!method/ }&.last || 0
        lead_lines = block['text'].lines[0...directive_index]
        body_lines = block['text'].lines[(directive_index + 1)..-1] || []
        lead_text = lead_lines.join
        body_text = body_lines.join
        directive_line_number = directive['line']

        unless lead_text.strip.empty?
          add_contrib.call(
            'role' => 'registration_lead',
            'file' => rel,
            'start_line' => block['start_line'],
            'end_line' => directive_line_number - 1,
            'sha256' => YardProvenance.sha256(lead_text),
            'summary' => YardProvenance.summary_from_comment(lead_text),
            'raw_comment' => lead_text,
            'tags' => [],
            'ref_lines' => refs_in_range(block['refs'], block['start_line'], directive_line_number - 1)
          )
        end

        unless body_text.strip.empty?
          add_contrib.call(
            'role' => 'directive_doc_body',
            'file' => rel,
            'start_line' => directive_line_number + 1,
            'end_line' => block['end_line'],
            'sha256' => YardProvenance.sha256(body_text),
            'summary' => YardProvenance.summary_from_comment(body_text),
            'raw_comment' => body_text,
            'tags' => YardProvenance.parse_doc_tags(YardProvenance.strip_comment_markers(body_text)),
            'ref_lines' => refs_in_range(block['refs'], directive_line_number + 1, block['end_line'])
          )
        end
      else
        role = yard_object.type.to_s == 'method' ? 'definition_comment' : 'namespace_comment'
        add_contrib.call(
          'role' => role,
          'file' => rel,
          'start_line' => block['start_line'],
          'end_line' => block['end_line'],
          'sha256' => block['sha256'],
          'summary' => YardProvenance.summary_from_comment(block['text']),
          'raw_comment' => block['text'],
          'tags' => YardProvenance.parse_doc_tags(YardProvenance.strip_comment_markers(block['text'])),
          'ref_lines' => block['refs']
        )
      end
    end

    def refs_in_range(refs, first_line, last_line)
      refs.select { |ref| ref['line'] >= first_line && ref['line'] <= last_line }
    end

    def choose_definition(sites)
      sites.find { |site| site['role'] == 'ruby_def' } ||
        sites.find { |site| site['role'] == 'directive_registration' } ||
        sites.first
    end

    def choose_displayed_doc(canonical_def, contributions)
      return nil unless canonical_def
      if canonical_def['role'] == 'ruby_def'
        contributions.find { |c| c['role'] == 'definition_comment' && c['file'] == canonical_def['file'] &&
                                    c['start_line'] <= canonical_def['line'] && c['end_line'] >= canonical_def['line'] - 12 } ||
          contributions.find { |c| c['role'] == 'definition_comment' && c['file'] == canonical_def['file'] }
      end ||
        contributions.find { |c| c['role'] == 'directive_doc_body' } ||
        contributions.first
    end

    def selection_rule(canonical_def, displayed)
      if canonical_def&.dig('role') == 'ruby_def' && displayed&.dig('role') == 'definition_comment'
        'prefer-explicit-ruby-def-and-its-attached-comment'
      elsif canonical_def&.dig('role') == 'directive_registration'
        'only-directive-registration-available'
      else
        'first-available-comment-source'
      end
    end

    def build_display(yard_object, canonical_def, displayed)
      display = {
        'path' => yard_object.path,
        'summary' => nil,
        'description' => nil,
        'tags' => [],
        'definition_source' => canonical_def ? canonical_def.slice(
          'kind', 'role', 'file', 'line', 'end_line', 'signature', 'source_sha256'
        ) : nil,
        'displayed_doc_source' => displayed ? displayed.slice(
          'role', 'file', 'start_line', 'end_line', 'sha256', 'summary'
        ).merge('summary' => displayed['summary']) : nil
      }
      if displayed
        display['summary'] = displayed['summary']
        display['description'] = YardProvenance.strip_comment_markers(displayed['raw_comment'])
        display['tags'] = displayed['tags']
      else
        display['summary'] = yard_object.docstring.summary
        display['description'] = yard_object.docstring.to_raw
        display['tags'] = native_tags(yard_object)
      end
      display
    end

    def native_tags(yard_object)
      yard_object.tags.map do |tag|
        {
          'name' => tag.tag_name,
          'text' => tag.text,
          'types' => tag.types,
          'ref_name' => tag.respond_to?(:name) ? tag.name : nil
        }
      end
    end

    def build_native_view(yard_object)
      {
        'native_class' => yard_object.class.name,
        'primary_file' => YardProvenance.rel_path(yard_object.file, @project_dir),
        'primary_line' => yard_object.line,
        'files' => yard_object.files.map { |abs_file, line| [YardProvenance.rel_path(abs_file, @project_dir), line] },
        'signature' => yard_object.respond_to?(:signature) ? yard_object.signature : nil,
        'source_is_string' => yard_object.source.is_a?(String),
        'source_sha256' => yard_object.source.is_a?(String) && !yard_object.source.empty? ?
          YardProvenance.sha256(yard_object.source) : nil,
        'explicit' => yard_object.respond_to?(:explicit) ? yard_object.explicit : nil,
        'doc_summary' => yard_object.docstring.summary,
        'doc_raw' => yard_object.docstring.to_raw,
        'doc_raw_sha256' => YardProvenance.sha256(yard_object.docstring.to_raw),
        'tags' => native_tags(yard_object)
      }
    end

    # ---- references -------------------------------------------------------

    def build_references(yard_object, contributions)
      refs = []
      contributions.each do |contribution|
        Array(contribution['ref_lines']).each do |ref|
          target = resolve_reference(ref['raw'], yard_object)
          refs << {
            'ref_id' => reference_id(yard_object.path, contribution['file'], ref['line'], ref['kind'], ref['raw']),
            'from_object' => yard_object.path,
            'from_id' => "ypi:#{yard_object.type}:#{yard_object.path}",
            'kind' => ref['kind'],
            'raw' => ref['raw'],
            'source' => {
              'file' => contribution['file'],
              'line' => ref['line'],
              'segment' => contribution['role']
            },
            'target' => target
          }
        end
      end
      refs.uniq { |ref| ref['ref_id'] }.sort_by { |ref| [ref['source']['file'], ref['source']['line'], ref['kind']] }
    end

    # Deterministic declaration location for a resolved target. YARD's
    # primary file/line and its merged `files` order can depend on parse
    # order, so pick the actual code-definition site from source evidence
    # and sort the full file list.
    def canonical_declaration(resolved)
      candidates = resolved.files.map do |abs_file, line|
        [YardProvenance.rel_path(abs_file, @project_dir), line]
      end
      matching = candidates.filter_map do |rel, line|
        data = @scanned[rel]
        definition = data && data['definitions'].find do |item|
          item['line'] == line && item['name'].to_s == resolved.name.to_s
        end
        [rel, line, definition] if definition
      end
      chosen = matching.min_by { |rel, line, _definition| [rel.to_s, line.to_i] }
      chosen ||= [YardProvenance.rel_path(resolved.file, @project_dir), resolved.line, nil]
      {
        'file' => chosen[0],
        'line' => chosen[1],
        'kind' => chosen[2] ? chosen[2]['kind'] : resolved.type.to_s,
        'signature' => chosen[2] ? chosen[2]['signature'] :
          (resolved.respond_to?(:signature) ? resolved.signature : nil),
        'files' => candidates.sort_by { |rel, line| [rel.to_s, line.to_i] }
      }
    end

    def reference_id(from_path, file, line, kind, raw)
      YardProvenance.sha256([from_path, file, line, kind, raw].join('|'))[0, 16]
    end

    def resolve_reference(raw, owner)
      namespace = owner.namespace || YARD::Registry.root
      namespace ||= YARD::Registry.root
      proxy = YARD::CodeObjects::Proxy.new(namespace, raw)
      resolved = nil
      proxy_error = nil
      begin
        resolved = proxy.send(:to_obj)
      rescue StandardError => e
        proxy_error = e.message
      end
      resolved ||= YARD::Registry.at(raw)

      if resolved
        return {
          'status' => 'resolved',
          'requested' => raw,
          'resolved_path' => resolved.path,
          'target_kind' => resolved.type.to_s,
          'via' => 'yard-registry-and-proxy',
          'proxy_path' => proxy.path,
          'proxy_resolved' => true,
          'declared_at' => canonical_declaration(resolved)
        }
      end

      last_name = raw.split(/[#.:]/).last.to_s
      if YardProvenance::BUILTIN_TYPE_NAMES.include?(last_name)
        return {
          'status' => 'external',
          'requested' => raw,
          'resolved_path' => nil,
          'via' => 'built-in-type-allowlist',
          'proxy_path' => proxy.path,
          'proxy_resolved' => false,
          'missing_evidence' => nil
        }
      end

      target_parts = parse_target_identity(raw)
      observed_definitions = @scanned.values.flat_map { |data| data['definitions'] }
      owner_site_observed = observed_definitions.any? { |d| d['name'] == target_parts['owner_constant'] }
      member_site_observed = observed_definitions.any? { |d| d['name'] == target_parts['member'] }
      namespace_path = namespace.respond_to?(:path) ? namespace.path.to_s : ''
      namespace_label = namespace_path.empty? ? ':root' : namespace_path

      {
        'status' => 'pending',
        'requested' => raw,
        'resolved_path' => nil,
        'via' => 'yard-registry-and-proxy',
        'proxy_path' => proxy.path,
        'proxy_resolved' => false,
        'proxy_error' => proxy_error,
        'missing_evidence' => [
          {
            'check' => 'target_identity',
            'expected_path' => raw,
            'expected_kind' => target_parts['kind'],
            'expected_owner' => target_parts['owner'],
            'expected_member' => target_parts['member'],
            'detail' => "reference names #{target_parts['kind']} #{raw}; owner constant #{target_parts['owner'].to_s.empty? ? '(root)' : target_parts['owner']} and member #{target_parts['member'].to_s.empty? ? '(constant)' : target_parts['member']} must be declared by a parsed source file"
          },
          {
            'check' => 'yard_registry_at',
            'detail' => "YARD::Registry.at(#{raw.inspect}) returned nil after parsing order #{@order.join(' -> ')}"
          },
          {
            'check' => 'yard_proxy_resolution',
            'detail' => "YARD::CodeObjects::Proxy.new(#{namespace_label}, #{raw.inspect})#to_obj returned nil (proxy path #{proxy.path}); the lazy proxy has no registered target to resolve to"
          },
          {
            'check' => 'source_definition_site',
            'detail' => "input files #{@order.join(', ')} contain #{owner_site_observed ? 'the owner constant' : 'no owner declaration'} for #{target_parts['owner_constant'].to_s.empty? ? last_name : target_parts['owner_constant']} and #{member_site_observed ? 'a matching member site' : 'no matching member/definition site'} for #{target_parts['member'].to_s.empty? ? last_name : target_parts['member']}; the file that carries the reference target is missing from this index input",
            'owner_site_observed' => owner_site_observed,
            'member_site_observed' => member_site_observed,
            'input_files' => @order.dup
          },
          {
            'check' => 'release_verification_gap',
            'detail' => 'the reference stays queryable as pending and cannot be marked provenance-confirmed until the target file is added to the parse order and the Proxy resolves to a registered object'
          }
        ]
      }
    end

    # Split a reference token such as ReleaseAudit::ChargeTarget#call or
    # ChargeRequest into owner / member / expected kind.
    def parse_target_identity(raw)
      if raw.include?('#')
        owner, member = raw.split('#', 2)
        { 'kind' => 'instance_method', 'owner' => owner, 'member' => member,
          'owner_constant' => owner.split('::').last }
      elsif raw.include?('.')
        owner, member = raw.split('.', 2)
        { 'kind' => 'class_method', 'owner' => owner, 'member' => member,
          'owner_constant' => owner.split('::').last }
      elsif raw.include?('::')
        parts = raw.split('::')
        { 'kind' => 'constant', 'owner' => parts[0...-1].join('::'), 'member' => parts.last,
          'owner_constant' => parts[-2] }
      else
        { 'kind' => 'constant', 'owner' => '', 'member' => raw, 'owner_constant' => nil }
      end
    end
  end
end
