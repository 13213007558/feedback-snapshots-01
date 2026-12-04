# frozen_string_literal: true

module YardProvenance
  # Human-readable reopening report and order-parity comparison.
  module Report
    module_function

    def status_counts(index)
      index['references'].each_with_object(Hash.new(0)) do |ref, counts|
        counts[ref['target']['status']] += 1
      end
    end

    def render_text(index)
      out = []
      out << '=' * 78
      out << 'YARD 落盘索引 · 发布核对重开报告 (yard-provenance)'
      out << '=' * 78
      out << "索引 schema        : #{index['schema']}"
      out << "阶段标签           : #{index['label']}"
      out << "索引生成时间       : #{index['generated_at']}"
      tool = index['tool'] || {}
      out << "工具 / YARD / Ruby : yard-provenance #{tool['version']} / YARD #{tool['yard_version']} / #{tool['ruby_version']}"
      input = index['input'] || {}
      out << "项目目录           : #{input['project_root']}"
      out << "文件加载顺序       : #{(input['load_order'] || []).join('  ->  ')}"
      out << "索引对象数         : #{index['objects'].size}"
      out << "引用记录数         : #{index['references'].size}"
      counts = status_counts(index)
      out << "引用状态分布       : " + (%w[resolved pending external].map { |status| "#{status}=#{counts[status]}" }.join('  '))

      cr = index['change_report']
      if cr
        out << ''
        out << '-' * 78
        out << "增量复用：上一份索引 [#{cr['previous_index']['label']}] (#{cr['previous_index']['generated_at']})"
        out << '-' * 78
        out << "本次确实更新的说明 (#{cr['updated_objects'].size} 个对象):"
        if cr['updated_objects'].empty?
          out << '  （无）'
        else
          cr['updated_objects'].each do |obj|
            out << "  ● #{obj['path']}  [#{obj['id']}]"
            (obj['changes'] || []).each do |change|
              out << "      - 字段 #{change['field']}"
              if change.key?('before') || change.key?('after')
                out << "          旧值: #{change['before'].inspect}"
                out << "          新值: #{change['after'].inspect}"
              else
                out << "          旧: #{change['before_excerpt'] || change['before_sha256']}"
                out << "          新: #{change['after_excerpt'] || change['after_sha256']}"
              end
              if change['source']
                src = change['source']
                out << "          出处: #{src['file']}:#{src['start_line']} (#{src['role']})"
              end
            end

            changed_loc = (obj['changes'] || []).find { |c| c['field'] == 'display.summary' }&.dig('source')
            (obj['definition_sites'] || []).each do |site|
              out << "      定义证据[#{site['role']}] #{site['file']}:#{site['line']} #{site['signature']}"
            end
            (obj['doc_sources'] || []).each do |src|
              updated_segment = changed_loc && src['file'] == changed_loc['file'] &&
                                src['start_line'] == changed_loc['start_line']
              marker = updated_segment ? '本次更新' : '沿用已验证'
              out << "      说明来源[#{marker}] #{src['role']} @ #{src['file']}:#{src['start_line']}-#{src['end_line']} sha=#{src['sha256'][0, 12]}"
            end
          end
        end

        out << ''
        out << "沿用已验证来源的对象 (#{cr['reused_objects'].size} 个，指纹不变、来源沿用):"
        cr['reused_objects'].each do |obj|
          defn = obj['definition_source']
          defn_text = defn ? "最终定义=#{defn['role']} #{defn['file']}:#{defn['line']} #{defn['signature']}" : '无定义点'
          out << "  ○ #{obj['path']}  指纹#{obj['fingerprint']}  #{defn_text}"
          (obj['doc_sources'] || []).each do |src|
            out << "      说明来源 #{src['role']} @ #{src['file']}:#{src['start_line']}-#{src['end_line']} sha=#{src['sha256'][0, 12]}"
          end
        end

        if cr['removed_objects'].any?
          out << ''
          out << "本次输入中消失的对象 (#{cr['removed_objects'].size}):"
          cr['removed_objects'].each { |obj| out << "  ✗ #{obj['path']} [#{obj['kind']}]" }
        end

        if cr['reference_transitions'].any?
          out << ''
          out << "引用解析状态变迁 (#{cr['reference_transitions'].size}):"
          cr['reference_transitions'].each do |tr|
            out << "  ⚠ #{tr['from_object']} -> #{tr['raw']}"
            out << "      #{tr['from_status']} (#{tr['from_resolved_path']}) => #{tr['to_status']} (#{tr['to_resolved_path']})"
            out << "      证据位置: #{tr['source']['file']}:#{tr['source']['line']} (#{tr['source']['segment']})"
          end
        end
        out << "沿用且仍已解析的引用: #{cr['reused_reference_count']} 条"
      end

      pending = index['references'].select { |ref| ref['target']['status'] == 'pending' }
      if pending.any?
        out << ''
        out << '-' * 78
        out << "待确认引用（保留在索引中，可经 `query --refs --status pending` 查询）: #{pending.size} 条"
        out << '-' * 78
        pending.each { |ref| out << format_pending(ref) }
      end

      out << ''
      out << '=' * 78
      out << '提示: 使用 `yard-provenance query --index <index.json> --refs --status pending` 复查。'
      out << '=' * 78
      out.join("\n")
    end

    def format_pending(ref)
      target = ref['target']
      lines = []
      lines << "  ? [pending] #{ref['from_object']}  #{ref['kind']}  #{ref['raw']}"
      lines << "      引用出处: #{ref['source']['file']}:#{ref['source']['line']} (#{ref['source']['segment']})"
      lines << "      Proxy 路径: #{target['proxy_path']} 解析成功=#{target['proxy_resolved']}"
      Array(target['missing_evidence']).each do |evidence|
        lines << "      缺失证据[#{evidence['check']}]: #{evidence['detail']}"
      end
      lines.join("\n")
    end

    # Compact machine-readable report for the acceptance runner.
    def report_json(index)
      cr = index['change_report'] || {}
      {
        'label' => index['label'],
        'generated_at' => index['generated_at'],
        'object_count' => index['objects'].size,
        'reference_count' => index['references'].size,
        'status_counts' => status_counts(index),
        'updated_objects' => cr['updated_objects'] || [],
        'reused_object_ids' => (cr['reused_objects'] || []).map { |obj| obj['id'] },
        'new_object_ids' => (cr['new_objects'] || []).map { |obj| obj['id'] },
        'removed_objects' => cr['removed_objects'] || [],
        'reference_transitions' => cr['reference_transitions'] || [],
        'reused_reference_count' => cr['reused_reference_count'] || 0,
        'pending_refs' => index['references'].select { |ref| ref['target']['status'] == 'pending' },
        'resolved_refs' => index['references'].select { |ref| ref['target']['status'] == 'resolved' }
      }
    end
  end

  # Compares the order-independent canonical projection of two indices.
  module Parity
    module_function

    CANONICAL_OBJECT_FIELDS = %w[identity display evidence].freeze

    def canonical_object(record)
      {
        'identity' => record['identity'].slice('id', 'kind', 'path', 'name', 'namespace', 'scope', 'stable_key'),
        'display' => (record['display'] || {}).slice(
          'path', 'summary', 'description', 'tags', 'definition_source', 'displayed_doc_source'
        ),
        'evidence' => {
          'definition_sites' => (record['evidence']&.[]('definition_sites') || []).map do |site|
            site.slice('kind', 'role', 'name', 'file', 'line', 'end_line', 'signature', 'source_sha256')
          end,
          'doc_contributions' => (record['evidence']&.[]('doc_contributions') || []).map do |contrib|
            contrib.slice('role', 'file', 'start_line', 'end_line', 'sha256', 'summary', 'tags')
          end,
          'selection_rule' => record['evidence']&.[]('selection_rule')
        },
        'references' => (record['references'] || []).map do |ref|
          {
            'ref_id' => ref['ref_id'],
            'from_object' => ref['from_object'],
            'kind' => ref['kind'],
            'raw' => ref['raw'],
            'source' => ref['source'],
            'target' => ref['target'].slice('status', 'requested', 'resolved_path', 'target_kind',
                                            'proxy_path', 'proxy_resolved', 'declared_at')
          }
        end
      }
    end

    def compare(index_a, index_b)
      objects_a = index_a['objects'].to_h { |record| [record['identity']['id'], canonical_object(record)] }
      objects_b = index_b['objects'].to_h { |record| [record['identity']['id'], canonical_object(record)] }

      mismatches = []
      (objects_a.keys | objects_b.keys).sort.each do |id|
        unless objects_a.key?(id)
          mismatches << { 'id' => id, 'field' => 'object-presence', 'a' => 'missing', 'b' => 'present' }
          next
        end
        unless objects_b.key?(id)
          mismatches << { 'id' => id, 'field' => 'object-presence', 'a' => 'present', 'b' => 'missing' }
          next
        end
        diff_deep(objects_a[id], objects_b[id], id, mismatches)
      end

      refs_a = index_a['references'].to_h { |ref| [ref['ref_id'], canonical_ref(ref)] }
      refs_b = index_b['references'].to_h { |ref| [ref['ref_id'], canonical_ref(ref)] }
      ref_mismatches = []
      (refs_a.keys | refs_b.keys).sort.each do |ref_id|
        unless refs_a.key?(ref_id) && refs_b.key?(ref_id)
          ref_mismatches << { 'ref_id' => ref_id, 'issue' => 'presence' }
          next
        end
        diff_deep(refs_a[ref_id], refs_b[ref_id], ref_id, ref_mismatches)
      end

      native_divergence = native_view_divergence(index_a, index_b)

      {
        'schema' => 'yard-provenance-parity/1',
        'label_a' => index_a['label'],
        'label_b' => index_b['label'],
        'load_order_a' => index_a['input']&.[]('load_order'),
        'load_order_b' => index_b['input']&.[]('load_order'),
        'canonical_equal' => mismatches.empty? && ref_mismatches.empty?,
        'object_count_a' => index_a['objects'].size,
        'object_count_b' => index_b['objects'].size,
        'reference_count_a' => index_a['references'].size,
        'reference_count_b' => index_b['references'].size,
        'object_mismatches' => mismatches,
        'reference_mismatches' => ref_mismatches,
        'native_yard_view_divergence' => native_divergence
      }
    end

    def canonical_ref(ref)
      {
        'ref_id' => ref['ref_id'],
        'from_object' => ref['from_object'],
        'kind' => ref['kind'],
        'raw' => ref['raw'],
        'source' => ref['source'],
        'target' => ref['target'].slice('status', 'requested', 'resolved_path', 'target_kind',
                                        'proxy_path', 'proxy_resolved', 'declared_at')
      }
    end

    def native_view_divergence(index_a, index_b)
      a = index_a['objects'].to_h { |o| [o['identity']['path'], o['evidence']&.[]('yard_native_view')] }
      b = index_b['objects'].to_h { |o| [o['identity']['path'], o['evidence']&.[]('yard_native_view')] }
      result = []
      a.each_key.sort.each do |path|
        va = a[path] || {}
        vb = b[path] || {}
        differences = {}
        %w[primary_file primary_line doc_summary doc_raw_sha256 signature source_sha256].each do |field|
          differences[field] = { 'a' => va[field], 'b' => vb[field] } if va[field] != vb[field]
        end
        files_a = (va['files'] || []).map { |file, line| [File.basename(file.to_s), line] }
        files_b = (vb['files'] || []).map { |file, line| [File.basename(file.to_s), line] }
        differences['files_order'] = { 'a' => files_a, 'b' => files_b } if files_a != files_b
        result << { 'path' => path, 'fields_differ' => differences.keys, 'differences' => differences } if differences.any?
      end
      result
    end

    def diff_deep(a, b, path_prefix, mismatches)
      if a.is_a?(Hash) && b.is_a?(Hash)
        (a.keys | b.keys).each do |key|
          unless a.key?(key) && b.key?(key)
            mismatches << { 'id' => path_prefix, 'field' => "#{path_prefix}.#{key}", 'a' => a[key], 'b' => b[key] }
            next
          end
          diff_deep(a[key], b[key], "#{path_prefix}.#{key}", mismatches)
        end
      elsif a.is_a?(Array) && b.is_a?(Array)
        if a.size != b.size
          mismatches << { 'id' => path_prefix, 'field' => path_prefix, 'a' => "array[#{a.size}]", 'b' => "array[#{b.size}]" }
        else
          a.each_with_index { |item, idx| diff_deep(item, b[idx], "#{path_prefix}[#{idx}]", mismatches) }
        end
      else
        mismatches << { 'id' => path_prefix, 'field' => path_prefix, 'a' => a, 'b' => b } if a != b
      end
    end
  end

  # Query helpers for the reopened index.
  module Query
    module_function

    def filter_objects(index, substring)
      objects = index['objects']
      return objects if substring.nil? || substring.empty?
      needle = substring.downcase
      objects.select do |record|
        record['identity']['path'].downcase.include?(needle) ||
          record['identity']['id'].downcase.include?(needle) ||
          (record['display']['summary'] || '').downcase.include?(needle)
      end
    end

    def filter_refs(index, status: nil, from: nil)
      refs = index['references']
      refs = refs.select { |ref| ref['target']['status'] == status } if status && status != 'all'
      refs = refs.select { |ref| ref['from_object'].downcase.include?(from.downcase) } if from && !from.empty?
      refs
    end

    def render_objects(objects)
      objects.map do |record|
        display = record['display']
        defn = display['definition_source'] || {}
        doc = display['displayed_doc_source'] || {}
        [
          "#{format('%-10s', record['identity']['kind'])} #{record['identity']['path']}",
          "  identity : #{record['identity']['id']}",
          "  最终定义 : #{defn['role']} #{defn['file']}:#{defn['line']} #{defn['signature']}".rstrip,
          "  说明来源 : #{doc['role']} #{doc['file']}:#{doc['start_line']}-#{doc['end_line']} sha=#{doc['sha256']&.[](0, 12)}",
          "  摘要     : #{display['summary']}"
        ].join("\n")
      end.join("\n\n")
    end

    def render_refs(refs)
      return '（无匹配引用）' if refs.empty?
      refs.map { |ref| render_one_ref(ref) }.join("\n\n")
    end

    def render_one_ref(ref)
      target = ref['target']
      head = "  [#{target['status']}] #{ref['from_object']}  #{ref['kind']}  #{ref['raw']}"
      loc = "      出处 #{ref['source']['file']}:#{ref['source']['line']} (#{ref['source']['segment']})"
      if target['status'] == 'resolved'
        resolved = "      解析 -> #{target['resolved_path']} @ #{target['declared_at']['file']}:#{target['declared_at']['line']} (proxy=#{target['proxy_resolved']})"
        [head, loc, resolved].join("\n")
      elsif target['status'] == 'pending'
        evidence = Array(target['missing_evidence']).map { |e| "      缺失[#{e['check']}]: #{e['detail']}" }.join("\n")
        [head, loc, "      proxy=#{target['proxy_path']} resolved=#{target['proxy_resolved']}", evidence].join("\n")
      else
        [head, loc, "      external: #{target['via']}"].join("\n")
      end
    end
  end
end
