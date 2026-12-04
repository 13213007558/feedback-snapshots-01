# frozen_string_literal: true
require 'set'

module YardProvenance
  # Reuses a previous provenance index: fingerprints canonical records,
  # classifies objects/evidence as updated vs reused-verified, and tracks
  # reference resolution transitions. The current build stays authoritative;
  # the previous index only supplies lineage and before-values.
  module Merger
    include YardProvenance

    module_function

    def record_fingerprint(record)
      canonical = {
        'id' => record['identity']['id'],
        'display' => record['display'].slice(
          'summary', 'description', 'tags', 'displayed_doc_source', 'definition_source'
        ),
        'definition_sites' => record['evidence']['definition_sites'].map do |site|
          site.slice('kind', 'role', 'file', 'line', 'end_line', 'signature', 'source_sha256')
        end,
        'doc_contributions' => record['evidence']['doc_contributions'].map do |contrib|
          contrib.slice('role', 'file', 'start_line', 'end_line', 'sha256', 'summary')
        end,
        'references' => record['references'].map do |ref|
          [ref['ref_id'], ref['source'], ref['raw'], ref['target']['status'], ref['target']['resolved_path']]
        end
      }
      YardProvenance.sha256(JSON.generate(canonical))
    end

    def load_previous(previous)
      return previous if previous.is_a?(Hash)
      JSON.parse(File.read(previous))
    end

    def merge!(index, previous)
      prev = load_previous(previous)
      prev_objects = prev['objects'].to_h { |record| [record['identity']['id'], record] }
      prev_refs = prev['references'].to_h { |ref| [ref['ref_id'], ref] }
      now = YardProvenance.now_iso

      updated_objects = []
      reused_objects = []
      new_objects = []

      index['objects'].each do |record|
        id = record['identity']['id']
        previous_record = prev_objects[id]
        fingerprint = record['fingerprint'] || record_fingerprint(record)
        first_verified_at = previous_record&.dig('verification', 'first_verified_at') ||
                            previous_record&.dig('reuse', 'verified_at') ||
                            prev['generated_at'] || now

        record['verification'] = {
          'source_verified' => true,
          'verified_at' => now,
          'first_verified_at' => first_verified_at,
          'fingerprint' => fingerprint
        }

        if previous_record.nil?
          record['reuse'] = { 'state' => 'new', 'previous_index' => prev['label'] }
          new_objects << object_summary(record, fingerprint)
        elsif previous_record['fingerprint'] == fingerprint
          record['reuse'] = {
            'state' => 'reused',
            'previous_index' => prev['label'],
            'fingerprint_unchanged' => true,
            'verified_at' => now
          }
          reused_objects << object_summary(record, fingerprint)
        else
          changes = diff_records(previous_record, record)
          record['reuse'] = {
            'state' => 'updated',
            'previous_index' => prev['label'],
            'fingerprint_unchanged' => false,
            'changes' => changes,
            'verified_at' => now
          }
          updated_objects << object_summary(record, fingerprint).merge('changes' => changes)
        end
      end

      current_ref_ids = index['references'].map { |ref| ref['ref_id'] }.to_set
      reference_transitions = []
      updated_references = []
      reused_reference_count = 0

      index['references'].each do |ref|
        previous_ref = prev_refs[ref['ref_id']]
        current_target = ref['target']
        history = if previous_ref
                    Array(previous_ref.dig('target', 'status_history')).map { |entry| entry.dup }
                  else
                    []
                  end
        history << {
          'status' => current_target['status'],
          'resolved_path' => current_target['resolved_path'],
          'built_at' => index['generated_at']
        }
        current_target['status_history'] = history

        if previous_ref.nil?
          ref['reuse'] = { 'state' => 'new' }
        elsif previous_ref['target']['status'] == current_target['status'] &&
              previous_ref['target']['resolved_path'] == current_target['resolved_path']
          ref['reuse'] = { 'state' => 'reused', 'verified' => true }
          reused_reference_count += 1
        else
          ref['reuse'] = { 'state' => 'status_changed' }
          updated_references << {
            'ref_id' => ref['ref_id'],
            'from_object' => ref['from_object'],
            'raw' => ref['raw'],
            'source' => ref['source'],
            'from_status' => previous_ref['target']['status'],
            'to_status' => current_target['status'],
            'from_resolved_path' => previous_ref['target']['resolved_path'],
            'to_resolved_path' => current_target['resolved_path']
          }
          reference_transitions << updated_references.last
        end
      end

      removed_objects = prev['objects'].filter_map do |previous_record|
        next if index['objects'].any? { |record| record['identity']['id'] == previous_record['identity']['id'] }
        {
          'id' => previous_record['identity']['id'],
          'path' => previous_record['identity']['path'],
          'kind' => previous_record['identity']['kind']
        }
      end

      index['change_report'] = {
        'previous_index' => {
          'label' => prev['label'],
          'generated_at' => prev['generated_at'],
          'schema' => prev['schema']
        },
        'generated_at' => now,
        'updated_objects' => updated_objects,
        'reused_objects' => reused_objects,
        'new_objects' => new_objects,
        'removed_objects' => removed_objects,
        'reused_reference_count' => reused_reference_count,
        'updated_references' => updated_references,
        'reference_transitions' => reference_transitions
      }
      index
    end

    def object_summary(record, fingerprint)
      sources = record['evidence']['doc_contributions'].map do |contrib|
        {
          'role' => contrib['role'],
          'file' => contrib['file'],
          'start_line' => contrib['start_line'],
          'end_line' => contrib['end_line'],
          'sha256' => contrib['sha256']
        }
      end
      definition = record['display']['definition_source']
      {
        'id' => record['identity']['id'],
        'path' => record['identity']['path'],
        'kind' => record['identity']['kind'],
        'fingerprint' => fingerprint[0, 12],
        'summary' => record['display']['summary'],
        'definition_source' => definition ? definition.slice('role', 'file', 'line', 'signature') : nil,
        'definition_sites' => record['evidence']['definition_sites'].map do |site|
          site.slice('kind', 'role', 'file', 'line', 'end_line', 'signature')
        end,
        'doc_sources' => sources
      }
    end

    def diff_records(previous, current)
      changes = []
      prev_display = previous['display'] || {}
      cur_display = current['display'] || {}

      if prev_display['summary'] != cur_display['summary']
        changes << {
          'field' => 'display.summary',
          'before' => prev_display['summary'],
          'after' => cur_display['summary'],
          'source' => cur_display['displayed_doc_source']&.slice('role', 'file', 'start_line', 'end_line')
        }
      end

      if prev_display['description'] != cur_display['description']
        changes << {
          'field' => 'display.description',
          'before_sha256' => YardProvenance.sha256(prev_display['description'].to_s),
          'after_sha256' => YardProvenance.sha256(cur_display['description'].to_s),
          'before_excerpt' => prev_display['description'].to_s.gsub(/\s+/, ' ').strip[0, 160],
          'after_excerpt' => cur_display['description'].to_s.gsub(/\s+/, ' ').strip[0, 160],
          'source' => cur_display['displayed_doc_source']&.slice('role', 'file', 'start_line', 'end_line')
        }
      end

      prev_doc_source = prev_display['displayed_doc_source']
      cur_doc_source = cur_display['displayed_doc_source']
      if prev_doc_source&.dig('sha256') != cur_doc_source&.dig('sha256')
        changes << {
          'field' => 'displayed_doc_source.sha256',
          'before' => prev_doc_source ? "#{prev_doc_source['file']}:#{prev_doc_source['start_line']}##{YardProvenance.short_hash(prev_doc_source['sha256'])}" : nil,
          'after' => cur_doc_source ? "#{cur_doc_source['file']}:#{cur_doc_source['start_line']}##{YardProvenance.short_hash(cur_doc_source['sha256'])}" : nil
        }
      end

      prev_def = prev_display['definition_source']
      cur_def = cur_display['definition_source']
      if prev_def&.dig('source_sha256') != cur_def&.dig('source_sha256')
        changes << {
          'field' => 'definition_source.source_sha256',
          'before' => prev_def&.dig('source_sha256') ? YardProvenance.short_hash(prev_def['source_sha256']) : nil,
          'after' => cur_def&.dig('source_sha256') ? YardProvenance.short_hash(cur_def['source_sha256']) : nil
        }
      end

      changes
    end
  end
end
