# frozen_string_literal: true

class SSHKey
  module Rotation
    # One received registration material and its intake outcome.
    class Submission
      attr_reader :id, :principal, :source, :received_at, :note,
                  :material, :error, :classification, :linked_submission_id
      attr_accessor :status

      def initialize(id:, principal:, source:, received_at:, note: nil)
        @id = id
        @principal = principal
        @source = source.to_s
        @received_at = received_at
        @note = note
        @material = nil
        @error = nil
        @classification = nil
        @linked_submission_id = nil
        @status = :received
      end

      def attach_material(material, classification, linked_submission_id: nil)
        @material = material
        @classification = classification
        @linked_submission_id = linked_submission_id
        @status = :classified
      end

      def fail!(error)
        @error = error
        @status = :parse_failed
      end

      def approved!
        @status = :approved
      end

      # Public-only projection; raw material bytes are never retained here.
      def to_public_h
        {
          id: @id,
          principal: @principal,
          source: @source,
          received_at: @received_at.utc.iso8601,
          status: @status.to_s,
          classification: @classification&.to_s,
          note: @note,
          linked_submission_id: @linked_submission_id,
          format: @material&.format&.to_s,
          key_id: @material&.key_id,
          ssh_type: @material&.ssh_type,
          comment: @material&.comment,
          error: @error&.message,
          error_format: @error&.format&.to_s,
          error_reason: @error&.reason
        }
      end
    end

    # An immutable-ish audit event appended to the registry timeline.
    class Event
      attr_reader :seq, :type, :at, :principal, :key_id, :generation, :detail

      def initialize(seq:, type:, at:, principal:, key_id:, generation:, detail:)
        @seq = seq
        @type = type
        @at = at
        @principal = principal
        @key_id = key_id
        @generation = generation
        @detail = detail || {}
      end

      def to_h
        {
          seq: @seq,
          type: @type,
          at: @at.utc.iso8601,
          principal: @principal,
          key_id: @key_id,
          generation: @generation,
          detail: @detail
        }
      end
    end

    # The canonical approved record for one public-key identity of a principal.
    #
    # There is exactly one record per (principal, key identity). Re-submitting
    # the same key only appends material provenance or updates the note; it
    # never creates a second record or advances {#generation}.
    class KeyRecord
      STATES = %i[current overlapping withdrawn].freeze

      attr_reader :principal, :key_id, :generation, :material, :sources,
                  :approved_at, :rotation_from_key_id
      attr_accessor :state, :note, :overlap_expires_at, :updated_at

      def initialize(principal:, key_id:, generation:, material:, at:, note: nil,
                     rotation_from_key_id: nil)
        @principal = principal
        @key_id = key_id
        @generation = generation
        @material = material
        @rotation_from_key_id = rotation_from_key_id
        @note = note || material.comment
        @approved_at = at
        @updated_at = at
        @state = :current
        @overlap_expires_at = nil
        @sources = [provenance(material, at)]
        @seen_signatures = { material.signature => true }
      end

      # Whether this generation is part of the readable/accepted public-key set
      # at +at+. The overlap window is half-open: +overlap_expires_at+ itself
      # is already expired.
      def accepted?(at)
        case @state
        when :current then true
        when :withdrawn then false
        when :overlapping then at < @overlap_expires_at
        else false
        end
      end

      def add_source(material, at)
        @sources << provenance(material, at)
        @seen_signatures[material.signature] = true
        @updated_at = at
      end

      def seen_signature?(material)
        @seen_signatures.key?(material.signature)
      end

      def source_formats
        @sources.map { |source| source[:format] }.uniq
      end

      def to_public_h
        {
          principal: @principal,
          generation: @generation,
          key_id: @key_id,
          ssh_type: @material.ssh_type,
          bits: @material.bits,
          canonical_public_key: @material.canonical_public_key,
          note: @note,
          state: @state.to_s,
          rotation_from_key_id: @rotation_from_key_id,
          approved_at: @approved_at.utc.iso8601,
          updated_at: @updated_at.utc.iso8601,
          overlap_expires_at: @overlap_expires_at&.utc&.iso8601,
          material_sources: @sources
        }
      end

      private

      def provenance(material, at)
        {
          format: material.format.to_s,
          source: material.source,
          comment: material.comment,
          received_at: at.utc.iso8601
        }
      end
    end

    # Outcome of a {ApprovalTool#import_batch} call.
    class BatchResult
      Item = Struct.new(:label, :submission, keyword_init: true)

      attr_reader :items

      def initialize(items)
        @items = items
      end

      def submissions
        @items.map(&:submission)
      end

      def failed_items
        @items.select { |item| item.submission.status == :parse_failed }
      end

      def parsed_items
        @items.reject { |item| item.submission.status == :parse_failed }
      end

      def counts
        {
          total: @items.size,
          parsed: parsed_items.size,
          parse_failed: failed_items.size
        }
      end

      def to_h
        {
          counts: counts,
          items: @items.map { |item| { label: item.label, submission: item.submission.to_public_h } }
        }
      end
    end

    # The approval tool: ingests registration materials through SSHKey-backed
    # export, classifies each submission against the bound key identity, keeps
    # one approved record per identity, and drives generation rotations with a
    # parallel acceptance window, withdrawal and re-approval.
    class ApprovalTool
      attr_reader :clock, :window_seconds, :events, :submissions

      # @param clock [FixedClock] injectable clock for deterministic windows
      # @param parallel_window_seconds [Integer] how long the previous
      #   generation stays accepted after a successor is approved
      def initialize(clock: FixedClock.new, parallel_window_seconds: 3600)
        @clock = clock
        @window_seconds = parallel_window_seconds.to_i
        @principals = Hash.new do |hash, name|
          hash[name] = { records: {}, generations: {}, current_generation: nil }
        end
        @events = []
        @submissions = []
        @event_seq = 0
        @submission_seq = 0
      end

      # Intake a single registration material. A parse failure is captured on
      # the returned {Submission}; it is never raised and never touches records.
      def submit(principal, material_text, source: nil, note: nil)
        submission = Submission.new(
          id: next_submission_id, principal: principal, source: source,
          received_at: @clock.now, note: note
        )
        @submissions << submission

        begin
          material = Material.parse(material_text, source: source)
        rescue MaterialParseError => error
          submission.fail!(error)
          record_event(
            "material_parse_failed", principal: principal, key_id: nil, generation: nil,
            detail: {
              submission_id: submission.id, format: error.format.to_s, reason: error.reason
            }
          )
          return submission
        end

        classification, linked_id = classify(submission, material)
        submission.attach_material(material, classification, linked_submission_id: linked_id)
        record_event(
          "material_received", principal: principal, key_id: material.key_id,
          generation: generation_for(principal, material.key_id),
          detail: {
            submission_id: submission.id, format: material.format.to_s,
            classification: classification.to_s
          }
        )
        submission
      end

      # Import a batch of labelled materials. One bad entry fails in isolation;
      # valid entries are still accepted as submissions/candidates.
      #
      # @param items [Array<Hash,#to_s>] either strings or {label:, text:} hashes
      def import_batch(principal, items, source_prefix: "batch")
        batch_items = items.each_with_index.map do |item, index|
          if item.is_a?(Hash)
            label = item[:label] || item["label"] || "item-#{index + 1}"
            text = item[:text] || item["text"]
          else
            label = "item-#{index + 1}"
            text = item
          end

          submission = submit(principal, text, source: "#{source_prefix}/#{label}")
          BatchResult::Item.new(label: label, submission: submission)
        end
        BatchResult.new(batch_items)
      end

      # Approve a submission (or a bare {Material}). This is the only path that
      # creates approved records. Already-approved identities are reconciled
      # idempotently and never duplicated.
      def approve(submission_or_material, principal: nil, note: nil)
        submission = submission_or_material.is_a?(Submission) ? submission_or_material : nil
        material = submission ? submission.material : submission_or_material

        if submission && submission.status == :parse_failed
          raise ApprovalError,
                "cannot approve unparseable material #{submission.id}: #{submission.error.message}"
        end
        raise ApprovalError, "no material to approve" if material.nil?

        principal ||= submission&.principal
        raise ApprovalError, "principal is required for approval" if principal.nil?

        at = @clock.now
        state = principal_state(principal)
        existing = state[:records][material.key_id]

        record =
          if existing
            reconcile_existing(existing, material, submission, note, at)
          else
            create_generation(principal, state, material, submission, note, at)
          end

        submission&.approved!
        record
      end

      # Update the business note/remark of an approved key without touching its
      # identity or generation.
      def update_note(principal, key_id, note, at: @clock.now)
        record = fetch_record(principal, key_id)
        previous = record.note
        record.note = note.to_s
        record.updated_at = at
        record_event(
          "note_updated", principal: principal, key_id: key_id, generation: record.generation,
          detail: { from: previous, to: record.note }
        )
        record
      end

      # Temporarily withdraw an approved replacement generation. Withdrawing the
      # current successor restores the previous generation as the sole current
      # key, so the still-effective old key keeps working.
      def withdraw(principal, generation: nil, key_id: nil, reason: nil, at: @clock.now)
        state = principal_state(principal)
        record = find_record(principal, generation: generation, key_id: key_id)

        if record.state == :withdrawn
          raise ApprovalError, "record generation #{record.generation} (#{record.key_id}) is already withdrawn"
        end

        if state[:current_generation] == record.generation
          predecessor = state[:generations][record.generation - 1]
          record.state = :withdrawn
          record.overlap_expires_at = nil

          if predecessor
            predecessor.state = :current
            predecessor.overlap_expires_at = nil
            state[:current_generation] = predecessor.generation
            restored = predecessor.generation
          else
            state[:current_generation] = nil
            restored = nil
          end
        else
          record.state = :withdrawn
          record.overlap_expires_at = nil
          restored = state[:current_generation]
        end

        record_event(
          "rotation_withdrawn", principal: principal, key_id: record.key_id,
          generation: record.generation,
          detail: { reason: reason, restored_current_generation: restored }
        )
        record
      end

      # Records whose public keys are accepted at +at+ (current generation plus
      # previous generations still inside their parallel window).
      def accepted_records(principal, at: @clock.now)
        principal_state(principal)[:records].values
                                            .select { |record| record.accepted?(at) }
                                            .sort_by(&:generation)
      end

      # Accepted key identities (SHA-256 fingerprints) at +at+.
      def accepted_key_ids(principal, at: @clock.now)
        accepted_records(principal, at: at).map(&:key_id)
      end

      # Canonical public-key lines readable in the authorized-key set at +at+.
      def readable_public_keys(principal, at: @clock.now)
        accepted_records(principal, at: at).map { |record| record.material.canonical_public_key }
      end

      def record_for(principal, key_id)
        principal_state(principal)[:records].fetch(key_id) do
          raise ApprovalError, "no approved record for #{principal} key #{key_id}"
        end
      end

      def generations(principal)
        principal_state(principal)[:generations].keys.sort
      end

      def current_generation(principal)
        principal_state(principal)[:current_generation]
      end

      # Public-safe snapshot of records, submissions and the event timeline.
      def snapshot
        {
          clock: @clock.iso8601,
          clock_start: @clock.start.utc.iso8601,
          parallel_window_seconds: @window_seconds,
          principals: @principals.transform_values do |state|
            {
              current_generation: state[:current_generation],
              generations: state[:generations].keys.sort,
              records: state[:records].values.sort_by(&:generation).map(&:to_public_h)
            }
          end,
          submissions: @submissions.map(&:to_public_h),
          events: @events.map(&:to_h)
        }
      end

      private

      def principal_state(principal)
        @principals[principal.to_s]
      end

      def next_submission_id
        @submission_seq += 1
        format("SUB-%03d", @submission_seq)
      end

      def record_event(type, principal:, key_id:, generation:, detail:)
        @event_seq += 1
        event = Event.new(
          seq: @event_seq, type: type, at: @clock.now, principal: principal.to_s,
          key_id: key_id, generation: generation, detail: detail
        )
        @events << event
        event
      end

      def generation_for(principal, key_id)
        record = principal_state(principal)[:records][key_id]
        record&.generation
      end

      # Classify a freshly parsed material against approved records and earlier
      # unapproved submissions. The returned symbol drives reporting; the actual
      # approval reconciliation re-checks live state.
      def classify(submission, material)
        state = principal_state(submission.principal)
        existing = state[:records][material.key_id]

        if existing
          return [:reactivation, nil] if existing.state == :withdrawn
          return [:duplicate_submission, nil] if existing.seen_signature?(material)

          if existing.source_formats.include?(material.format.to_s) &&
             material.comment != existing.note && !material.comment.empty?
            return [:note_update, nil]
          end
          return [:material_resubmission, nil]
        end

        earlier = @submissions.reverse.find do |candidate|
          candidate != submission &&
            candidate.principal == submission.principal &&
            candidate.material &&
            candidate.material.key_id == material.key_id &&
            candidate.status != :parse_failed
        end
        return [:candidate_material_duplicate, earlier.id] if earlier

        if state[:current_generation]
          [:new_rotation, nil]
        else
          [:first_registration, nil]
        end
      end

      def create_generation(principal, state, material, submission, note, at)
        generation = state[:current_generation].to_i + 1
        previous = state[:generations][generation - 1]

        record = KeyRecord.new(
          principal: principal, key_id: material.key_id, generation: generation,
          material: material, at: at, note: note || submission&.note,
          rotation_from_key_id: previous&.key_id
        )
        state[:records][material.key_id] = record
        state[:generations][generation] = record
        state[:current_generation] = generation

        if previous
          previous.state = :overlapping
          previous.overlap_expires_at = at + @window_seconds
          record_event(
            "rotation_approved", principal: principal, key_id: material.key_id,
            generation: generation,
            detail: {
              submission_id: submission&.id,
              from_generation: previous.generation,
              from_key_id: previous.key_id,
              parallel_window_seconds: @window_seconds,
              overlap_expires_at: previous.overlap_expires_at.utc.iso8601
            }
          )
        else
          record_event(
            "first_key_approved", principal: principal, key_id: material.key_id,
            generation: generation,
            detail: { submission_id: submission&.id }
          )
        end

        record
      end

      def reconcile_existing(record, material, submission, note, at)
        if record.state == :withdrawn
          reactivate_record(record, material, submission, at)
          return record
        end

        action =
          if record.seen_signature?(material)
            :duplicate_ignored
          elsif note || (!material.comment.empty? && material.comment != record.note &&
                         record.source_formats.include?(material.format.to_s))
            :note_updated
          else
            :resubmission_linked
          end

        case action
        when :note_updated
          new_note = note || submission&.note || material.comment
          if new_note && !new_note.empty? && new_note != record.note
            previous_note = record.note
            record.note = new_note.to_s
            record.updated_at = at
            record.add_source(material, at) unless record.seen_signature?(material)
            record_event(
              "note_updated", principal: record.principal, key_id: record.key_id,
              generation: record.generation,
              detail: { submission_id: submission&.id, from: previous_note, to: record.note }
            )
          else
            record.add_source(material, at) unless record.seen_signature?(material)
            record_event(
              "duplicate_ignored", principal: record.principal, key_id: record.key_id,
              generation: record.generation, detail: { submission_id: submission&.id }
            )
          end
        when :resubmission_linked
          unless record.seen_signature?(material)
            record.add_source(material, at)
            record_event(
              "resubmission_linked", principal: record.principal, key_id: record.key_id,
              generation: record.generation,
              detail: { submission_id: submission&.id, format: material.format.to_s,
                        source: material.source }
            )
          else
            record_event(
              "duplicate_ignored", principal: record.principal, key_id: record.key_id,
              generation: record.generation, detail: { submission_id: submission&.id }
            )
          end
        when :duplicate_ignored
          record_event(
            "duplicate_ignored", principal: record.principal, key_id: record.key_id,
            generation: record.generation, detail: { submission_id: submission&.id }
          )
        end

        record
      end

      def reactivate_record(record, material, submission, at)
        state = principal_state(record.principal)
        predecessor = state[:generations][record.generation - 1]

        record.state = :current
        record.overlap_expires_at = nil
        record.updated_at = at
        record.add_source(material, at)

        if predecessor
          predecessor.state = :overlapping
          predecessor.overlap_expires_at = at + @window_seconds
        end
        state[:current_generation] = record.generation

        record_event(
          "rotation_reapproved", principal: record.principal, key_id: record.key_id,
          generation: record.generation,
          detail: {
            submission_id: submission&.id,
            restored_previous_generation: predecessor&.generation,
            parallel_window_seconds: @window_seconds,
            overlap_expires_at: predecessor&.overlap_expires_at&.utc&.iso8601
          }
        )
        record
      end

      def find_record(principal, generation:, key_id:)
        state = principal_state(principal)
        if key_id
          state[:records][key_id] ||
            raise(ApprovalError, "no approved record for #{principal} key #{key_id}")
        elsif generation
          state[:generations][generation.to_i] ||
            raise(ApprovalError, "no approved generation #{generation} for #{principal}")
        else
          raise ApprovalError, "either generation: or key_id: is required"
        end
      end

      def fetch_record(principal, key_id)
        find_record(principal, generation: nil, key_id: key_id)
      end
    end
  end
end
