# frozen_string_literal: true

module Rack
  class Cors
    # Raised when a release operation has no staged candidate.
    class NoCandidateError < StandardError; end

    # Raised when an approval token does not bind to the exact previewed batch
    # fingerprint (same rule version and order).
    class ConfirmationMismatch < StandardError; end

    # Receipt for an approved, atomically activated batch.
    Activation = Struct.new(:batch_id, :fingerprint, :token, :revision,
                            :actor, :reason, :activated_at, :groups_count,
                            keyword_init: true)

    # Receipt for a rejected candidate; the active configuration is untouched.
    Rejection = Struct.new(:batch_id, :fingerprint, :token, :actor, :reason,
                           :rejected_at, :active_revision, keyword_init: true)

    # Coordinates the batch release lifecycle for one Rack::Cors middleware's
    # Configuration:
    #
    #   stage(batch DSL)  -> candidate is built but invisible to live traffic
    #   preview(requests) -> read-only ordered explanation against candidate
    #   approve!(token)   -> whole batch atomically replaces active rules
    #   reject!           -> candidate discarded, installed rules keep serving
    #
    # Preview and confirmation are bound to the batch fingerprint, which covers
    # the complete rule content and matching order.
    class ReleaseManager
      attr_reader :configuration, :active, :candidate, :history, :revision

      def initialize(configuration, active: nil)
        @configuration = configuration.is_a?(Configuration) ? configuration : Configuration.new(configuration)
        @mutex = Mutex.new
        @revision = @configuration.version.to_i
        @active = active || Batch.from_groups(@configuration.groups, id: 'installed')
        @candidate = nil
        @history = []
      end

      # Convenience constructor bound to a Rack::Cors middleware instance.
      def self.for(middleware, active: nil)
        new(middleware.configuration, active: active)
      end

      # Stage a complete candidate batch. The live Configuration is not changed
      # until the operator explicitly approves.
      def stage(id: nil, note: nil, &block)
        batch = Batch.build(id: id, note: note, &block)
        synchronize { @candidate = batch }
        batch
      end

      # Read-only preview of the staged candidate for one request descriptor
      # (or a Rack env) or an array of descriptors. Nothing is mutated.
      def preview(requests)
        batch = current_candidate
        list = requests.is_a?(Array) ? requests : [requests]
        list.map { |request| Preview.run(batch, request) }
      end

      def preview_one(request)
        preview(request).first
      end

      # Active confirmation entry. When +fingerprint+ or +token+ is supplied it
      # must match the exact staged/previewed batch version; pass nothing for
      # an in-process explicit approval call.
      def approve!(fingerprint: nil, token: nil, actor: 'operator', reason: nil)
        synchronize do
          batch = @candidate or raise NoCandidateError, '没有待确认的候选批次，请先调用 stage 并 preview'

          expected = fingerprint || token
          if expected && !fingerprint_matches?(batch, expected.to_s)
            raise ConfirmationMismatch,
                  "确认令牌 #{expected} 与预演批次 #{batch.id}（#{batch.token}）的规则版本不一致；候选批次保持未生效"
          end

          @revision += 1
          @configuration.replace!(batch.groups, version: @revision)

          activation = Activation.new(
            batch_id: batch.id,
            fingerprint: batch.fingerprint,
            token: batch.token,
            revision: @revision,
            actor: actor,
            reason: reason,
            activated_at: Time.now.utc,
            groups_count: batch.groups.length
          )
          @active = batch
          @candidate = nil
          @history << activation
          activation
        end
      end

      # Rejection entry: discard the candidate. The installed configuration and
      # its revision remain in service.
      def reject!(actor: 'operator', reason: nil)
        synchronize do
          batch = @candidate or raise NoCandidateError, '没有待拒绝的候选批次'

          rejection = Rejection.new(
            batch_id: batch.id,
            fingerprint: batch.fingerprint,
            token: batch.token,
            actor: actor,
            reason: reason,
            rejected_at: Time.now.utc,
            active_revision: @revision
          )
          @candidate = nil
          @history << rejection
          rejection
        end
      end

      def status
        synchronize do
          {
            active: {
              id: @active.id,
              token: @active.token,
              fingerprint: @active.fingerprint,
              groups: @active.groups.length,
              revision: @revision
            },
            candidate: @candidate ? {
              id: @candidate.id,
              token: @candidate.token,
              fingerprint: @candidate.fingerprint,
              groups: @candidate.groups.length
            } : nil,
            history: @history.map do |entry|
              {
                action: entry.is_a?(Activation) ? 'approve' : 'reject',
                batch_id: entry.batch_id,
                token: entry.token,
                actor: entry.actor
              }
            end
          }
        end
      end

      private

      def current_candidate
        @candidate || raise(NoCandidateError, '没有已暂存的候选批次，请先调用 stage')
      end

      def fingerprint_matches?(batch, expected)
        batch.fingerprint == expected || batch.fingerprint.start_with?(expected)
      end

      def synchronize(&block)
        @mutex.synchronize(&block)
      end
    end
  end
end
