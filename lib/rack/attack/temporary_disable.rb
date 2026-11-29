# frozen_string_literal: true

require "monitor"

module Rack
  class Attack
    # In-memory registry of *temporary* disables for already-configured rules.
    #
    # A disable never removes a rule. It records a time-boxed override for one
    # discriminator (e.g. an organisation) on one named rule, so the rule keeps
    # enforcing for every other discriminator and becomes active again once the
    # approved window elapses. An approval is bound to a single rule name: the
    # same discriminator may still be limited by a different rule.
    #
    # The store lives in process memory and is thread safe.
    class TemporaryDisable
      class Error < Rack::Attack::Error; end
      class UnknownRuleError < Error; end
      class InvalidApprovalError < Error; end

      # A decision issued by the approval authority. Immutable once created.
      Approval = Struct.new(
        :rule_name, :discriminator, :ttl_seconds, :ticket, :approver,
        keyword_init: true
      )

      # One persisted override record.
      Grant = Struct.new(
        :rule_name, :discriminator, :starts_at, :expires_at, :ticket, :approver,
        keyword_init: true
      )

      attr_reader :clock

      def initialize(clock: -> { Time.now.utc })
        @clock = clock
        @guard = Monitor.new
        @rules = {}        # rule_name => true
        @records = Hash.new { |hash, key| hash[key] = [] }
      end

      # Declares a rule that approvals are allowed to target.
      def register_rule(rule_name)
        @guard.synchronize { @rules[rule_name] = true }
        rule_name
      end

      def known_rule?(rule_name)
        @guard.synchronize { @rules.key?(rule_name) }
      end

      # Applies an approved recovery.
      #
      # Returns [:granted, grant] the first time and [:already_active, grant]
      # for a repeated recovery while the same window is still in effect, so a
      # duplicated approval cannot extend or stack a second window.
      def apply(approval)
        validate!(approval)
        key = [approval.rule_name, approval.discriminator]

        @guard.synchronize do
          now = clock.call
          current = latest(key)

          if current && current.expires_at > now
            [:already_active, current]
          else
            grant = Grant.new(
              rule_name: approval.rule_name,
              discriminator: approval.discriminator,
              starts_at: now,
              expires_at: now + approval.ttl_seconds,
              ticket: approval.ticket,
              approver: approval.approver
            )
            @records[key] << grant
            [:granted, grant]
          end
        end
      end

      # Whether the rule is temporarily disabled for this discriminator now.
      def active?(rule_name, discriminator, at: clock.call)
        raise UnknownRuleError, rule_name unless known_rule?(rule_name)

        @guard.synchronize do
          grant = latest([rule_name, discriminator])
          !grant.nil? && grant.expires_at > at
        end
      end

      # Persistent state of one rule/discriminator pair.
      #
      #   :temporarily_disabled - override in effect, rule skipped for this key
      #   :expired              - window elapsed, rule enforces again
      #   :enforced             - no override on record, rule enforces
      def state_for(rule_name, discriminator, at: clock.call)
        raise UnknownRuleError, rule_name unless known_rule?(rule_name)

        @guard.synchronize { state_for_locked(rule_name, discriminator, at) }
      end

      # State of every registered rule for one discriminator.
      def snapshot(discriminator, at: clock.call)
        @guard.synchronize do
          @rules.keys.each_with_object({}) do |rule_name, memo|
            memo[rule_name] = state_for_locked(rule_name, discriminator, at)
          end
        end
      end

      # The persisted grant backing an active/expired override, if any.
      def grant_for(rule_name, discriminator)
        @guard.synchronize { latest([rule_name, discriminator]) }
      end

      private

      def latest(key)
        @records[key].last
      end

      def state_for_locked(rule_name, discriminator, at)
        grant = latest([rule_name, discriminator])
        if grant.nil?
          :enforced
        elsif grant.expires_at > at
          :temporarily_disabled
        else
          :expired
        end
      end

      def validate!(approval)
        raise InvalidApprovalError, "approval is required" if approval.nil?
        unless known_rule?(approval.rule_name)
          raise UnknownRuleError, approval.rule_name
        end
        if approval.ttl_seconds.nil? || approval.ttl_seconds <= 0
          raise InvalidApprovalError, "ttl_seconds must be positive"
        end
      end
    end
  end
end
