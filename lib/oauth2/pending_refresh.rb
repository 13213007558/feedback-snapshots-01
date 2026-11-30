# frozen_string_literal: true

module OAuth2
  # A staged token refresh that the consumer has not confirmed yet.
  #
  # Background refresh flows talk to providers that either rotate the
  # refresh token (替换) or return only a new access token (沿用).
  # The credential switch must not happen until the consumer confirms
  # the staged result; a staged result that never gets confirmed stays
  # unconfirmed (没有通过确认) and the previous credential remains active.
  #
  # @example
  #   pending = refresher.refresh
  #   if consumer_approves?(pending.candidate)
  #     pending.confirm! # => :replaced or :kept
  #   else
  #     pending.reject!  # => :unconfirmed
  #   end
  class PendingRefresh
    # Staged; not yet confirmed or rejected
    PENDING = :pending
    # Confirmed; the provider did not rotate the refresh token (沿用)
    KEPT = :kept
    # Confirmed; the provider rotated the refresh token (替换)
    REPLACED = :replaced
    # Not confirmed; the previous credential stays active (没有通过确认)
    UNCONFIRMED = :unconfirmed

    STATUSES = [PENDING, KEPT, REPLACED, UNCONFIRMED].freeze

    # @return [OAuth2::AccessToken] the credential in use before the refresh
    attr_reader :previous
    # @return [OAuth2::AccessToken] the staged credential awaiting confirmation
    attr_reader :candidate
    # @return [Symbol] one of STATUSES
    attr_reader :status

    # @param [OAuth2::AccessToken] previous the credential in use before the refresh
    # @param [OAuth2::AccessToken] candidate the staged credential produced by the refresh
    def initialize(previous:, candidate:, **options)
      @previous = previous
      @candidate = candidate
      @status = PENDING
    end

    # Whether the staged result is still awaiting a decision
    #
    # @return [Boolean]
    def pending?
      @status == PENDING
    end

    # Whether the staged result was confirmed
    #
    # @return [Boolean]
    def confirmed?
      @status == KEPT || @status == REPLACED
    end

    # The outcome a confirmation would record, based on whether the
    # provider rotated the refresh token.
    #
    # @return [Symbol] REPLACED when the candidate carries a different
    #   refresh token than the previous credential, KEPT otherwise
    def rotation
      rotated = candidate.refresh_token && candidate.refresh_token != previous.refresh_token
      rotated ? REPLACED : KEPT
    end

    # Confirm the staged result.
    #
    # @return [OAuth2::AccessToken] the candidate, now the credential to use
    # @raise [RuntimeError] if a decision was already made
    def confirm!
      raise("OAuth2::PendingRefresh already decided: #{@status}") unless pending?

      @status = rotation
      candidate
    end

    # Reject the staged result; the previous credential stays active.
    #
    # @return [OAuth2::AccessToken] the previous credential
    # @raise [RuntimeError] if a decision was already made
    def reject!
      raise("OAuth2::PendingRefresh already decided: #{@status}") unless pending?

      @status = UNCONFIRMED
      previous
    end
  end
end
