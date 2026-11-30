# frozen_string_literal: true

module OAuth2
  # Holds the credential currently in use and stages refreshes behind
  # consumer confirmation.
  #
  # A background service calls #refresh to stage a new credential, lets the
  # consumer inspect or validate the staged result, and only then calls
  # #confirm! to switch. If the consumer never confirms, #reject! records
  # the outcome as unconfirmed and the current credential stays active.
  #
  # The plain OAuth2::AccessToken#refresh interface is unchanged; this
  # wrapper only adds the two-phase confirm/reject flow on top of it.
  #
  # @example
  #   refresher = OAuth2::TokenRefresher.new(access_token)
  #   pending = refresher.refresh
  #   refresher.current        # => still the old token
  #   refresher.confirm!       # => :replaced or :kept
  #   refresher.current        # => now the staged token
  class TokenRefresher
    # @return [OAuth2::AccessToken] the credential requests should use
    attr_reader :current
    # @return [OAuth2::PendingRefresh, nil] the most recent staged refresh
    attr_reader :pending

    # @param [OAuth2::AccessToken] access_token the credential currently in use
    def initialize(access_token, **options)
      @current = access_token
      @pending = nil
    end

    # @return [Symbol, nil] the outcome of the most recent staged refresh,
    #   one of OAuth2::PendingRefresh::STATUSES, or nil if never refreshed
    def status
      @pending&.status
    end

    # Stage a refresh without switching the current credential.
    #
    # @param [Hash] params additional params to pass to the refresh token request
    # @param [Hash] access_token_opts options passed to the AccessToken initialization
    #
    # @yield [opts] The block to modify the refresh token request options
    # @yieldparam [Hash] opts The options hash that can be modified
    #
    # @return [OAuth2::PendingRefresh] the staged result awaiting a decision
    #
    # @raise [RuntimeError] if a previous staged refresh is still undecided
    def refresh(params = {}, access_token_opts = {}, &block)
      raise("OAuth2::TokenRefresher has an undecided refresh; confirm! or reject! it first") if @pending&.pending?

      candidate = @current.refresh(params, access_token_opts, &block)
      @pending = PendingRefresh.new(previous: @current, candidate: candidate)
    end

    # Confirm the staged refresh and switch the current credential to it.
    #
    # @return [Symbol] OAuth2::PendingRefresh::REPLACED when the provider
    #   rotated the refresh token, OAuth2::PendingRefresh::KEPT otherwise
    #
    # @raise [RuntimeError] if there is no staged refresh awaiting a decision
    def confirm!
      pending = require_pending!
      @current = pending.confirm!
      pending.status
    end

    # Reject the staged refresh; the current credential stays active.
    #
    # @return [Symbol] OAuth2::PendingRefresh::UNCONFIRMED
    #
    # @raise [RuntimeError] if there is no staged refresh awaiting a decision
    def reject!
      pending = require_pending!
      pending.reject!
      pending.status
    end

  private

    def require_pending!
      raise("OAuth2::TokenRefresher has no pending refresh to decide") unless @pending

      @pending
    end
  end
end
