# frozen_string_literal: true

require "securerandom"

module OAuth2
  module Strategy
    # The Authorization Code Strategy
    #
    # OAuth 2.1 notes:
    # - PKCE is required for all OAuth clients using the authorization code flow (especially public clients).
    #   This library does not enforce PKCE generation/verification; implement PKCE in your application when required.
    # - Redirect URIs must be compared using exact string matching by the Authorization Server.
    #   This client forwards redirect_uri but does not perform server-side validation.
    #
    # The authentication scheme used for the token exchange is chosen when the
    # round trip starts. Use {#start} to capture that decision before the user
    # leaves for the authorization server; it stays in effect when the callback
    # arrives, even if the client policy has changed in the meantime.
    #
    # References:
    # - OAuth 2.1 draft: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13
    # - OAuth for native apps (RFC 8252) and PKCE (RFC 7636)
    #
    # @see http://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-15#section-4.1
    class AuthCode < Base
      # @return [Hash{String => Symbol, String}] schemes captured by state
      attr_reader :captured_auth_schemes

      # Start a strategy and its per-round-trip scheme captures.
      #
      # @param [OAuth2::Client] client
      def initialize(client)
        super
        @captured_auth_schemes = {}
        @pending_auth_schemes = []
        @capture_mutex = Mutex.new
      end

      # The required query parameters for the authorize URL
      #
      # @param [Hash] params additional query parameters
      def authorize_params(params = {})
        params.merge("response_type" => "code", "client_id" => @client.id)
      end

      # The authorization URL endpoint of the provider
      #
      # @param [Hash] params additional query parameters for the URL
      def authorize_url(params = {})
        assert_valid_params(params)
        merged = authorize_params.merge(params)
        capture_auth_scheme(merged)
        @client.authorize_url(merged)
      end

      # Begin an authorization-code round trip and snapshot the authentication
      # scheme approved at this point.
      #
      # @param [Hash] params additional authorization URL parameters, including
      #   an optional +state+; a random state is generated when omitted
      # @param [Symbol, String, nil] auth_scheme explicitly pin a scheme instead
      #   of resolving the client policy
      # @param [String, Symbol, nil] auth_app application scope for resolution
      # @param [String, nil] redirect_uri redirect URI, defaults to the client option
      # @return [OAuth2::AuthCodeRoundTrip]
      def start(params = {}, auth_scheme: nil, auth_app: nil, redirect_uri: nil, **options)
        params = params.merge(options)
        redirect_uri ||= params.delete(:redirect_uri) || params.delete("redirect_uri") || @client.options[:redirect_uri]
        state = params.delete(:state) || params.delete("state")
        state = state.nil? || state.to_s.empty? ? SecureRandom.hex(16) : state
        authorize_url = authorize_url(params.merge("state" => state))
        scheme = auth_scheme || @captured_auth_schemes[state.to_s] ||
          @client.auth_scheme_for(app: auth_app, grant_type: "authorization_code")
        @captured_auth_schemes[state.to_s] = scheme
        OAuth2::AuthCodeRoundTrip.new(
          authorize_url: authorize_url,
          state: state,
          auth_scheme: scheme,
          auth_app: auth_app || @client.options[:auth_app],
          redirect_uri: redirect_uri
        )
      end

      # Retrieve an access token given the specified validation code.
      #
      # @param [String] code The Authorization Code value
      # @param [Hash] params additional params
      # @param [Hash] opts access_token_opts, @see Client#get_token
      # @param [OAuth2::AuthCodeRoundTrip, nil] round_trip the snapshot returned by {#start}
      # @param [Symbol, String, nil] auth_scheme explicit override for this exchange
      # @param [String, Symbol, nil] auth_app explicit application scope for this exchange
      # @note that you must also provide a :redirect_uri with most OAuth 2.0 providers
      def get_token(code, params = {}, opts = {}, round_trip: nil, auth_scheme: nil, auth_app: nil, **options)
        params = {"grant_type" => "authorization_code", "code" => code}.merge(@client.redirection_params).merge(params).merge(options)
        params_dup = params.dup
        params.each_key do |key|
          params_dup[key.to_s] = params_dup.delete(key) if key.is_a?(Symbol)
        end

        request_opts = (round_trip ? round_trip.request_opts : {}).dup
        request_opts[:auth_scheme] = auth_scheme if auth_scheme
        request_opts[:auth_scheme] ||= captured_scheme_for(params_dup) unless round_trip
        request_opts[:auth_app] = auth_app if auth_app
        @client.get_token(params_dup, opts, nil, request_opts)
      end

    private

      # Remember the scheme in effect when an authorization round trip starts.
      #
      # @param [Hash] params authorization URL parameters
      # @return [Symbol, String] the captured scheme
      def capture_auth_scheme(params)
        scheme = @client.auth_scheme_for(
          app: params["auth_app"] || params[:auth_app],
          grant_type: "authorization_code"
        )
        state = params["state"] || params[:state]
        @capture_mutex.synchronize do
          if state
            @captured_auth_schemes[state.to_s] = scheme
          else
            @pending_auth_schemes << scheme
          end
        end
        scheme
      end

      # The scheme captured for a callback, keyed by its state when present.
      #
      # @param [Hash] params token endpoint parameters
      # @return [Symbol, String, nil]
      def captured_scheme_for(params)
        state = params["state"] || params[:state]
        take_captured_scheme(state, strict: !state.nil?)
      end

      # Take the scheme captured when a round trip started.
      #
      # Captures are keyed by +state+. A stateless callback consumes the oldest
      # pending authorization request. When +state+ is given but unknown, no
      # capture is taken unless +strict+ is false.
      #
      # @param [String, Symbol, nil] state OAuth state from the callback
      # @param [Boolean] strict whether an unknown state should leave pending captures alone
      # @return [Symbol, String, nil]
      #
      # @api private
      def take_captured_scheme(state = nil, strict: true)
        @capture_mutex.synchronize do
          if state && @captured_auth_schemes.key?(state.to_s)
            @captured_auth_schemes.delete(state.to_s)
          elsif state && strict
            nil
          elsif @pending_auth_schemes.any?
            @pending_auth_schemes.shift
          end
        end
      end

      def assert_valid_params(params)
        raise(ArgumentError, "client_secret is not allowed in authorize URL query params") if params.key?(:client_secret) || params.key?("client_secret")
      end
    end
  end
end
