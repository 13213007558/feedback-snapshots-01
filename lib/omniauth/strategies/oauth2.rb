require "oauth2"
require "omniauth"
require "securerandom"
require "socket"       # for SocketError
require "timeout"      # for Timeout::Error

module OmniAuth
  module Strategies
    # Authentication strategy for connecting with APIs constructed using
    # the [OAuth 2.0 Specification](http://tools.ietf.org/html/draft-ietf-oauth-v2-10).
    # You must generally register your application with the provider and
    # utilize an application id and secret in order to authenticate using
    # OAuth 2.0.
    class OAuth2
      include OmniAuth::Strategy

      def self.inherited(subclass)
        Strategy.included(subclass)
      end

      args %i[client_id client_secret]

      option :client_id, nil
      option :client_secret, nil
      option :client_options, {}
      option :authorize_params, {}
      option :authorize_options, %i[scope state]
      option :token_params, {}
      option :token_options, []
      option :auth_token_params, {}
      option :provider_ignores_state, false
      # Callables the callback phase tells a failure's terminal state,
      # such as ->(state) { Rails.logger.info(state) }.
      option :failure_observers, []
      option :pkce, false
      option :pkce_options, {
        :code_challenge => proc { |verifier|
          Base64.urlsafe_encode64(
            Digest::SHA2.digest(verifier),
            :padding => false,
          )
        },
        :code_challenge_method => "S256",
      }

      attr_accessor :access_token

      def client
        ::OAuth2::Client.new(options.client_id, options.client_secret, deep_symbolize(options.client_options))
      end

      credentials do
        hash = {"token" => access_token.token} #: Hash[String, String | Integer | bool | nil]
        hash["refresh_token"] = access_token.refresh_token if access_token.refresh_token
        hash["expires_at"] = access_token.expires_at if access_token.expires?
        hash["expires"] = access_token.expires?
        hash
      end

      def request_phase
        # The provider can't do anything with an authorize request that has no
        # client ID, so fail here, where the cause is clear.
        return fail!(:missing_client_id, Error.new("client_id is missing")) if client.id.to_s.empty?

        redirect client.auth_code.authorize_url({:redirect_uri => callback_url}.merge(authorize_params))
      end

      def authorize_params
        options.authorize_params[:state] = SecureRandom.hex(24)

        if OmniAuth.config.test_mode
          test_env = (@env ||= {}) #: Rack::env
          test_env["rack.session"] ||= {}
        end

        params = options.authorize_params
                        .merge(options_for("authorize"))
                        .merge(pkce_authorize_params)

        state = params.fetch(:state)
        # Reused in the token request, which must send the same redirect_uri.
        # oauth2 gives a client_options redirect_uri precedence in the
        # authorize URL, so it does here too.
        redirect_uri = client.options[:redirect_uri] || params[:redirect_uri] || callback_url
        # OmniAuth stores this with the sign-in's origin and params, so the
        # callback gets all of them for its state.
        remember_sign_in(state.to_s, sign_in_data(redirect_uri))

        params
      end

      # The state the provider sends back, which OmniAuth uses to find the
      # sign-in that remember_sign_in stored.
      def callback_sign_in_key
        request.params["state"]
      end

      def token_params
        options.token_params.merge(options_for("token")).merge(pkce_token_params)
      end

      def callback_phase
        error = request.params["error_reason"] || request.params["error"]
        if csrf_detected?
          fail_with_phase(:session_validation, :csrf_detected, CallbackError.new(:csrf_detected, "CSRF detected"))
        elsif error
          fail_with_phase(:user_termination, error, CallbackError.new(request.params["error"], request.params["error_description"], request.params["error_uri"], :error_reason => request.params["error_reason"]))
        else
          self.access_token = fetch_access_token
          begin
            super
          rescue ::OAuth2::Error, CallbackError, ::Timeout::Error, ::Errno::ETIMEDOUT, ::OAuth2::TimeoutError, ::OAuth2::ConnectionError, ::SocketError
            raise
          rescue StandardError => e
            # An error the application raises is its own, not the
            # identity's, and propagates as it always has.
            raise if env["omniauth.error.app"]

            fail_with_phase(:identity_construction, :identity_construction, e)
          end
        end
      rescue ::OAuth2::Error, CallbackError => e
        fail_with_phase(:token_exchange, :invalid_credentials, e)
      rescue ::Timeout::Error, ::Errno::ETIMEDOUT, ::OAuth2::TimeoutError, ::OAuth2::ConnectionError => e
        fail_with_phase(:token_exchange, :timeout, e)
      rescue ::SocketError => e
        fail_with_phase(:token_exchange, :failed_to_connect, e)
      end

    protected

      # The safe phases an authorization round trip can fail in: the
      # provider sent an error, such as the user denying access, the
      # callback's state matched no sign-in, the code's exchange for a
      # token failed, or the auth hash couldn't be built from the
      # provider's data.
      FAILURE_PHASES = %i[user_termination session_validation token_exchange identity_construction].freeze

      # Fails like OmniAuth's fail!, with the failure's safe phase and a
      # local correlation id in the env for the failure callback, then
      # tells the failure observers. Returns fail!'s response, so the
      # failure callback and its redirect are unchanged.
      def fail_with_phase(phase, message_key, exception)
        env["omniauth.failure.phase"] = phase
        env["omniauth.failure.correlation_id"] = failure_correlation_id
        response = fail!(message_key, exception)
        notify_failure_observers(phase)
        response
      end

      # A random id for each callback's failure, which correlates the
      # terminal state with the failure callback's env without exposing
      # the authorization response, the session, or the tokens.
      def failure_correlation_id
        @failure_correlation_id ||= SecureRandom.hex(12)
      end

      # Tells each failure observer the terminal state once: only its
      # safe phase, the strategy's name, and the correlation id, never
      # the request, the session, or the tokens. An observer's own error
      # changes neither the failure nor the other observers, and produces
      # no second terminal state.
      def notify_failure_observers(phase)
        return if @failure_observers_notified

        @failure_observers_notified = true
        terminal_state = {
          "correlation_id" => failure_correlation_id,
          "strategy" => name.to_s,
          "phase" => phase,
        }.freeze
        Array(options.failure_observers).each do |observer|
          begin
            observer.call(terminal_state)
          rescue StandardError => e
            log(:error, "Failure observer #{observer.class} raised #{e.class}")
          end
        end
      end

      # Whether no sign-in is stored for the callback's state, unless the
      # provider ignores state.
      def csrf_detected?
        return false if options.provider_ignores_state

        stored_sign_in.nil?
      end

      # What the callback needs from the request phase besides OmniAuth's
      # origin and params: the redirect URI, unless it's the callback URL
      # without a query string, and the PKCE verifier. The session may be a
      # 4 KB cookie, so it stores no more than that.
      def sign_in_data(redirect_uri)
        data = {} #: sign_in
        data["redirect_uri"] = redirect_uri unless redirect_uri.eql?(callback_url_without_query)
        data["pkce_verifier"] = @pkce_verifier if options.pkce
        data
      end

      # What the request phase stored for this callback's state, removed from
      # the session, or nil if no sign-in is stored for it. OmniAuth keeps
      # it, with the sign-in's "origin" and "params".
      def stored_sign_in
        remembered_sign_in
      end

      # The redirect URI the authorize request sent, which the token request
      # must send too.
      def stored_redirect_uri
        sign_in = stored_sign_in
        return callback_url unless sign_in

        sign_in.fetch("redirect_uri") { callback_url_without_query }
      end

      # The callback URL without the current request's query string, the
      # same in the request and callback phases.
      def callback_url_without_query
        full_host + callback_path
      end

      def pkce_authorize_params
        return {} unless options.pkce

        # A fresh verifier for every authorization request, as RFC 7636
        # requires: https://tools.ietf.org/html/rfc7636#section-4.1. Its 32
        # random bytes encode to 43 characters, the shortest it allows,
        # which keeps the session small.
        verifier = @pkce_verifier = SecureRandom.urlsafe_base64(32)

        # NOTE: see https://tools.ietf.org/html/rfc7636#appendix-A
        {
          :code_challenge => options.pkce_options.fetch(:code_challenge).call(verifier),
          :code_challenge_method => options.pkce_options.fetch(:code_challenge_method),
        }
      end

      def pkce_token_params
        return {} unless options.pkce

        verifier = stored_sign_in.to_h["pkce_verifier"]
        verifier ? {:code_verifier => verifier} : {}
      end

      # The access token from the callback's code, refreshed if it's already
      # expired.
      def fetch_access_token
        token = build_access_token || raise(CallbackError.new(:invalid_credentials, "No access token"))
        token.expired? ? token.refresh! : token
      end

      def build_access_token
        verifier = request.params["code"]
        client.auth_code.get_token(verifier, {:redirect_uri => stored_redirect_uri}.merge(token_params.to_hash(:symbolize_keys => true)), deep_symbolize(options.auth_token_params))
      end

      def deep_symbolize(options)
        hash = {} #: Hash[Symbol, untyped]
        options.each { |key, value| hash[key.to_sym] = value.is_a?(Hash) ? deep_symbolize(value) : value }
        hash
      end

      def options_for(option)
        hash = {} #: Hash[Symbol, untyped]
        options.public_send(:"#{option}_options").select { |key| options[key] }.each do |key|
          hash[key.to_sym] = if options.fetch(key).respond_to?(:call)
                               options.fetch(key).call(env)
                             else
                               options.fetch(key)
                             end
        end
        hash
      end

      # constant-time comparison algorithm to prevent timing attacks
      def secure_compare(string_a, string_b)
        Rack::Utils.secure_compare(string_a, string_b)
      end

      # An error that is indicated in the OAuth 2.0 callback, such as a
      # redirect_uri_mismatch, with the provider's error, error_description,
      # and error_uri params. Some providers, like Facebook, also send an
      # error_reason, such as user_denied.
      class CallbackError < StandardError
        attr_accessor :error, :error_description, :error_uri, :error_reason

        def initialize(error, error_description = nil, error_uri = nil, error_reason: nil)
          self.error = error
          self.error_description = error_description
          self.error_uri = error_uri
          self.error_reason = error_reason
        end

        def message
          [error, error_reason, error_description, error_uri].compact.join(" | ")
        end
      end
    end
  end
end

OmniAuth.config.add_camelization "oauth2", "OAuth2"
