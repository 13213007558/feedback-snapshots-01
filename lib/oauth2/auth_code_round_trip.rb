# frozen_string_literal: true

module OAuth2
  # A snapshot of the authentication decision made when an authorization-code
  # flow began.
  #
  # The authorization server approves the client during the authorization
  # request. That approval must survive configuration changes while the user is
  # away: if an application is migrated from +:request_body+ to +:basic_auth+
  # and a callback started before the migration arrives afterwards, the token
  # exchange must still use the scheme that was in effect when the round trip
  # started.
  #
  # Persist {#to_h} (for example in the session that carries +state+) and
  # rebuild it with {.from_h} before the callback exchange. The snapshot is
  # deliberately independent of the client's current policy.
  #
  # @example Start a round trip
  #   trip = client.auth_code.start(redirect_uri: callback_url)
  #   redirect_to trip.authorize_url
  #   session[:oauth_round_trip] = trip.to_h
  #
  # @example Exchange after a later deployment
  #   trip = OAuth2::AuthCodeRoundTrip.from_h(session[:oauth_round_trip])
  #   trip.get_token(client, params[:code])
  #
  # @see OAuth2::Strategy::AuthCode#start
  class AuthCodeRoundTrip
    # @return [String] the authorization URL to send the user to
    # @return [String] the +state+ value that identifies this round trip
    # @return [Symbol, String] the authentication scheme approved at start
    # @return [String, nil] the application scope used at start
    # @return [String, nil] the redirect URI sent at authorization time
    attr_reader :authorize_url, :state, :auth_scheme, :auth_app, :redirect_uri

    # @param [String] authorize_url authorization endpoint URL
    # @param [String] state OAuth +state+ value
    # @param [Symbol, String] auth_scheme scheme chosen at start
    # @param [String, nil] auth_app application scope
    # @param [String, nil] redirect_uri redirect URI used at authorization time
    def initialize(authorize_url:, state:, auth_scheme:, auth_app: nil, redirect_uri: nil)
      @authorize_url = authorize_url
      @state = state
      @auth_scheme = auth_scheme
      @auth_app = auth_app
      @redirect_uri = redirect_uri
    end

    # Rebuild a round trip from a persisted snapshot.
    #
    # Both string and symbol keys are accepted so the snapshot can come from a
    # session store or JSON payload.
    #
    # @param [Hash] attributes persisted attributes
    # @return [AuthCodeRoundTrip]
    # @raise [KeyError] if a required attribute is missing
    def self.from_h(attributes)
      attributes = attributes.to_h
      fetch = lambda do |key|
        if attributes.key?(key)
          attributes[key]
        elsif attributes.key?(key.to_s)
          attributes[key.to_s]
        else
          raise KeyError, "missing key: #{key}"
        end
      end
      new(
        authorize_url: fetch.call(:authorize_url),
        state: fetch.call(:state),
        auth_scheme: fetch.call(:auth_scheme).to_sym,
        auth_app: fetch.call(:auth_app),
        redirect_uri: fetch.call(:redirect_uri)
      )
    end

    # @return [Hash] a persistable snapshot
    def to_h
      {
        authorize_url: authorize_url,
        state: state,
        auth_scheme: auth_scheme,
        auth_app: auth_app,
        redirect_uri: redirect_uri,
      }
    end

    # The per-request overrides that pin this round trip's scheme.
    #
    # @return [Hash]
    def request_opts
      opts = {auth_scheme: auth_scheme}
      opts[:auth_app] = auth_app unless auth_app.nil?
      opts
    end

    # Exchange the authorization code using this round trip's scheme,
    # regardless of the client's current configuration.
    #
    # @param [OAuth2::Client] client the client to use
    # @param [String] code authorization code received on the callback
    # @param [Hash] params additional token endpoint params
    # @param [Hash] opts access token options
    # @return [OAuth2::AccessToken]
    def get_token(client, code, params = {}, opts = {})
      client.auth_code.get_token(code, params, opts, round_trip: self)
    end
  end
end
