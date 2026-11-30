# frozen_string_literal: true

module OAuth2
  module Strategy
    # The Client Credentials Strategy
    #
    # Machine-to-machine calls choose their authentication scheme at each call
    # from the client policy, so a migration or rollback is effective for the
    # next exchange. A rejected call is returned as-is; credentials are never
    # re-sent using a different scheme.
    #
    # @see http://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-15#section-4.4
    class ClientCredentials < Base
      # Not used for this strategy
      #
      # @raise [NotImplementedError]
      def authorize_url
        raise(NotImplementedError, "The authorization endpoint is not used in this strategy")
      end

      # Retrieve an access token given the specified client.
      #
      # @param [Hash] params additional params
      # @param [Hash] opts options
      # @param [Symbol, String, nil] auth_scheme explicit scheme for this exchange only
      # @param [String, Symbol, nil] auth_app explicit application scope for this exchange only
      def get_token(params = {}, opts = {}, auth_scheme: nil, auth_app: nil, **options)
        params = params.merge(options).merge("grant_type" => "client_credentials")
        request_opts = {grant_type: "client_credentials"}
        request_opts[:auth_scheme] = auth_scheme if auth_scheme
        request_opts[:auth_app] = auth_app if auth_app
        @client.get_token(params, opts, nil, request_opts)
      end
    end
  end
end
