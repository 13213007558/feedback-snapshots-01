# frozen_string_literal: true

module Doorkeeper
  module OAuth
    class IdTokenRequest
      attr_accessor :pre_auth, :auth, :resource_owner

      def initialize(pre_auth, resource_owner)
        @pre_auth       = pre_auth
        @resource_owner = resource_owner
      end

      def authorize
        @auth = Authorization::Token.new(pre_auth, resource_owner)
        @auth.issue_token!
        response
      end

      def deny
        pre_auth.error = :access_denied
        pre_auth.error_response
      end

      private

      def response
        # The implicit response authenticates on this very request, so the
        # authentication time captured from the session belongs on the access
        # token the ID Token is built from (OIDC Core §2).
        Doorkeeper::OpenidConnect::AuthTime.record_token_from_pre_auth!(auth.token, pre_auth)

        id_token = Doorkeeper::OpenidConnect.configuration.id_token_model
                                            .new(auth.token, pre_auth.nonce)

        IdTokenResponse.new(pre_auth, auth, id_token)
      end
    end
  end
end
