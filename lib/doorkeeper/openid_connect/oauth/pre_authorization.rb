# frozen_string_literal: true

module Doorkeeper
  module OpenidConnect
    module OAuth
      module PreAuthorization
        attr_reader :nonce

        # The End-User authentication time this authorization request proves,
        # captured while the session is still available. `auth_time_captured`
        # records whether a source resolved at all — a captured `nil` means
        # "unknown" and must not be back-filled later from the resource
        # owner's latest sign-in. Both are set by the authorizations
        # controller; `nil`/`false` outside an OIDC request leaves the
        # historical callback path intact.
        attr_accessor :auth_time, :auth_time_captured

        def initialize(server, attrs = {}, resource_owner = nil)
          super
          @nonce = attrs[:nonce]
        end

        # NOTE: Auto get default response_mode of specified response_type if response_mode is not
        #   yet present. We can delete this method after Doorkeeper's minimize version support it.
        def response_on_fragment?
          return response_mode == "fragment" if response_mode.present?

          grant_flow = server.authorization_response_flows.detect do |flow|
            flow.matches_response_type?(response_type)
          end

          grant_flow&.default_response_mode == "fragment"
        end
      end
    end
  end

  OAuth::PreAuthorization.prepend OpenidConnect::OAuth::PreAuthorization
end
