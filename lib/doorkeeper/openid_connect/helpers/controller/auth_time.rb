# frozen_string_literal: true

module Doorkeeper
  module OpenidConnect
    module Helpers
      module Controller
        # Captures the End-User authentication time on an OIDC authorization
        # request, while the session that proves it is still available.
        #
        # The value then travels with the authorization code's grant and every
        # token derived from it, so re-issuing the ID Token on a later request
        # — a code exchange or a refresh — keeps asserting the original
        # authentication instead of the moment the new token was minted
        # (OIDC Core 1.0 §2).
        module AuthTime
          private

          def capture_oidc_auth_time!(owner)
            return unless owner
            return unless capture_oidc_auth_time_request?

            value = resolve_capture_oidc_auth_time(owner)

            pre_auth.auth_time_captured = true
            pre_auth.auth_time = normalize_oidc_auth_time_value(value)
          end

          # Runs for both authorize steps: `new` starts the flow, and `create`
          # confirms consent in a separate request that carries the same
          # session but builds a fresh pre-authorization.
          def capture_oidc_auth_time_request?
            return false unless oidc_authorization_controller?
            return false unless pre_auth.valid?
            return false unless pre_auth.scopes.include?("openid")

            Doorkeeper::OpenidConnect::AuthTime.capture_columns?
          end

          def oidc_authorization_controller?
            controller_path == Doorkeeper::Rails::Routes.mapping[:authorizations][:controllers] &&
              %w[new create].include?(action_name)
          end

          # Resolve the authentication time from the same source `max_age`
          # uses, preferring the per-session callback. Unlike `max_age`
          # enforcement this is not a legacy fallback, so it must not emit the
          # deprecation warning on ordinary authorization requests.
          def resolve_capture_oidc_auth_time(owner)
            config = Doorkeeper::OpenidConnect.configuration

            if config.auth_time_from_session
              instance_exec(session, request, &config.auth_time_from_session)
            else
              instance_exec(owner, &config.auth_time_from_resource_owner)
            end
          rescue Errors::InvalidConfiguration
            # No source is configured: leave the capture unset so the
            # historical behavior (claim omitted) is preserved.
            nil
          end
        end
      end
    end
  end
end
