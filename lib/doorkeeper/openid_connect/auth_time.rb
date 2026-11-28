# frozen_string_literal: true

module Doorkeeper
  module OpenidConnect
    # Carries the authentication event from the authorization interaction
    # through code exchange and refresh_token renewals.
    #
    # OIDC Core 1.0 §2 defines `auth_time` as the time the End-User
    # *authenticated*. Re-issuing an ID Token gets a fresh `iat`, but it must
    # keep asserting that original event: a refresh is not a user
    # interaction, so it must not move the authentication clock forward.
    #
    # The time is therefore resolved once, while the session is available (an
    # authorization request), stored on the grant, copied to the access token
    # that the code is exchanged for, and copied again by every renewal. The
    # ID Token reads the stored value instead of asking a callback that, at the
    # token endpoint, sees only the resource owner's *latest* sign-in —
    # possibly a login on another device.
    #
    # `auth_time_captured` separates two states that both leave `auth_time`
    # blank:
    #
    # * `true` — the issuing flow recorded the authentication event, and
    #   `auth_time` holds its epoch seconds or `nil` ("unknown").
    # * `false` — the row predates this feature. The configured callbacks are
    #   still consulted, so existing installations keep their behavior; the
    #   first renewal then records an explicit unknown instead of inventing a
    #   time.
    #
    # The columns are optional at runtime: an installation that upgraded the
    # gem without running the migration keeps working through the callbacks,
    # and these helpers become no-ops.
    module AuthTime
      module_function

      def column?(model, name)
        model.respond_to?(:column_names) && model.column_names.include?(name.to_s)
      end

      # Whether the access token table carries the value and the marker.
      def token_columns?(model = Doorkeeper.config.access_token_model)
        column?(model, :auth_time) && column?(model, :auth_time_captured)
      end

      def grant_columns?(model = Doorkeeper.config.access_grant_model)
        column?(model, :auth_time) && column?(model, :auth_time_captured)
      end

      # Whether the gem should record the authentication event at all: the
      # columns must exist and no `auth_time_from_access_token` callback may
      # own the claim.
      def capture_columns?
        capture_enabled? && token_columns?
      end

      # Whether this installation left `auth_time` to the gem's capture. A
      # configured `auth_time_from_access_token` callback owns the claim, so
      # capture stays out of its way.
      def capture_enabled?
        Doorkeeper::OpenidConnect.configuration.auth_time_from_access_token.nil?
      rescue Errors::MissingConfiguration
        false
      end

      # The stored epoch seconds, or nil when absent/unknown.
      def read(record)
        return unless column?(record.class, :auth_time)

        value = record.auth_time
        value.nil? ? nil : value.to_i
      rescue ActiveModel::MissingAttributeError
        nil
      end

      # Whether the credential was minted by a flow that recorded the
      # authentication event (possibly as "unknown").
      def captured?(record)
        return false unless column?(record.class, :auth_time_captured)

        !!record.auth_time_captured
      rescue ActiveModel::MissingAttributeError
        false
      end

      # Attributes for an authorization grant: `pre_auth` already resolved the
      # value from the session on the authorization request.
      def grant_attributes(pre_auth)
        return {} unless pre_auth.respond_to?(:auth_time_captured)
        return {} unless pre_auth.auth_time_captured
        return {} unless grant_columns?

        { auth_time: pre_auth.auth_time&.to_i, auth_time_captured: true }
      end

      # Attributes for the access token issued when a code is exchanged. A
      # grant created outside this gem's authorization flow carries no
      # capture, and is left on the legacy callback path.
      def token_attributes_from_grant(grant)
        return {} unless grant_columns?(grant.class)
        return {} unless captured?(grant)
        return {} unless token_columns?

        { auth_time: read(grant), auth_time_captured: true }
      end

      # Attributes for an access token issued by the implicit flow, whose
      # authentication happened on the same request as the authorization.
      def token_attributes_from_pre_auth(pre_auth)
        return {} unless pre_auth.respond_to?(:auth_time_captured)
        return {} unless pre_auth.auth_time_captured
        return {} unless token_columns?

        { auth_time: pre_auth.auth_time&.to_i, auth_time_captured: true }
      end

      # Attributes for a renewal. A source without the marker is a credential
      # from before this feature: its original authentication time is
      # unrecoverable, so the renewal records an explicit unknown instead of
      # substituting a time the end user never authenticated at.
      def token_attributes_from_refresh(source)
        return {} unless capture_columns?

        {
          auth_time: captured?(source) ? read(source) : nil,
          auth_time_captured: true,
        }
      end

      # Attributes for a flow that authenticates the resource owner as part of
      # the token request itself (the password grant). That is a real
      # interaction, so the current moment is the authentication time.
      def token_attributes_for_fresh_authentication(at: Time.zone.now)
        return {} unless capture_columns?

        { auth_time: at.to_i, auth_time_captured: true }
      end

      # Writes the captured values onto an already-persisted record. An
      # existing capture is left untouched so a reused token keeps proving the
      # event that actually authorized it.
      def record!(record, attributes)
        return if attributes.empty?
        return if captured?(record)

        record.update_columns(attributes)
      end

      # Records an authorization grant's captured authentication time.
      def record_grant!(grant, pre_auth)
        record!(grant, grant_attributes(pre_auth))
      end

      # Records the access token's captured authentication time from the
      # grant it was exchanged for.
      def record_token_from_grant!(token, grant)
        record!(token, token_attributes_from_grant(grant))
      end

      # Records the access token's captured authentication time from the
      # pre-authorization that issued it directly (implicit flow).
      def record_token_from_pre_auth!(token, pre_auth)
        record!(token, token_attributes_from_pre_auth(pre_auth))
      end
    end
  end
end
