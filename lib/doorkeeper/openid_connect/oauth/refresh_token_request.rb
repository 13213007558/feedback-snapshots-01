# frozen_string_literal: true

module Doorkeeper
  module OpenidConnect
    module OAuth
      # Carries the authentication event across a refresh_token renewal.
      #
      # Doorkeeper's `RefreshTokenRequest#create_access_token` seeds the new
      # token's attributes from `custom_token_attributes_with_data` and hands
      # them to `access_token_model.create_for`. Merging the captured values
      # into that hash is the smallest seam that lands them on the new row,
      # without re-reading any session: a refresh is not a user interaction,
      # so it must not move the authentication clock (OIDC Core 1.0 §2).
      module RefreshTokenRequest
        private

        def custom_token_attributes_with_data
          super.merge(
            Doorkeeper::OpenidConnect::AuthTime.token_attributes_from_refresh(refresh_token),
          )
        end
      end
    end
  end

  OAuth::RefreshTokenRequest.prepend OpenidConnect::OAuth::RefreshTokenRequest
end
