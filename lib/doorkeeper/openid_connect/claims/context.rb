# frozen_string_literal: true

module Doorkeeper
  module OpenidConnect
    module Claims
      # Describes why a claim generator is being invoked, so a block can make
      # data-sourcing decisions based on the actual release target instead of
      # only on the granted scopes. The same configured claim can be dispatched
      # to the ID Token and to UserInfo; the context tells the two calls apart.
      #
      # A typical use case is contact information backed by a dedicated, costly
      # or sensitive data source: keep issuing the claims the ID Token needs,
      # but only hit that source from an approved UserInfo request.
      #
      # @example
      #   normal_claim :phone_number, scope: :phone do |user, scopes, token, context|
      #     next user.phone_number unless context.user_info?
      #
      #     ContactDirectory.lookup(user.id)
      #   end
      class Context
        # The response the claim is being released into: `:id_token` while an
        # ID Token is signed, `:user_info` while the UserInfo endpoint renders.
        attr_reader :response

        # The access token that authorizes this release. Kept on the context
        # so future per-release information can be added without changing the
        # generator arity again; it is also already passed as the third block
        # argument for backward compatibility.
        attr_reader :access_token

        def initialize(response, access_token)
          @response = response.to_sym
          @access_token = access_token
          freeze
        end

        # True when the claim is being released in an ID Token.
        def id_token?
          response == :id_token
        end

        # True when the claim is being released through the UserInfo endpoint.
        def user_info?
          response == :user_info
        end

        def ==(other)
          other.is_a?(self.class) &&
            other.response == response &&
            other.access_token.equal?(access_token)
        end
        alias eql? ==

        def hash
          [self.class, response, access_token].hash
        end
      end
    end
  end
end
