# frozen_string_literal: true

module Doorkeeper
  module OpenidConnect
    module Claims
      # Describes why a claim generator is being invoked. The same configured
      # claim can be dispatched to an ID Token and to a UserInfo response, so
      # this tells the two calls apart — allowing a generator to decide where
      # its data may come from based on the actual release target, not just on
      # the granted scopes.
      #
      # The typical use case is contact information backed by a dedicated,
      # costly or sensitive data source: keep issuing the claims the ID Token
      # needs, but only call that source for an approved UserInfo request.
      #
      # The context is passed as an optional fourth argument to the generator.
      # Generators that do not ask for it keep receiving the original three
      # arguments.
      #
      # @example
      #   normal_claim :phone_number, scope: :phone,
      #                response: %i[id_token user_info] do |user, _scopes, _token, context|
      #     next user.phone_number unless context.user_info?
      #     ContactDirectory.lookup(user.id)
      #   end
      class Context
        # Where the claim is being released: `:id_token` while an ID Token is
        # signed, `:user_info` while the UserInfo endpoint renders.
        attr_reader :response

        # The access token that authorizes this release. It is also the third
        # generator argument; exposing it here keeps per-release information
        # on one object as more of it is added.
        attr_reader :access_token

        def initialize(response, access_token)
          @response = response.to_sym
          @access_token = access_token
          freeze
        end

        def id_token?
          response == :id_token
        end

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
