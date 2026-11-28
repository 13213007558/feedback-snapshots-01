# frozen_string_literal: true

module Doorkeeper
  module OpenidConnect
    class ClaimsBuilder
      # Sentinel distinct from any real resource owner (including `nil`) so a
      # caller that already resolved the owner can pass it in — even a nil one —
      # and skip the second `resource_owner_from_access_token` lookup.
      NO_RESOURCE_OWNER = Object.new
      private_constant :NO_RESOURCE_OWNER

      def self.generate(access_token, response, resource_owner = NO_RESOURCE_OWNER)
        if resource_owner.equal?(NO_RESOURCE_OWNER)
          resource_owner =
            Doorkeeper::OpenidConnect.configuration.resource_owner_from_access_token.call(access_token)
        end

        context = Claims::Context.new(response, access_token)

        Doorkeeper::OpenidConnect.configuration.claims.to_h.map do |name, claim|
          if claim_applies?(claim, access_token, response)
            [name, invoke_generator(claim.generator, resource_owner, access_token, context)]
          end
        end.compact.to_h
      end

      # Existing generators take `(resource_owner, scopes, access_token)` and
      # keep receiving exactly those three arguments. The release context is
      # appended as a fourth argument only when the block declares a fourth
      # positional parameter, so a bare `|*args|` block still observes three
      # arguments and upgrading never changes what an existing block sees.
      def self.invoke_generator(generator, resource_owner, access_token, context)
        args = [resource_owner, access_token.scopes, access_token]
        args << context if declares_fourth_argument?(generator)
        generator.call(*args)
      end
      private_class_method :invoke_generator

      # A block declares a fourth argument when its parameter list contains a
      # required or optional positional parameter in that position before any
      # rest parameter. A rest parameter alone (`|*args|`, `|a, b, *rest|`)
      # does not opt in: those blocks were written against the three-argument
      # contract and must keep seeing it.
      def self.declares_fourth_argument?(generator)
        position = 0

        generator.parameters.each do |type, _name|
          case type
          when :req, :opt
            return true if position == 3

            position += 1
          when :rest
            return false
          end
        end

        false
      end
      private_class_method :declares_fourth_argument?

      # A claim is included when the token carries one of its scopes and it is
      # configured for this response type (:id_token / :user_info).
      def self.claim_applies?(claim, access_token, response)
        claim.scopes.any? { |scope| access_token.scopes.exists?(scope) } &&
          claim.response.include?(response)
      end
      private_class_method :claim_applies?

      def initialize(&block)
        @claims = ClaimsHash.new
        instance_eval(&block)
      end

      def build
        @claims
      end

      def normal_claim(name, response: [:user_info], scope: nil, &block)
        claim =
          Claims::NormalClaim.new(
            name: name,
            response: response,
            scope: scope,
            generator: block,
          )
        @claims[claim.name] = claim
      end
      alias claim normal_claim
    end
  end
end
