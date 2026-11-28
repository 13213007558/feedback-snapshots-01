# frozen_string_literal: true

module Grape
  class Cookies
    extend Forwardable

    DELETED_COOKIES_ATTRS = {
      max_age: '0',
      value: '',
      expires: Time.at(0)
    }.freeze

    def_delegators :cookies, :[], :each

    def initialize(rack_cookies)
      @cookies = ActiveSupport::HashWithIndifferentAccess.new(rack_cookies)
      @intents = []
      @positions = {}
    end

    # Yields the cookies the response should carry, one per distinct cookie
    # (a name scoped by its path and domain), in the order the request first
    # wrote them.
    #
    # With +deleted_only:+, yields the cookies the request revoked, and only
    # those: a request that revokes an authorization and then grants another
    # under the same name still has to clear the old one when its post-check
    # fails, while the grant waits for a request that succeeds.
    def response_cookies(deleted_only: false)
      return if intents.empty?

      intents.each do |intent|
        if deleted_only
          yield intent.name, intent.revocation if intent.revoked?
        else
          yield intent.name, intent.value
        end
      end
    end

    def []=(name, value)
      write name.to_s, value, false
    end

    # Same attributes Rack::Utils uses to delete a cookie
    def delete(name, **opts)
      write name.to_s, opts.merge(DELETED_COOKIES_ATTRS), true
    end

    # Whether the request revoked anything, so a response that would not carry
    # cookies anyway does not pay for a header copy to find out.
    def revoked?
      intents.any?(&:revoked?)
    end

    private

    # One cookie's writes in this request. +value+ is the last one, which a
    # successful response carries; +revocation+ is the last deletion, which an
    # error response carries instead when there was one. A cookie is
    # identified by its name and the scope an attribute Hash gives it, so
    # writing it again in the same scope replaces the write rather than adding
    # a second Set-Cookie.
    Intent = Struct.new(:name, :value, :revocation) do
      def revoked?
        !revocation.nil?
      end
    end

    def write(name, value, deleted)
      cookies[name] = value
      signature = [name, attribute(value, :path), attribute(value, :domain)]
      index = @positions[signature]
      intent = index ? intents[index] : add_intent(signature)
      intent.name = name
      intent.value = value
      intent.revocation = value if deleted
    end

    def add_intent(signature)
      intent = Intent.new(nil, nil, nil)
      @positions[signature] = intents.length
      intents << intent
      intent
    end

    def attribute(value, key)
      return unless value.is_a?(Hash)

      value[key] || value[key.to_s]
    end

    attr_reader :cookies, :intents
  end
end
