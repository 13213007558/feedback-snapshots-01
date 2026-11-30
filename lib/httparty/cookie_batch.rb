# frozen_string_literal: true

module HTTParty
  # An explicit scope for a batch of requests that share temporary cookie
  # state. Cookies a server sets while the batch runs (for example on
  # redirects) are stored here instead of the class-level default_cookies,
  # and are discarded when the batch ends. Other jobs using the same
  # client class keep seeing only its configured default_cookies.
  class CookieBatch
    attr_reader :cookies

    def initialize
      @cookies = CookieHash.new
    end

    def add_cookies(data)
      @cookies.add_cookies(data)
    end

    def any?
      @cookies.any?
    end

    def to_cookie_string
      @cookies.to_cookie_string
    end
  end
end
