# frozen_string_literal: true
require "cgi"
require "secure_headers/utils/cookies_config"


module SecureHeaders
  class CookiesConfigError < StandardError; end
  class Cookie

    def self.validate_config!(config)
      CookiesConfig.new(config).validate!
    end

    attr_reader :raw_cookie, :config

    COOKIE_DEFAULTS = {
      httponly: true,
      secure: true,
      samesite: { lax: true },
    }.freeze

    def initialize(cookie, config)
      @raw_cookie = cookie
      unless config == OPT_OUT
        config ||= {}
        config = COOKIE_DEFAULTS.merge(config)
      end
      @config = config
      @attributes = {
        httponly: nil,
        samesite: nil,
        secure: nil,
      }

      parse(cookie)
    end

    def to_s
      @raw_cookie.dup.tap do |c|
        c << "; secure" if secure?
        c << "; HttpOnly" if httponly?
        c << "; #{samesite_cookie}" if samesite?
      end
    end

    # Public: the cookie's name, without its value.
    #
    # Returns a String, or nil when the cookie string has no name.
    def name
      cookie_name, _value = raw_cookie.to_s.split("=", 2)
      cookie_name && !cookie_name.empty? ? CGI.unescape(cookie_name) : nil
    end

    # Public: the protection attributes the cookie already carries, as sent by
    # the application and before SecureHeaders changes anything. Only the
    # Secure, HttpOnly and SameSite attributes are reported, and attribute
    # values are never included.
    #
    # Returns a Hash of attribute name => true or String value, e.g.
    #   {"secure" => true, "samesite" => "None"}
    def existing_protection_attributes
      @attributes.each_with_object({}) do |(attribute, value), attributes|
        next if value.nil?

        attributes[attribute.to_s] = attribute == :samesite ? samesite_value_from(value) : true
      end
    end

    # Public: the protection attributes SecureHeaders is configured to apply to
    # this cookie, whether or not the raw cookie already carries them.
    #
    # Returns a Hash of attribute name => String value to append, e.g.
    #   {"secure" => "", "samesite" => "Lax"}
    def configured_attributes
      attributes = {}
      attributes["secure"] = "" if flag_cookie?(:secure)
      attributes["httponly"] = "" if flag_cookie?(:httponly)
      attributes["samesite"] = samesite_cookie.sub("SameSite=", "") if flag_samesite?
      attributes
    end

    # Public: the protection attributes SecureHeaders will actually append to
    # the raw cookie. Attributes already present on the raw cookie are not
    # repeated, so this is the set of real changes.
    #
    # Returns a Hash of attribute name => String value appended.
    def applied_attributes
      configured_attributes.reject { |attribute, _value| existing_protection_attributes.key?(attribute) }
    end

    # Public: configured protection attributes that the raw cookie already
    # carries. SecureHeaders leaves these alone, which lets callers tell an
    # attribute the gem added apart from one the app already set.
    #
    # Returns a Hash of attribute name => true.
    def preexisting_attributes
      configured_attributes.each_key.each_with_object({}) do |attribute, preexisting|
        preexisting[attribute] = true if existing_protection_attributes.key?(attribute)
      end
    end

    def secure?
      flag_cookie?(:secure) && !already_flagged?(:secure)
    end

    def httponly?
      flag_cookie?(:httponly) && !already_flagged?(:httponly)
    end

    def samesite?
      flag_samesite? && !already_flagged?(:samesite)
    end

    private

    def samesite_value_from(raw_value)
      case raw_value.to_s.downcase
      when "lax" then "Lax"
      when "strict" then "Strict"
      when "none" then "None"
      else
        # An unrecognized SameSite value is still recorded, but its content is
        # not echoed verbatim because it comes from application output.
        "other"
      end
    end

    def parsed_cookie
      @parsed_cookie ||= CGI::Cookie.parse(raw_cookie)
    end

    def already_flagged?(attribute)
      @attributes[attribute]
    end

    def flag_cookie?(attribute)
      return false if config == OPT_OUT
      case config[attribute]
      when TrueClass
        true
      when Hash
        conditionally_flag?(config[attribute])
      else
        false
      end
    end

    def conditionally_flag?(configuration)
      if (Array(configuration[:only]).any? && (Array(configuration[:only]) & parsed_cookie.keys).any?)
        true
      elsif (Array(configuration[:except]).any? && (Array(configuration[:except]) & parsed_cookie.keys).none?)
        true
      else
        false
      end
    end

    def samesite_cookie
      if flag_samesite_lax?
        "SameSite=Lax"
      elsif flag_samesite_strict?
        "SameSite=Strict"
      elsif flag_samesite_none?
        "SameSite=None"
      end
    end

    def flag_samesite?
      return false if config == OPT_OUT || config[:samesite] == OPT_OUT
      flag_samesite_lax? || flag_samesite_strict? || flag_samesite_none?
    end

    def flag_samesite_lax?
      flag_samesite_enforcement?(:lax)
    end

    def flag_samesite_strict?
      flag_samesite_enforcement?(:strict)
    end

    def flag_samesite_none?
      flag_samesite_enforcement?(:none)
    end

    def flag_samesite_enforcement?(mode)
      return unless config[:samesite]

      if config[:samesite].is_a?(TrueClass) && mode == :lax
        return true
      end

      case config[:samesite][mode]
      when Hash
        conditionally_flag?(config[:samesite][mode])
      when TrueClass
        true
      else
        false
      end
    end

    def parse(cookie)
      return unless cookie

      cookie.split(/[;,]\s?/).each do |pairs|
        name, values = pairs.split("=", 2)
        name = CGI.unescape(name)

        attribute = name.downcase.to_sym
        if @attributes.has_key?(attribute)
          @attributes[attribute] = values || true
        end
      end
    end
  end
end
