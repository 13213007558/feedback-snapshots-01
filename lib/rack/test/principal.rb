# frozen_string_literal: true

module Rack
  module Test
    # A Principal describes one identity that can be used by a test session.
    #
    # A principal carries both identity channels Rack applications commonly
    # use: request headers (for example an Authorization header) and cookies.
    # Switching principals applies the two channels together, so an
    # application cannot be reached with the headers of one principal and the
    # cookies of another.
    #
    # Principals are usually declared and switched through
    # Rack::Test::Methods#principal and Rack::Test::Methods#with_principal.
    class Principal
      # The name used to refer to the principal. nil and :anonymous are
      # equivalent and represent an unauthenticated principal.
      attr_reader :name

      # A hash of request header names to values for this principal.
      attr_reader :headers

      # An array of raw cookie strings for this principal.
      attr_reader :cookies

      def initialize(name = nil, headers: {}, cookies: nil)
        @name = normalize_name(name)
        @headers = normalize_headers(headers)
        @cookies = normalize_cookies(cookies)

        if anonymous? && (!@headers.empty? || !@cookies.empty?)
          raise ArgumentError, 'an anonymous principal cannot have headers or cookies'
        end
      end

      # Whether this principal represents an unauthenticated request.
      def anonymous?
        @name.nil?
      end

      # Return a copy of this principal with additional headers merged over
      # its declared headers and optionally different cookies. Used for
      # material that should apply to a single selection of the principal.
      def with(headers: {}, cookies: nil)
        extra_headers = {}
        (headers || {}).each do |name, value|
          extra_headers[name.to_s] = value unless value.nil?
        end
        return self if extra_headers.empty? && cookies.nil?

        self.class.new(
          name,
          headers: @headers.merge(extra_headers),
          cookies: cookies.nil? ? @cookies : cookies
        )
      end

      # Compare principals by their identity material, not object identity.
      # This lets a principal declared again with the same headers and cookies
      # reuse a session without discarding cookies issued by the application.
      def ==(other)
        other.is_a?(Principal) &&
          name == other.name &&
          headers == other.headers &&
          cookies == other.cookies
      end
      alias eql? ==

      def hash
        [name, headers, cookies].hash
      end

      private

      def normalize_name(name)
        if name.nil? || name == false || name.to_s == 'anonymous'
          nil
        else
          name.to_sym
        end
      end

      def normalize_headers(headers)
        normalized = {}
        (headers || {}).each do |name, value|
          next if value.nil?
          normalized[name.to_s] = value
        end
        normalized
      end

      def normalize_cookies(cookies)
        case cookies
        when nil
          []
        when Hash
          cookies.map do |name, value|
            "#{name}=#{Rack::Utils.escape(value.to_s)}"
          end
        when Array
          cookies.map(&:to_s)
        else
          [cookies.to_s]
        end
      end
    end
  end
end
