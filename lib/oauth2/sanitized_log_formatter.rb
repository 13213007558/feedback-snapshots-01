# frozen_string_literal: true

require "faraday"

begin
  require "faraday/logging/formatter"
rescue LoadError
  # Faraday 0.x has no pluggable logging formatter; the text sanitizer remains
  # active through OAuth2::PublicationPolicy::SanitizedLogger.
end

module OAuth2
  # The else arm only runs on Faraday 0.x, which the coverage run does not load.
  if defined?(Faraday::Logging::Formatter) # Faraday >= 1.0 # simplecov:disable branch
    # Faraday logging formatter that publishes structured Hash and Array
    # request/response bodies through {OAuth2::PublicationPolicy} before Faraday
    # renders them.
    #
    # The policy is shared with {OAuth2::Error} summaries, so the debug record and
    # the error summary never disagree about which credential fields are public.
    # The text-level wrapper ({OAuth2::PublicationPolicy::SanitizedLogger}) remains
    # as a second layer for headers, query strings, and serialized bodies.
    #
    # The authorization `code` is published only outside an authorization_code
    # exchange, detected from the request URL query or the body itself, so
    # business error codes keep their meaning.
    #
    # Requires Faraday >= 1.0 (Faraday::Logging::Formatter). On Faraday 0.17 this
    # class is not defined and the caller falls back to text-level sanitization only.
    #
    # @api private
    class SanitizedLogFormatter < Faraday::Logging::Formatter
      # Faraday instantiates formatters itself with (logger:, options:). Redaction
      # rules come from {OAuth2::PublicationPolicy} and are read when a record is
      # published, so they always match the policy used by {OAuth2::Error} summaries.
      #
      # @param filtered_keys [Array<String>, nil] accepted for callers that still pass it;
      #   publication keys are configured on `OAuth2.config[:published_error_keys]`
      # @param label [String, nil] accepted for callers that still pass it; the label is
      #   configured on `OAuth2.config[:published_error_label]`
      # @param options [Hash] Faraday formatter options
      def initialize(filtered_keys: nil, label: nil, **options)
        super(**options)
        @code_context = false
      end

      # Log the request, detecting authorization_code context from the URL and body.
      #
      # @param env [Faraday::Env] request environment
      def request(env)
        with_code_context(env) do
          if @code_context && env.respond_to?(:url) && env.url && env.url.query.to_s.include?("code=")
            # Log a sanitized COPY of the env; the real request must keep its URL.
            sanitized_env = env.dup
            sanitized_env.url = sanitize_url_query(env.url)
            super(sanitized_env)
          else
            super
          end
        end
      end

      # Log the response, detecting authorization_code context from the URL and body.
      #
      # @param env [Faraday::Env] response environment
      def response(env)
        with_code_context(env) { super }
      end

      # Redact structured bodies before rendering; leave everything else to the parent.
      #
      # @param body [Object] request or response body
      # @return [String] rendered body for logging
      def dump_body(body)
        case body
        when Hash, Array
          super(PublicationPolicy.sanitize(body, contextual: @code_context))
        when String
          super(PublicationPolicy.scrub(body, contextual: @code_context))
        else
          super
        end
      end

    private

      # Redact the `code` query parameter of a URL, returning a new URI.
      def sanitize_url_query(url)
        sanitized = url.dup
        sanitized.query = PublicationPolicy.scrub(url.query.to_s, contextual: true)
        sanitized
      end

      def with_code_context(env)
        previous = @code_context
        @code_context = previous || authorization_code_request?(env)
        yield
      ensure
        @code_context = previous
      end

      def authorization_code_request?(env)
        url = env.respond_to?(:url) ? env.url : nil
        if url
          query_pairs = url.query.to_s.tr("+", " ").split("&")
          return true if query_pairs.any? { |pair| pair == "grant_type=authorization_code" }
        end

        body = env.respond_to?(:body) ? env.body : nil
        case body
        when String
          scrubbed = body.dup.scrub
          scrubbed.match?(/grant_type=authorization_code/) ||
            scrubbed.match?(/grant(?:\\u005f|_)type\\?"?\s*:\s*\\?"authorization_code/)
        else
          authorization_code_context?(body) || authorization_code_pairs_context?(body)
        end
      end

      def authorization_code_context?(node)
        node.is_a?(Hash) && node.any? { |key, value| key.to_s.downcase == "grant_type" && value.to_s == "authorization_code" }
      end

      def pair_array?(node)
        node.is_a?(Array) && !node.empty? && node.all? { |element| element.is_a?(Array) && element.length == 2 }
      end

      def authorization_code_pairs_context?(node)
        pair_array?(node) && node.any? { |pair| pair[0].to_s.downcase == "grant_type" && pair[1].to_s == "authorization_code" }
      end
    end
  end
end
