# frozen_string_literal: true

module OAuth2
  # One redaction policy for values that leave the process as diagnostics.
  #
  # The gem emits two kinds of diagnostic that can carry the same credential:
  # the raised {OAuth2::Error} summary (often forwarded to external support)
  # and the OAUTH_DEBUG record ({OAuth2::SanitizedLogFormatter}). Both publish
  # through this policy so a key configured as public stays public in both,
  # and a credential stays masked in request bodies, response bodies, nested
  # extension attributes, and ordinary Ruby `#inspect` text.
  #
  # Nothing here mutates the objects that normal requests and business reads
  # use. {.sanitize} and {.scrub} always return copies, and the error body is
  # still reachable through {OAuth2::Error#body} exactly as received.
  #
  # Configuration is read at publication time from `OAuth2.config[:published_error_keys]`
  # (falling back to `filtered_debug_keys`) and `OAuth2.config[:published_error_label]`
  # (falling back to `filtered_label`), so a policy change applies to the next
  # summary or debug record.
  class PublicationPolicy
    # Default replacement label for values that are not published.
    DEFAULT_LABEL = "[FILTERED]"

    # Keys published only for an authorization_code exchange.
    CONTEXTUAL_KEYS = %w[code].freeze

    # Headers whose values never appear in a published diagnostic.
    HEADER_KEYS = %w[authorization proxy-authorization].freeze

    # Hash rocket with a symbol key and a quoted value: `:key => "value"`.
    SYMBOL_ROCKET_PAIR = /(?<prefix>:(?<symbol_key>[A-Za-z_][A-Za-z0-9_\-]*?)\s*=>\s*)(?<quote>["'])(?<value>[^"']*)\k<quote>/
    # JSON keys and inspect string keys: `"key": "value"` or `"key" => "value"`.
    QUOTED_PAIR = /(?<prefix>"(?<json_key>[^"]*)"\s*(?::|=>)\s*)(?<quote>["'])(?<value>[^"']*)\k<quote>/
    # Keyword-style inspect keys: `key: "value"`.
    KEYWORD_PAIR = /(?<prefix>\b(?<keyword_key>[A-Za-z_][A-Za-z0-9_\-]*?):\s*)(?<quote>["'])(?<value>[^"']*)\k<quote>/
    # Form, query, and bare pairs: `key=value`, `key="value"`, or `key='value'`.
    # The `(?!>)` keeps hash-rocket pairs (`:key=>"value"`) for the symbol pass.
    FORM_PAIR = /(?<prefix>(?<form_key>[A-Za-z_][A-Za-z0-9_\-]*?)=(?!>)(?<quote>["'])?)(?<value>[^&\s<>"'#{}]*)/
    # Authorization header lines.
    AUTHORIZATION_PAIR = /(?<prefix>\bauthorization\s*:\s*)(?:"[^"]*"|[^\r\n]+)/i

    # Logger wrapper for the OAUTH_DEBUG channel.
    #
    # Faraday renders bodies through {SanitizedLogFormatter}; this wrapper also
    # scrubs the already-formatted string records (headers, query strings, and
    # serialized bodies) so both layers apply the same policy.
    #
    # It delegates to the wrapped logger for levels, formatter, and level
    # accessors, which keeps a caller-supplied logger in full control.
    class SanitizedLogger < AUTH_SANITIZER::SanitizedLogger
      # @param logger [#add, #debug, #info, :warn, :error, :fatal] underlying logger
      # @param options [Hash] forwarded for forward compatibility
      def initialize(logger, **options)
        @publication_logger = logger
        super(logger)
      end

      # Add a log entry, scrubbing any string messages first.
      #
      # @param severity [Integer, Symbol, String, nil] logger severity
      # @param message [Object, nil] optional log message
      # @param progname [Object, nil] optional program name
      # @yieldreturn [Object] deferred log message
      # @return [Object] the underlying logger result
      def add(severity, message = nil, progname = nil, &block)
        if block
          @publication_logger.add(severity, clean(message), clean(progname)) { clean(block.call) }
        else
          @publication_logger.add(severity, clean(message), clean(progname))
        end
      end

      # Append a message after scrubbing it.
      #
      # @param message [String] message to append
      # @return [Object] the underlying logger result
      def <<(message)
        @publication_logger << clean(message)
      end

      # Log a debug message after scrubbing it.
      #
      # @param progname [Object, nil] optional program name
      # @yieldreturn [Object] deferred log message
      # @return [Object] the underlying logger result
      def debug(progname = nil, &block)
        log_message(:debug, progname, &block)
      end

      # Log an info message after scrubbing it.
      #
      # @param progname [Object, nil] optional program name
      # @yieldreturn [Object] deferred log message
      # @return [Object] the underlying logger result
      def info(progname = nil, &block)
        log_message(:info, progname, &block)
      end

      # Log a warning message after scrubbing it.
      #
      # @param progname [Object, nil] optional program name
      # @yieldreturn [Object] deferred log message
      # @return [Object] the underlying logger result
      def warn(progname = nil, &block)
        log_message(:warn, progname, &block)
      end

      # Log an error message after scrubbing it.
      #
      # @param progname [Object, nil] optional program name
      # @yieldreturn [Object] deferred log message
      # @return [Object] the underlying logger result
      def error(progname = nil, &block)
        log_message(:error, progname, &block)
      end

      # Log a fatal message after scrubbing it.
      #
      # @param progname [Object, nil] optional program name
      # @yieldreturn [Object] deferred log message
      # @return [Object] the underlying logger result
      def fatal(progname = nil, &block)
        log_message(:fatal, progname, &block)
      end

      # Log an unknown-severity message after scrubbing it.
      #
      # @param progname [Object, nil] optional program name
      # @yieldreturn [Object] deferred log message
      # @return [Object] the underlying logger result
      def unknown(progname = nil, &block)
        log_message(:unknown, progname, &block)
      end

    private

      def log_message(level, progname, &block)
        if block
          @publication_logger.public_send(level, clean(progname)) { clean(block.call) }
        else
          @publication_logger.public_send(level, clean(progname))
        end
      end

      def clean(value)
        value.is_a?(String) ? PublicationPolicy.scrub(value) : value
      end
    end

    # @return [#call, nil] reader returning the live OAuth2 configuration
    class << self
      # Install the configuration reader.
      #
      # @param reader [#call] callable returning a Hash-like configuration object
      # @return [#call] the installed reader
      attr_writer :configure_reader

      # The key names that may be published.
      #
      # @return [Array<String>] configured key names
      def published_keys
        config = read_config
        keys = config && config[:published_error_keys]
        keys = config && config[:filtered_debug_keys] if keys.nil?
        Array(keys).map { |key| key.to_s.downcase }
      end

      # The replacement label used for values that are not published.
      #
      # @return [String] configured label
      def label
        config = read_config
        (config && config[:published_error_label]) || AUTH_SANITIZER.filtered_label || DEFAULT_LABEL
      end

      # Return a sanitized copy of structured data, form-encoded text, or JSON text.
      #
      # Hash keys are matched against the published key list; nested hashes and
      # arrays are walked; strings are scrubbed in their serialized forms. Ruby
      # `#inspect` text is handled by {.scrub}.
      #
      # @param value [Object] value to sanitize
      # @param contextual [Boolean] whether the value belongs to an authorization_code exchange
      # @return [Object] sanitized copy
      def sanitize(value, contextual: false, seen: {})
        case value
        when Hash
          sanitize_hash(value, contextual: contextual, seen: seen)
        when Array
          sanitize_array(value, contextual: contextual, seen: seen)
        when String
          scrub(value, contextual: contextual)
        else
          value
        end
      end

      # Scrub a string that may contain form, JSON, or `#inspect` shaped pairs.
      #
      # Handles quoted JSON keys, symbol-style inspect keys, and `=>` pairs as
      # well as `key=value` form or query text. The contextual `code` key is
      # published outside an authorization_code exchange, so business error
      # codes keep their meaning.
      #
      # @param text [String] text to scrub
      # @param contextual [Boolean] whether the text belongs to an authorization_code exchange
      # @return [String] scrubbed copy
      def scrub(text, contextual: false)
        string = text.to_s.dup.scrub
        return string if string.empty?

        string = string.gsub(FORM_PAIR) do
          match = Regexp.last_match
          masked = publish_value?(match[:form_key], contextual: contextual) ? label : match[:value]
          "#{match[:prefix]}#{masked}"
        end
        string = string.gsub(SYMBOL_ROCKET_PAIR) do
          match = Regexp.last_match
          masked = publish_value?(match[:symbol_key], contextual: contextual) ? label : match[:value]
          quote = match[:quote] || ""
          "#{match[:prefix]}#{quote}#{masked}#{quote}"
        end
        string = string.gsub(QUOTED_PAIR) do
          match = Regexp.last_match
          masked = publish_value?(match[:json_key], contextual: contextual) ? label : match[:value]
          quote = match[:quote] || ""
          "#{match[:prefix]}#{quote}#{masked}#{quote}"
        end
        string = string.gsub(KEYWORD_PAIR) do
          match = Regexp.last_match
          masked = publish_value?(match[:keyword_key], contextual: contextual) ? label : match[:value]
          quote = match[:quote] || ""
          "#{match[:prefix]}#{quote}#{masked}#{quote}"
        end
        string.gsub(AUTHORIZATION_PAIR) { "#{Regexp.last_match[:prefix]}#{label}" }
      end

      # Publish an inspected object safely.
      #
      # Uses `#inspect` rather than `#pretty_inspect` so that structured objects
      # keep an editable representation (e.g. `#to_json`, `#to_s`, or the raw body)
      # and so that replacement labels and inline punctuation stay unambiguous.
      #
      # @param object [Object] object to publish
      # @return [String] redacted `#inspect` text
      def inspect_text(object)
        scrub(object.inspect)
      end

      # Publish the standard `#to_s` rendering of an error's raw payload.
      #
      # Renders the payload with `#to_s` rather than `#inspect`, so existing
      # diagnostics keep their exact shape while values still go through the
      # shared policy.
      #
      # @param object [Object] raw error body or payload
      # @return [String] redacted `#to_s` text
      def publish_payload(object)
        return scrub(object) if object.is_a?(String)

        scrub(object.to_s)
      end

    private

      def read_config
        reader = @configure_reader
        reader && reader.call
      end

      def sanitize_hash(value, contextual:, seen:)
        object_id = value.object_id
        return seen[object_id] if seen.key?(object_id)

        copy = {}
        seen[object_id] = copy
        contextual ||= authorization_code_context?(value)
        value.each do |key, nested|
          copy[key] = if publish_value?(key, contextual: contextual)
            label
          else
            sanitize(nested, contextual: contextual, seen: seen)
          end
        end
        copy
      end

      def sanitize_array(value, contextual:, seen:)
        object_id = value.object_id
        return seen[object_id] if seen.key?(object_id)

        copy = []
        seen[object_id] = copy
        if pair_array?(value)
          contextual ||= authorization_code_pairs_context?(value)
          value.each do |pair|
            copy << if publish_value?(pair[0], contextual: contextual)
              [pair[0], label]
            else
              [pair[0], sanitize(pair[1], contextual: contextual, seen: seen)]
            end
          end
        else
          value.each { |element| copy << sanitize(element, contextual: contextual, seen: seen) }
        end
        copy
      end

      def publish_value?(key, contextual:)
        name = key.to_s.sub(/\A:/, "").strip
        name = name[1..-2] if name.length > 1 && ["'", '"'].include?(name[0]) && name[-1] == name[0]
        name = name.downcase
        return true if HEADER_KEYS.include?(name)
        return true if published_keys.include?(name)

        contextual && CONTEXTUAL_KEYS.include?(name)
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
