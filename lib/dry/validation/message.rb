# frozen_string_literal: true

module Dry
  module Validation
    # Message message
    #
    # @api public
    class Message < Schema::Message
      include ::Dry::Equalizer(:text, :path, :meta)

      # The error message text
      #
      # @return [String] text
      #
      # @api public
      attr_reader :text

      # The path to the value with the error
      #
      # @return [Array<Symbol, Integer>]
      #
      # @api public
      attr_reader :path

      # Optional hash with meta-data
      #
      # @return [Hash]
      #
      # @api public
      attr_reader :meta

      # Original interpolation values for a rule failure
      #
      # The support view keeps the original values. The public view returns a
      # sanitized copy so callers never receive a value that the disclosure
      # policy withheld.
      #
      # @return [Hash]
      #
      # @api public
      attr_reader :params

      # The rule identifier for a failure
      #
      # Rule identifiers are internal metadata. The public view returns a
      # sanitized replacement according to the disclosure policy while the
      # support view keeps the original identifier.
      #
      # @return [Symbol, String, nil]
      #
      # @api public
      def rule
        @rule || meta[:rule]
      end

      # A localized message type
      #
      # Localized messsages can be translated to other languages at run-time
      #
      # @api public
      class Localized < Message
        # Evaluate message text using provided locale
        #
        # @example
        #   result.errors[:email].evaluate(locale: :en, full: true)
        #   # "email is invalid"
        #
        # @param [Hash] opts
        # @option opts [Symbol] :locale Which locale to use
        # @option opts [Boolean] :full Whether message text should include the key name
        # @option opts [DisclosurePolicy] :policy Applies disclosure rules to
        #   the resulting text, params and meta
        #
        # @api public
        def evaluate(**opts)
          policy = opts.delete(:policy)
          evaluated_text, rest = text.(**opts)
          evaluated_meta = rest.merge(meta)

          if policy
            public_params = policy.public_params(params)
            evaluated_text = policy.public_text(
              evaluated_text, params: params, meta: evaluated_meta, rule: rule
            )
            evaluated_meta = policy.public_meta_hash(evaluated_meta)
            Message.new(
              evaluated_text,
              path: path,
              meta: evaluated_meta,
              params: public_params,
              rule: policy.public_rule(rule)
            )
          else
            Message.new(
              evaluated_text,
              path: path,
              meta: evaluated_meta,
              params: params,
              rule: rule
            )
          end
        end
      end

      # Build an error
      #
      # @return [Message, Message::Localized]
      #
      # @api private
      def self.[](text, path, meta, params = EMPTY_HASH, rule = nil)
        klass = text.respond_to?(:call) ? Localized : Message
        klass.new(text, path: path, meta: meta, params: params, rule: rule)
      end

      # Initialize a new error object
      #
      # @api private
      # rubocop: disable Lint/MissingSuper
      def initialize(text, path:, meta: EMPTY_HASH, params: EMPTY_HASH, rule: nil)
        @text = text
        @path = Array(path)
        @meta = meta
        @params = params.nil? || params.empty? ? EMPTY_HASH : params.dup.freeze
        @rule = rule
      end
      # rubocop: enable Lint/MissingSuper

      # Check if this is a base error not associated with any key
      #
      # @return [Boolean]
      #
      # @api public
      def base?
        @base ||= path.compact.empty?
      end

      # Dump error to a string
      #
      # @return [String]
      #
      # @api public
      def to_s
        text
      end
    end
  end
end
