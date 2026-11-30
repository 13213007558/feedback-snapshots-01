# frozen_string_literal: true

module Dry
  module Validation
    module Messages
      FULL_MESSAGE_WHITESPACE = ::Dry::Schema::MessageCompiler::FULL_MESSAGE_WHITESPACE

      # Resolve translated messages from failure arguments
      #
      # @api public
      class Resolver
        # @!attribute [r] messages
        #   @return [Messages::I18n, Messages::YAML] messages backend
        #   @api private
        attr_reader :messages

        # @!attribute [r] locale_fallbacks
        #   @return [Array<Symbol>] Extra locales to try before the default
        #   @api private
        attr_reader :locale_fallbacks

        # @api private
        def initialize(messages, locale_fallbacks: EMPTY_ARRAY)
          @messages = messages
          @locale_fallbacks = Array(locale_fallbacks).freeze
        end

        # Resolve Message object from provided args and path
        #
        # This is used internally by contracts when rules are applied
        # If message argument is a Hash, then it MUST have a :text key,
        # which value will be used as the message value
        #
        # @return [Message, Message::Localized]
        #
        # @api public
        def call(message:, tokens:, path:, meta: EMPTY_HASH)
          case message
          when ::Symbol
            Message[
              ->(**opts) { message(message, path: path, tokens: tokens, **opts) },
              path,
              meta,
              tokens,
              message
            ]
          when ::String
            Message[->(**opts) { [message_text(message, path: path, **opts), meta] }, path, meta, tokens]
          when ::Hash
            meta = message.dup
            text = meta.delete(:text) { |key|
              raise ArgumentError, <<~STR
                +message+ Hash must contain :#{key} key (#{message.inspect} given)
              STR
            }

            call(message: text, tokens: tokens, path: path, meta: meta)
          else
            raise ArgumentError, <<~STR
              +message+ must be either a Symbol, String or Hash (#{message.inspect} given)
            STR
          end
        end
        alias_method :[], :call

        # Resolve a message
        #
        # When a template is missing for the requested locale, the configured
        # fallback locales are tried in order before the messages backend
        # default locale. This keeps schema and rule messages in the same
        # language when a translation is incomplete.
        #
        # @return [String]
        #
        # rubocop:disable Metrics/AbcSize
        # rubocop:disable Metrics/PerceivedComplexity
        # rubocop:disable Metrics/MethodLength
        def message(rule, path:, tokens: EMPTY_HASH, locale: nil, full: false)
          keys = path.to_a.compact
          locale ||= messages.default_locale
          msg_opts = tokens.merge(path: keys, locale: locale)

          parsed_tokens = parse_tokens(tokens)
          template = meta = text = nil

          lookup_locales(locale).each do |lookup_locale|
            lookup_opts = msg_opts.merge(locale: lookup_locale)
            candidate, candidate_meta = lookup_template(rule, keys, lookup_opts)

            next unless candidate

            candidate_text = candidate.(candidate.data(parsed_tokens))

            # The I18n backend reports a key as available while returning a
            # "Translation missing" placeholder. Treat that as absent so the
            # next fallback locale can provide the real translation.
            next if missing_translation?(candidate_text)

            template, meta, text = candidate, candidate_meta, candidate_text
            break
          end

          unless template
            raise MissingMessageError, <<~STR
              Message template for #{rule.inspect} under #{keys.join(DOT).inspect} was not found
            STR
          end

          [message_text(text, path: path, locale: locale, full: full), meta]
        end
        # rubocop:enable Metrics/MethodLength
        # rubocop:enable Metrics/PerceivedComplexity
        # rubocop:enable Metrics/AbcSize

        private

        # Look up a template for a rule under a path
        #
        # @api private
        def lookup_template(rule, keys, lookup_opts)
          if keys.empty?
            messages["rules.#{rule}", lookup_opts]
          else
            template, meta = messages[rule, lookup_opts.merge(path: keys.join(DOT))]

            unless template
              template, meta = messages[rule, lookup_opts.merge(path: keys.last)]
            end

            if !template && keys.size > 1
              non_index_keys = keys.reject { |k| k.is_a?(Integer) }
              template, meta = messages[rule, lookup_opts.merge(path: non_index_keys.join(DOT))]
            end

            [template, meta]
          end
        end

        # @api private
        def missing_translation?(text)
          text.is_a?(::String) && text.start_with?("Translation missing:")
        end

        # Ordered unique locales to try for a lookup
        #
        # @api private
        def lookup_locales(locale)
          [locale, *locale_fallbacks, messages.default_locale]
            .compact
            .uniq
        end

        def message_text(text, path:, locale: nil, full: false)
          return text unless full

          key = key_text(path: path, locale: locale)

          [key, text].compact.join(FULL_MESSAGE_WHITESPACE[locale])
        end

        def key_text(path:, locale: nil)
          locale ||= messages.default_locale

          keys = path.to_a.compact
          msg_opts = {path: keys, locale: locale}

          messages.rule(keys.last, msg_opts) || keys.last
        end

        def parse_tokens(tokens)
          tokens.transform_values { parse_token(_1) }
        end

        def parse_token(token)
          case token
          when ::Array
            token.join(", ")
          else
            token
          end
        end
      end
    end
  end
end
