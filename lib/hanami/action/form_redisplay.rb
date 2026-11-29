# frozen_string_literal: true

require "hanami/utils/hash"

module Hanami
  class Action
    # Sanitized snapshot of a failed form submission, safe to carry across a redirect in the
    # session flash and to render back into a form.
    #
    # When a submitted form fails validation, the common Post/Redirect/Get flow is to redirect the
    # browser back to the form and re-render the values the user already entered. Naively storing
    # the whole params hash in the session would also persist _private_ fields (passwords, tokens,
    # card numbers, and so on), leaving secrets at rest in the session store and risking them being
    # rendered back into the page.
    #
    # This object solves both halves of that:
    #
    # - Ordinary values are kept verbatim so the form can be repopulated.
    # - Private values are never stored. The path is remembered with a single generic failure
    #   marker instead, so the form can flag the field without ever seeing the submitted secret.
    # - Only JSON/session-safe scalar, array and hash structures are retained. Anything that cannot
    #   round-trip through the session (an uploaded file, for instance) is dropped.
    #
    # The list of private keys is configured explicitly per form; nothing is guessed from the key
    # name.
    #
    # @example Building from a failed request and storing it in the flash
    #   def handle(request, response)
    #     unless request.params.valid?
    #       redisplay = Hanami::Action::FormRedisplay.from_params(
    #         request.params,
    #         private_keys: %i[password password_confirmation]
    #       )
    #       redisplay.store(response.flash)
    #       response.redirect_to "/signup"
    #       return
    #     end
    #
    #     # ...business submission...
    #   end
    #
    # @example Reading it back when rendering the form
    #   def handle(request, response)
    #     redisplay = Hanami::Action::FormRedisplay.from_flash(request.flash)
    #     response[:values] = redisplay.values
    #     response[:errors] = redisplay.errors
    #   end
    #
    # @api public
    # @since 3.1.0
    class FormRedisplay
      # Flash key under which the redisplay payload is stored.
      #
      # @since 3.1.0
      # @api public
      KEY = :form_redisplay

      # Marker recorded for a private field that failed validation. The submitted secret itself is
      # never retained, only this single, generic failure type.
      #
      # @since 3.1.0
      # @api public
      PRIVATE_FAILURE = :invalid

      # @return [Hash] the ordinary, repopulatable values, with every private path removed
      #
      # @since 3.1.0
      # @api public
      attr_reader :values

      # @return [Hash] the validation errors, with private paths collapsed to a single
      #   {PRIVATE_FAILURE} marker
      #
      # @since 3.1.0
      # @api public
      attr_reader :errors

      # Builds a redisplay snapshot from action params.
      #
      # @param params [Hanami::Action::Params, #to_h, #errors] the request params
      # @param private_keys [Array<Symbol, String>] key paths whose values must never be retained;
      #   each entry may be a single key or an array of keys describing a nested path
      #
      # @return [FormRedisplay]
      #
      # @since 3.1.0
      # @api public
      def self.from_params(params, private_keys: [])
        permitted = params.respond_to?(:to_h) ? params.to_h : {}
        failures = params.respond_to?(:errors) ? params.errors.to_h : {}

        paths = private_keys.map { |path| Array(path).map(&:to_sym) }

        new(
          values: filter_values(Utils::Hash.deep_symbolize(permitted), paths),
          errors: filter_errors(Utils::Hash.deep_symbolize(failures), paths)
        )
      end

      # Reads a redisplay snapshot previously stored in the flash.
      #
      # Returns an empty snapshot when the flash carries no payload, so callers can use it
      # unconditionally when rendering a fresh form.
      #
      # @param flash [Hanami::Action::Flash] the current request's flash
      #
      # @return [FormRedisplay]
      #
      # @since 3.1.0
      # @api public
      def self.from_flash(flash)
        payload = flash[KEY]

        if payload.is_a?(::Hash)
          new(values: payload[:values] || {}, errors: payload[:errors] || {})
        else
          new
        end
      end

      # @param values [Hash] the sanitized values
      # @param errors [Hash] the sanitized errors
      #
      # @since 3.1.0
      # @api public
      def initialize(values: {}, errors: {})
        @values = values
        @errors = errors
        freeze
      end

      # Stores this snapshot in the flash so it survives the redirect back to the form.
      #
      # @param flash [Hanami::Action::Flash] the response flash
      #
      # @return [FormRedisplay] self
      #
      # @since 3.1.0
      # @api public
      def store(flash)
        flash[KEY] = to_h
        self
      end

      # Returns the value at the given key path, or `nil` when absent.
      #
      # @param keys [Array<Symbol>] key path
      #
      # @return [Object, nil]
      #
      # @since 3.1.0
      # @api public
      def get(*keys)
        values.dig(*keys)
      end
      alias_method :dig, :get

      # Returns `true` when there are no retained values and no errors.
      #
      # @return [Boolean]
      #
      # @since 3.1.0
      # @api public
      def empty?
        values.empty? && errors.empty?
      end

      # Serializes the snapshot to a session-safe hash.
      #
      # @return [Hash]
      #
      # @since 3.1.0
      # @api public
      def to_h
        {values: values, errors: errors}
      end

      # @return [Boolean]
      #
      # @since 3.1.0
      # @api public
      def ==(other)
        other.is_a?(self.class) && other.to_h == to_h
      end

      class << self
        private

        # Removes private values and anything that cannot be stored in the session.
        def filter_values(hash, paths)
          each_key(hash).each_with_object({}) do |key, result|
            current = paths.select { |path| path.first == key }

            if current.any? { |path| path.length == 1 }
              next
            elsif hash[key].is_a?(::Hash)
              nested = filter_values(hash[key], current.map { |path| path.drop(1) })
              result[key] = nested unless nested.empty?
            elsif hash[key].is_a?(::Array)
              result[key] = filter_array(hash[key], current.map { |path| path.drop(1) })
            elsif storable_scalar?(hash[key])
              result[key] = hash[key]
            end
          end
        end

        # Arrays carry no key of their own; recurse into their hash elements and keep scalars.
        def filter_array(array, paths)
          array.each_with_object([]) do |element, result|
            if element.is_a?(::Hash)
              nested = filter_values(element, paths)
              result << nested
            elsif element.is_a?(::Array)
              result << filter_array(element, paths)
            elsif storable_scalar?(element)
              result << element
            end
          end
        end

        # Collapses private error paths to a single generic marker and keeps the rest verbatim.
        def filter_errors(hash, paths)
          each_key(hash).each_with_object({}) do |key, result|
            current = paths.select { |path| path.first == key }

            if current.any? { |path| path.length == 1 }
              result[key] = [PRIVATE_FAILURE]
            elsif hash[key].is_a?(::Hash)
              nested = filter_errors(hash[key], current.map { |path| path.drop(1) })
              result[key] = nested unless nested.empty?
            else
              result[key] = hash[key]
            end
          end
        end

        def each_key(hash)
          hash.is_a?(::Hash) ? hash.keys : []
        end

        def storable_scalar?(value)
          value.nil? ||
            value.is_a?(::String) ||
            value.is_a?(::Symbol) ||
            value.is_a?(::Numeric) ||
            value.is_a?(::TrueClass) ||
            value.is_a?(::FalseClass)
        end
      end
    end
  end
end
