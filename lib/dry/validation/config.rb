# frozen_string_literal: true

module Dry
  module Validation
    # Configuration for contracts
    #
    # @see Contract#config
    #
    # @api public
    class Config < Schema::Config
      setting :macros, default: Macros::Container.new, constructor: :dup.to_proc

      # Policy used by {Result#public_errors} when no explicit policy is given
      #
      # Accepts a {DisclosurePolicy}, a Hash of policy options, or +nil+.
      #
      # @see Result#public_errors
      #
      # @return [DisclosurePolicy, Hash, nil]
      #
      # @api public
      setting :disclosure_policy, default: nil

      # Locale(s) to try when a message is missing in the requested locale
      #
      # The configured messages default locale is always tried last.
      #
      # @see Result#public_errors
      # @see Result#support_errors
      #
      # @return [Array<Symbol>]
      #
      # @api public
      setting :locale_fallbacks, default: EMPTY_ARRAY.dup, constructor: :dup.to_proc

      # @api private
      def dup
        config = super
        config.macros = macros.dup
        config
      end
    end
  end
end
