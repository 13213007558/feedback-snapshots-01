# frozen_string_literal: true

module Dry
  module Types
    class Map < Nominal
      # A single collision on a managed field.
      #
      # Entries are always presented in a canonical order, sorted by their
      # source labels, so that the outcome of a conflict rule never depends
      # on the order in which the sources were passed in.
      #
      # @api public
      class Conflict
        include ::Dry::Equalizer(:key, :entries, immutable: true)

        # @return [Object] the key after the map key type was applied
        attr_reader :key

        # @return [Array<Hash>] one item per source claiming the key
        attr_reader :entries

        # @param [Object] key
        # @param [Array<Hash>] entries
        #
        # @option entries [Object] :source label of the originating source
        # @option entries [Object] :key raw key as provided by the source
        # @option entries [Object] :value coerced value contributed by the source
        #
        # @api private
        def initialize(key, entries)
          @key = key
          @entries = entries.sort_by { |entry| entry[:source] }.freeze
          freeze
        end

        # Coerced values contributed by the sources, in canonical order
        #
        # @return [Array<Object>]
        #
        # @api public
        def values = entries.map { |entry| entry[:value] }

        # Source labels claiming the key, in canonical order
        #
        # @return [Array<Object>]
        #
        # @api public
        def sources = entries.map { |entry| entry[:source] }

        # Whether every source contributes the same value
        #
        # @return [Boolean]
        #
        # @api public
        def identical_values?
          values.uniq.size == 1
        end

        # @return [String]
        #
        # @api private
        def message
          details = entries.map { |entry|
            "#{entry[:source].inspect} => #{entry[:value].inspect}"
          }.join(", ")

          "conflicting settings for key #{key.inspect}: #{details}"
        end
      end
    end
  end
end
