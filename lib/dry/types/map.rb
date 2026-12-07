# frozen_string_literal: true

module Dry
  module Types
    # Homogeneous mapping. It describes a hash with unknown keys that match a certain type.
    #
    # @example
    #   type = Dry::Types['hash'].map(
    #     Dry::Types['integer'].constrained(gteq: 1, lteq: 10),
    #     Dry::Types['string']
    #   )
    #
    #   type.(1 => 'right')
    #   # => {1 => 'right'}
    #
    #   type.('1' => 'wrong')
    #   # Dry::Types::MapError: "1" violates constraints (type?(Integer, "1")
    #   #                                                 AND gteq?(1, "1")
    #   #                                                 AND lteq?(10, "1") failed)
    #
    #   type.(11 => 'wrong')
    #   # Dry::Types::MapError: 11 violates constraints (lteq?(10, 11) failed)
    #
    # @example merging managed settings from several sources
    #   settings = Dry::Types['hash'].map(
    #     Dry::Types['coercible.string'],
    #     Dry::Types['nominal.any']
    #   ).with(on_conflict: :reject)
    #
    #   settings.merge(
    #     local: {'theme' => 'dark'},
    #     remote: {'theme' => 'light'}
    #   )
    #   # Dry::Types::MapConflictError: conflicting settings for key "theme":
    #   #   :local => "dark", :remote => "light"
    #
    # @api public
    class Map < Nominal
      def initialize(primitive, key_type: Types["any"], value_type: Types["any"],
                     on_conflict: nil, meta: EMPTY_HASH)
        super
      end

      # @return [Type]
      #
      # @api public
      def key_type = options[:key_type]

      # @return [Type]
      #
      # @api public
      def value_type = options[:value_type]

      # @return [Symbol, #call, nil]
      #
      # @api public
      def on_conflict = options[:on_conflict]

      # @return [String]
      #
      # @api public
      def name = "Map"

      # @param [Hash] hash
      #
      # @return [Hash]
      #
      # @api private
      def call_unsafe(hash)
        try(hash) { |failure|
          raise MapError, failure.error.message
        }.input
      end

      # @param [Hash] hash
      #
      # @return [Hash]
      #
      # @api private
      def call_safe(hash) = try(hash) { return yield }.input

      # @param [Hash] hash
      #
      # @return [Result]
      #
      # @api public
      def try(hash)
        result = coerce(hash)
        return result if result.success? || !block_given?

        yield(result)
      end

      # Merge settings coming from labeled sources into a single hash.
      #
      # Every source is coerced with the map's key and value types first.
      # Sources that end up claiming the same final key are handed to the
      # optional conflict rule (see {#on_conflict}). The result never
      # depends on the order in which the sources are passed in.
      #
      # On any coercion failure or unresolved conflict the call raises and
      # no partially built settings hash is returned to the caller.
      #
      # @param sources [Hash{Object => Hash}]
      #
      # @return [Hash]
      #
      # @raise [MapConflictError] when an unresolved key collision is found
      # @raise [MapError] when a source value fails coercion
      #
      # @api public
      def merge(**sources)
        result = try_merge(**sources)
        return result.input if result.success?

        raise result.error if result.error.is_a?(MapConflictError)

        raise MapError, result.error.message
      end

      # Non-raising version of {#merge}
      #
      # @param sources [Hash{Object => Hash}]
      #
      # @return [Result]
      #
      # @api public
      def try_merge(**sources)
        unless sources.values.all? { |source| primitive?(source) }
          return failure(
            sources,
            CoercionError.new("all sources must be instances of #{primitive}")
          )
        end

        entries, failures = collect_entries(sources)
        return failure(sources, MultipleError.new(failures)) unless failures.empty?

        output, conflicts = resolve_entries(entries)
        return failure(sources, MapConflictError.new(conflicts)) unless conflicts.empty?

        success(output)
      end

      # @param meta [Boolean] Whether to dump the meta to the AST
      #
      # @return [Array] An AST representation
      #
      # @api public
      def to_ast(meta: true)
        [:map,
         [key_type.to_ast(meta: true),
          value_type.to_ast(meta: true),
          meta_ast(meta)]]
      end

      # @return [Boolean]
      #
      # @api public
      def constrained? = value_type.constrained?

      private

      # @api private
      # rubocop:disable Metrics/AbcSize
      def coerce(input)
        assert_primitive(input) do
          output = {}
          failures = []

          input.each do |k, v|
            res_k = key_type.try(k)
            res_v = value_type.try(v)

            if res_k.failure?
              failures << res_k.error
            elsif output.key?(res_k.input)
              failures << CoercionError.new("duplicate coerced hash key #{res_k.input.inspect}")
            elsif res_v.failure?
              failures << res_v.error
            else
              output[res_k.input] = res_v.input
            end
          end

          if failures.empty?
            success(output)
          else
            failure(input, MultipleError.new(failures))
          end
        end
      end
      # rubocop:enable Metrics/AbcSize

      # Coerce every source and remember which source owns each entry.
      #
      # @return [Array(Hash, Array)] coerced entries grouped by final key
      #   and the collected coercion errors
      #
      # @api private
      def collect_entries(sources)
        entries = ::Hash.new { |hash, key| hash[key] = [] }
        failures = []

        sources.each do |source, input|
          input.each do |raw_key, raw_value|
            res_k = key_type.try(raw_key)
            res_v = value_type.try(raw_value)

            if res_k.failure?
              failures << res_k.error
            elsif res_v.failure?
              failures << res_v.error
            else
              entries[res_k.input] << {
                source: source,
                key: raw_key,
                value: res_v.input
              }
            end
          end
        end

        [entries, failures]
      end

      # Apply the conflict rule to every claimed key.
      #
      # @return [Array(Hash, Array<Conflict>)]
      #
      # @api private
      def resolve_entries(entries)
        output = {}
        conflicts = []

        entries.each do |key, claimed|
          if claimed.size == 1
            output[key] = claimed.first[:value]
            next
          end

          conflict = Conflict.new(key, claimed)

          begin
            resolved = apply_conflict_rule(conflict)
          rescue MapConflictError
            resolved = Undefined
          end

          if Undefined.equal?(resolved)
            conflicts << conflict
          else
            output[key] = resolved
          end
        end

        [output, conflicts]
      end

      # A custom callable receives the {Conflict} and returns the winning
      # value. Returning {Undefined} (or raising {MapConflictError}) rejects
      # the collision; any other exception is propagated to the caller.
      #
      # @return [Object] the winning value or Undefined when the rule
      #   cannot resolve the collision
      #
      # @api private
      def apply_conflict_rule(conflict)
        case on_conflict
        when nil, :reject
          Undefined
        when :coalesce
          conflict.identical_values? ? conflict.values.first : Undefined
        when Symbol
          raise ::ArgumentError, "unknown conflict rule #{on_conflict.inspect}"
        else
          on_conflict.call(conflict)
        end
      end

      def assert_primitive(input)
        if primitive?(input)
          yield
        else
          failure(input, CoercionError.new("#{input.inspect} must be an instance of #{primitive}"))
        end
      end
    end
  end
end
