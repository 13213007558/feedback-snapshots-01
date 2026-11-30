# frozen_string_literal: true

module Psych
  class ReleaseSupport
    # Builds a new, plain-Ruby view of a configuration object without
    # modifying the original.
    #
    # A field specification describes which fields stay visible.  The same
    # rule is applied to plain mappings and to objects that expose their fields
    # through +encode_with+:
    #
    #   true                          # keep every field, recurse into values
    #   ["name", "meta"]              # keep only the named fields
    #   { "name" => true,             # keep +name+ and only +region+ from the
    #     "meta" => ["region"] }      # nested +meta+ mapping
    #
    # A field that is not listed, or whose specification is +false+ or +nil+,
    # is removed from the projected view.  Specifications are matched by their
    # stringified key, while the original key is preserved in the result.
    #
    # Two strategies govern an object reference encountered more than once:
    #
    #   :alias     - reuse the same projected object so the emitted YAML keeps
    #                the sharing through an anchor and an alias (default, and
    #                the only strategy that supports cyclic references)
    #   :duplicate - project a fresh, independent copy each time, so the
    #                emitted YAML contains no aliases (requires an acyclic
    #                configuration)
    class Projection
      ALIAS = :alias
      DUPLICATE = :duplicate

      STRATEGIES = [ALIAS, DUPLICATE].freeze
      HIDDEN = Object.new.freeze
      private_constant :HIDDEN

      def initialize(specification, strategy: ALIAS)
        unless STRATEGIES.include?(strategy)
          raise ArgumentError, "unknown reference strategy #{strategy.inspect}"
        end

        @specification = normalize_spec(specification)
        @strategy = strategy
        @seen = {}
      end

      # Return the projected view of +object+.
      def call(object)
        project(object, @specification)
      end

      private

      def project(value, spec)
        return project_encoded(value, spec) if encoded?(value)

        if (id = compound_id(value))
          existing = @seen[id]
          return existing if existing

          projected = value.is_a?(Array) ? [] : {}
          # Register before filling so cyclic and repeated references resolve.
          @seen[id] = projected if @strategy == ALIAS
          fill_container(projected, value, spec)
          projected
        else
          value
        end
      end

      def fill_container(container, value, spec)
        if value.is_a?(Array)
          element_spec = spec == true ? true : spec
          value.each { |element| container << project(element, element_spec) }
        else
          fill_mapping(container, value, spec)
        end
      end

      def fill_mapping(target, source, spec)
        if spec == true
          source.each { |key, value| target[key] = project(value, true) }
          return
        end

        source.each do |key, value|
          field_spec = spec.fetch(normalize_key(key), HIDDEN)
          next if hidden?(field_spec)

          target[key] = project(value, field_spec)
        end
      end

      # Objects that supply their own fields through +encode_with+ are turned
      # into the same plain collection the projection rules understand, so a
      # custom encoder and an ordinary mapping follow identical rules.
      def project_encoded(object, spec)
        id = compound_id(object)
        existing = id && @seen[id]
        return existing if existing

        coder = coder_for(object)
        projected =
          case coder.type
          when :scalar
            coder.scalar
          when :seq
            []
          when :object
            project(coder.object, spec)
          else
            {}
          end

        remember(id, projected)
        fill_encoded(projected, coder, spec) if coder.type == :seq || coder.type == :map
        projected
      end

      # Keep the first projection of an object reference so a second encounter
      # resolves to the same object under the +:alias+ strategy.
      def remember(id, projected)
        return unless @strategy == ALIAS && id
        return unless projected.is_a?(Hash) || projected.is_a?(Array)

        @seen[id] = projected unless @seen.key?(id)
      end

      def fill_encoded(container, coder, spec)
        case coder.type
        when :seq
          element_spec = spec == true ? true : spec
          coder.seq.each { |element| container << project(element, element_spec) }
        else
          fill_mapping(container, coder.map, spec)
        end
      end

      def coder_for(object)
        coder = Psych::Coder.new(nil)
        object.encode_with(coder)
        coder
      end

      def hidden?(spec)
        spec.equal?(HIDDEN) || spec.nil? || spec == false
      end

      def encoded?(value)
        !value.is_a?(Hash) && !value.is_a?(Array) &&
          value.respond_to?(:encode_with)
      end

      def compound_id(value)
        return nil if value.is_a?(Symbol)
        return nil unless value.is_a?(Hash) || value.is_a?(Array) || encoded?(value)

        value.object_id
      end

      def normalize_spec(spec)
        case spec
        when true
          true
        when Array
          spec.each_with_object({}) do |field, normalized|
            normalized[normalize_key(field)] = true
          end
        when Hash
          spec.each_with_object({}) do |(key, value), normalized|
            normalized[normalize_key(key)] = normalize_spec(value)
          end
        when false, nil
          HIDDEN
        else
          raise ArgumentError, "invalid field specification #{spec.inspect}"
        end
      end

      def normalize_key(key)
        key.to_s
      end
    end
  end
end
