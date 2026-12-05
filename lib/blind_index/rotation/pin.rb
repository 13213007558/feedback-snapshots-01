module BlindIndex
  module Rotation
    # An immutable, verifiable binding of a FieldRef to one Generation.
    #
    # A batch resolves its Pin exactly once when it is opened and keeps that
    # object for the whole batch, so a registry cutover while the batch is
    # paused can never make the batch mix two key generations.
    class Pin
      attr_reader :field, :generation

      def initialize(field:, generation:)
        @field = field
        @generation = generation
      end

      def generation_id
        generation.id
      end

      def key
        generation.key
      end

      def key_ref
        generation.key_ref
      end

      def algorithm
        generation.algorithm
      end

      def index_options
        field.index_options.merge(generation.index_options)
      end

      # Computes the blind index exactly like BlindIndex::Model's generated
      # class method (BlindIndex.generate_bidx), so model writes, backfill
      # and read channels share one computation path.
      def compute(value)
        BlindIndex.generate_bidx(value, key: key, **index_options)
      end

      def safe_summary
        field.safe_summary.merge(
          generation: generation_id,
          key_ref: key_ref,
          algorithm: algorithm.to_s
        )
      end

      def to_h
        safe_summary
      end

      def ==(other)
        other.is_a?(Pin) && field == other.field && generation_id == other.generation_id
      end
      alias eql? ==
    end
  end
end
