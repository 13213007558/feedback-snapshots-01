module BlindIndex
  module Rotation
    # Identifies the exact blind-indexed field a rotation is scoped to.
    # +table+ is the model/table identity used by BlindIndex::KeyGenerator,
    # +attribute+ is the source field (the fictional value being indexed),
    # and +bidx_attribute+ is the primary index column/slot base name.
    class FieldRef
      attr_reader :table, :attribute, :bidx_attribute, :index_options

      def initialize(table:, attribute:, bidx_attribute: nil, index_options: {})
        @table = table.to_s
        @attribute = attribute.to_sym
        @bidx_attribute = (bidx_attribute || "#{@attribute}_bidx").to_s
        @index_options = index_options.dup
      end

      # Generation 1 keeps the historical column name; later generations follow
      # the gem's +_vN+ convention (contact_bidx, contact_bidx_v2, ...).
      def generation_bidx_attribute(generation_id)
        generation_id = generation_id.to_i
        generation_id <= 1 ? bidx_attribute : "#{bidx_attribute}_v#{generation_id}"
      end

      def log_id
        "#{table}.#{attribute}##{bidx_attribute}"
      end

      def safe_summary
        {table: table, field: attribute.to_s, bidx_attribute: bidx_attribute}
      end

      def ==(other)
        other.is_a?(FieldRef) &&
          table == other.table &&
          attribute == other.attribute &&
          bidx_attribute == other.bidx_attribute
      end
      alias eql? ==

      def hash
        [table, attribute, bidx_attribute].hash
      end
    end
  end
end
