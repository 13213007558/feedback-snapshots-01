# frozen_string_literal: true

class CSV
  # = CSV::ColumnIdentity
  #
  # A \ColumnIdentity binds a CSV column to the original column it came from
  # *before* header normalization.
  #
  # When a header converter (for example a service that canonicalizes header
  # text by stripping spaces, changing case or removing separators) maps two
  # distinct source headers to the same display name, the converted
  # \CSV::Row only sees duplicated headers.  Name-based lookup then returns
  # the first matching column (the long-standing \CSV::Row behavior), which
  # is not always the column an audit approved for public export.
  #
  # A \ColumnIdentity keeps the two coordinates that identify the original
  # column:
  # - #index: the zero-based position of the column in the source record.
  # - #name: the original header text before conversion (the approved,
  #   proper name).
  #
  # Identities are immutable and compare equal when they name the same
  # original column, so they can be carried through slicing, reordering and
  # projection and still map a selected output column back to its source.
  #
  #   source = "ApprovedAmount,Approved Amount\n100,1000\n"
  #   table = CSV.parse(source, headers: true,
  #                              header_converters: ->(h) { h.downcase.gsub(/\s+/, "") })
  #   row = table.first
  #   row.headers                       # => ["approvedamount", "approvedamount"]
  #   row.column_identities
  #     # => [#<CSV::ColumnIdentity index=0 name="ApprovedAmount">,
  #     #     #<CSV::ColumnIdentity index=1 name="Approved Amount">]
  #   approved = row.column_identities.last
  #   row[approved]                    # => "1000" (the approved column, not the first match)
  class ColumnIdentity
    # The zero-based position of the original column in the source record.
    attr_reader :index

    # The original header before header conversion.
    attr_reader :name

    # Alias for #index, emphasizing the column's original position.
    alias_method :position, :index

    # Alias for #name, emphasizing the pre-conversion header.
    alias_method :original_header, :name
    alias_method :original_name, :name

    # Returns a new identity for the column with original header
    # +original_header+ at zero-based +index+.
    def initialize(original_header, index)
      @name = original_header
      @index = index
      freeze
    end

    # Returns +true+ if +other+ is a \ColumnIdentity for the same original
    # column (same original position and original header).
    def ==(other)
      other.is_a?(ColumnIdentity) &&
        @index == other.index &&
        @name == other.name
    end
    alias_method :eql?, :==

    def hash
      [@index, @name].hash
    end

    # A stable, human-readable token for the original column coordinates.
    def key
      "#{@index}:#{@name.inspect}"
    end

    def to_s
      "#<#{self.class} index=#{@index} name=#{@name.inspect}>"
    end
    alias_method :inspect, :to_s
  end

  # = CSV::ColumnHeader
  #
  # A display header \String that carries the \ColumnIdentity of the original
  # column it was converted from.
  #
  # \ColumnHeader is a \String subclass, so it behaves exactly like the
  # normalized header everywhere in \CSV (equality, hashing, quoting,
  # inspection and name-based lookup all use the display text).  The extra
  # #column_identity binding travels with the header object through row
  # slicing, reordering and reconstruction; the identity is never serialized
  # into the generated CSV text, which only contains the public display
  # name.
  class ColumnHeader < String
    # The identity of the original column this display header came from,
    # or +nil+ when the header was constructed without one.
    attr_reader :column_identity

    def initialize(display_name, identity = nil)
      super(display_name)
      @column_identity = identity
      freeze
    end

    # Returns +header+ wrapped as a \ColumnHeader bound to +identity+ when
    # possible; headers that are already \ColumnHeader instances or +nil+
    # are returned unchanged.
    def self.wrap(header, identity)
      return header if header.is_a?(ColumnHeader)
      return nil if header.nil?
      return header unless header.is_a?(String)

      new(header, identity)
    end
  end
end
