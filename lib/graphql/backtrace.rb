# frozen_string_literal: true
#--
# typed: true
require "graphql/backtrace/table"
require "graphql/backtrace/traced_error"
module GraphQL
  # Wrap unhandled errors with [TracedError](rdoc-ref:TracedError).
  #
  # [TracedError](rdoc-ref:TracedError) provides a GraphQL backtrace with arguments and return values.
  # The underlying error is available as `TracedError#cause`.
  #
  # **Examples**
  #
  # **Example: toggling backtrace annotation**
  #
  # ```ruby
  # class MySchema < GraphQL::Schema
  #   if Rails.env.development? || Rails.env.test?
  #     use GraphQL::Backtrace
  #   end
  # end
  # ```
  class Backtrace
    include Enumerable
    extend Forwardable

    def_delegators :to_a, :each, :[]

    def self.use(schema_defn)
      schema_defn.using_backtrace = true
    end

    def initialize(context, value: nil)
      @table = Table.new(context, value: value)
    end

    def inspect
      @table.to_table
    end

    alias :to_s :inspect

    def to_a
      @table.to_backtrace
    end

    # **Returns**
    #
    # - `Array<String>` — A redacted backtrace which is safe to share externally:
    #   locations, response paths (with field aliases and list indices), and the given
    #   `error_class` and `phase`, but never arguments, objects, results, or error messages.
    def to_public_a(phase: nil, error_class: nil)
      @table.to_public_backtrace(phase: phase, error_class: error_class)
    end
  end
end
