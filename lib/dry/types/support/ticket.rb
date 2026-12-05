# frozen_string_literal: true

module Dry
  module Types
    module Support
      # A redacted, serializable description of a single conversion failure.
      #
      # A ticket never holds the original input value. It only records where the
      # failure happened ({#path}), at which conversion {#stage} it happened,
      # which alternative branch was involved ({#branch}) and the class of the
      # underlying error ({#error_class}). Constraint arguments are copied into
      # {#details}; raw values are deliberately excluded.
      #
      # @api public
      class Ticket
        # Conversion stages a failure can be reported at
        #
        # @api public
        STAGES = %i[
          schema
          missing_key
          unknown_keys
          constructor
          constraint
          coercion
          type
        ].freeze

        # @return [Array<Symbol>] dotted path from the root to the failed node
        #
        # @api public
        attr_reader :path

        # @return [Symbol] one of {STAGES}
        #
        # @api public
        attr_reader :stage

        # @return [String, nil] identifier of the failing sum branch
        #
        # @api public
        attr_reader :branch

        # @return [String] class name of the error raised by dry-types or by a
        #   custom constructor
        #
        # @api public
        attr_reader :error_class

        # @return [Hash{Symbol => Object}] redacted, value-free context
        #
        # @api public
        attr_reader :details

        # @param path [Array<Symbol>]
        # @param stage [Symbol]
        # @param error_class [Class, String]
        # @param branch [String, nil]
        # @param details [Hash]
        #
        # @api private
        def initialize(stage:, error_class:, path: EMPTY_ARRAY, branch: nil, details: EMPTY_HASH)
          unless STAGES.include?(stage)
            raise ::ArgumentError, "unknown stage #{stage.inspect}"
          end

          @path = path.dup.freeze
          @stage = stage
          @branch = branch
          @error_class = error_class.is_a?(::String) ? error_class : error_class.name
          @details = details.freeze
          freeze
        end

        # @return [Boolean]
        #
        # @api public
        def missing_key? = stage.equal?(:missing_key)

        # @return [Boolean]
        #
        # @api public
        def constructor_failure? = stage.equal?(:constructor)

        # A representation safe to serialize and send off the service boundary.
        #
        # @return [Hash{Symbol => Object}]
        #
        # @api public
        def to_h
          {
            path: path.map(&:to_s),
            stage: stage,
            branch: branch,
            error_class: error_class,
            details: details,
            missing_key: missing_key?,
            constructor_failure: constructor_failure?
          }
        end

        # @return [String]
        #
        # @api public
        def to_json(...) = ::JSON.generate(to_h, ...)

        # @return [String]
        #
        # @api public
        def inspect
          "#<#{self.class.name} path=#{path.map(&:to_s).join('.')} " \
            "stage=#{stage} branch=#{branch.inspect} error=#{error_class}>"
        end
      end
    end
  end
end
