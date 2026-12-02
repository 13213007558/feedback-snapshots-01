# frozen_string_literal: true

require "dry/schema/path"
require "dry/validation/read_ledger"
require "dry/validation/read_denied_error"

module Dry
  module Validation
    # Path normalization and grant matching for mediated {Values} reads
    #
    # @api private
    module ReadPath
      module_function

      # Normalize a single path segment for comparison
      #
      # @param segment [Object]
      # @return [Object]
      def segment(segment)
        case segment
        when ::String then segment.to_sym
        else segment
        end
      end

      # Coerce a grant spec into one or more normalized leaf paths
      #
      # @param spec [Symbol, String, Array, Hash, Dry::Schema::Path]
      # @return [Array<Array>]
      def grant_paths(spec)
        keys =
          case spec
          when ::Dry::Schema::Path then spec.keys
          when ::Symbol then [spec]
          when ::String then spec.split(".").map { |part| segment(part) }
          when ::Array then spec
          when ::Hash then ::Dry::Schema::Path[spec].keys
          else [spec]
          end

        expand(keys).map { |path| path.map { |part| segment(part) } }
      rescue ::ArgumentError
        []
      end

      # Resolve the leaf paths traversed by a Values access call
      #
      # @param method [Symbol] The Values access method
      # @param args [Array] Arguments passed to the access method
      # @return [Array<Array>]
      def request_paths(method, args)
        raw =
          case method
          when :[]
            if args.size > 1
              args
            else
              ::Dry::Schema::Path[args.first].keys
            end
          when :dig
            args
          when :fetch_values
            args
          else
            # `key?`, `fetch` and other single-key accessors
            [args.first]
          end

        expand(Array(raw)).map { |path| Array(path).map { |part| segment(part) } }
      rescue ::ArgumentError, ::TypeError
        []
      end

      # Expand the multi-value form produced by Hash specs such as
      # `rule(audit: [:version, :reviewer])` / `values[audit: [...]]`
      #
      # @param keys [Array]
      # @return [Array<Array>]
      def expand(keys)
        if keys.last.is_a?(::Array)
          base = keys[0...-1]
          keys.last.map { |leaf| [*base, leaf] }
        else
          [keys]
        end
      end

      # Whether a granted path covers a requested read path
      #
      # A grant names an exact field or a container prefix; reading a descendant
      # (nested leaf or array index) of a granted container is allowed, while
      # reading a whole container through a leaf grant is not.
      #
      # @param grant [Array]
      # @param requested [Array]
      # @return [Boolean]
      def covers?(grant, requested)
        return false if grant.length > requested.length

        grant.each_with_index.all? { |part, index| part == requested[index] }
      end

      # Locate the first call site outside the validation gem itself
      #
      # @return [String]
      def caller_location
        gem_root = ::File.expand_path("..", __dir__)
        frames = ::Kernel.caller_locations(1, 16) || []
        frame = frames.find do |location|
          path = location.absolute_path.to_s
          !path.start_with?(gem_root) && !path.include?("/gems/")
        end || frames.first

        return "unknown" unless frame

        "#{frame.absolute_path}:#{frame.lineno}"
      end
    end

    # Per-rule read policy and observation point
    #
    # One gate is created for every rule evaluation (see {Rule#call}); it holds
    # only that rule's `reads:` grants and records into the call-scoped
    # {ReadLedger}. Gates never share mutable permission state, so a later rule
    # or a later contract call cannot borrow an earlier rule's grants.
    #
    # @api private
    class ReadGate
      # @!attribute [r] rule_index
      #   @return [Integer]
      attr_reader :rule_index

      # @!attribute [r] rule_keys
      #   @return [Array]
      attr_reader :rule_keys

      # @!attribute [r] ledger
      #   @return [ReadLedger]
      attr_reader :ledger

      # @!attribute [r] granted_paths
      #   @return [Array<Array>, nil] `nil` when the rule declares no grants (audit-only)
      attr_reader :granted_paths

      # @api private
      def initialize(rule_index:, rule_keys:, grants:, ledger:)
        @rule_index = rule_index
        @rule_keys = rule_keys
        @ledger = ledger
        @sequence = 0
        @granted_paths = grants.nil? ? nil : grants.flat_map { |spec| ReadPath.grant_paths(spec) }.uniq.freeze
      end

      # Whether the rule runs under an allowlist (explicit `reads:` declaration)
      #
      # @return [Boolean]
      def enforcing?
        !@granted_paths.nil?
      end

      # Observe a Values read, enforce the grant and record the receipt event
      #
      # @param method [Symbol]
      # @param args [Array]
      # @yield Performs the actual data access
      # @return [Object] The read value
      def observe(method, args, &read)
        @sequence += 1
        sequence = @sequence
        paths = ReadPath.request_paths(method, args)
        location = ReadPath.caller_location
        spec = args.size == 1 ? args.first : args

        denied_path = paths.find { |path| !allowed?(path) }

        if denied_path
          event = build_event(
            sequence, method, spec, denied_path, paths, :denied, nil, location
          )
          ledger.record_read(event) if ledger
          raise ReadDeniedError.new(event, ledger: ledger)
        end

        value = read.call

        primary = paths.first || []
        event = build_event(
          sequence, method, spec, primary, paths, :allowed, value, location
        )
        ledger.record_read(event) if ledger
        value
      end

      # @param path [Array]
      # @return [Boolean]
      def allowed?(path)
        return true unless enforcing?

        @granted_paths.any? { |grant| ReadPath.covers?(grant, path) }
      end

      private

      def build_event(sequence, method, spec, path, paths, decision, value, location)
        ReadEvent.new(
          sequence: sequence,
          rule_index: rule_index,
          rule_keys: rule_keys,
          method: method,
          spec: spec,
          path: path,
          paths: paths.empty? ? [path] : paths,
          value: value,
          decision: decision,
          location: location,
          granted_paths: @granted_paths
        )
      end
    end
  end
end
