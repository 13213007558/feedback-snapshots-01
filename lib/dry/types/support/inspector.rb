# frozen_string_literal: true

module Dry
  module Types
    module Support
      # Locates failing fields and sum branches without invoking constructors.
      #
      # The inspector walks the *structure* of a type (its decorators and AST)
      # and evaluates only side-effect free pieces: dry-logic rules and
      # +is_a?+ primitive checks. Constructor functions are never called, which
      # is what allows a constructor that already raised an exception to be
      # attributed to the correct branch and stage safely.
      #
      # @api private
      class Inspector
        # Files shipped with dry-types (the lib directory), used to tell
        # library frames apart from user-defined constructor frames.
        TYPE_LIB_PREFIX = ::File.expand_path("../../..", __dir__).freeze

        # @return [Array<Ticket>]
        #
        # @api private
        attr_reader :tickets

        # @api private
        def initialize
          @tickets = []
        end

        # @param type [Dry::Types::Type]
        # @param input [Object]
        # @param raised_error [StandardError, nil] exception captured while the
        #   library attempted the conversion, used to label constructor failures
        #
        # @return [Array<Ticket>]
        #
        # @api private
        def self.inspect(type, input, raised_error: nil)
          new.run(type, input, raised_error)
        end

        # @return [Array<Ticket>]
        #
        # @api private
        def run(type, input, raised_error)
          target = raised_error && constructor_path(type, raised_error)
          walk(type, input, EMPTY_ARRAY, raised_error: raised_error, target_path: target)
          tickets
        end

        # Walk a type node against a value, appending tickets on the way.
        #
        # raised_error is only forwarded down a path that structurally fails,
        # so a constructor exception is attributed to its own branch and never
        # to unrelated constructor fields in the same schema. target_path, when
        # present, restricts the captured exception to the exact constructor
        # identified from the exception's backtrace.
        #
        # @api private
        def walk(type, input, path, branch: nil, raised_error: nil, target_path: nil)
          options = {branch: branch, raised_error: raised_error, target_path: target_path}

          case type
          when Schema then walk_schema(type, input, path, raised_error, target_path)
          when Default then walk_default(type, input, path, raised_error, target_path)
          when Sum then walk_sum(type, input, path, raised_error, target_path)
          when Constructor then walk_constructor(type, input, path, raised_error, target_path, branch: branch)
          when Constrained then walk_constrained(type, input, path, **options)
          when Array::Member then walk_member(type, input, path, raised_error, target_path)
          when Nominal then walk_nominal(type, input, path, branch: branch)
          when Decorator then walk(type.type, input, path, **options)
          else
            walk_unknown(type, input, path)
          end
        end

        private

        def emit(stage, error_class, path, branch: nil, details: EMPTY_HASH)
          @tickets << Ticket.new(
            stage: stage,
            error_class: error_class,
            path: path,
            branch: branch,
            details: details
          )
        end

        def walk_schema(type, input, path, raised_error, target_path)
          unless input.is_a?(::Hash)
            return emit(:schema, CoercionError, path, details: {expected: "Hash", actual: class_name(input)})
          end

          type.keys.each do |key|
            key_path = path + [key.name]

            if input.key?(key.name)
              value = input.fetch(key.name)
              walk(key.type, value, key_path, raised_error: raised_error, target_path: target_path)
            elsif key.default?
              # A default fills the gap, no failure and no value to inspect.
              next
            elsif key.required?
              emit(:missing_key, MissingKeyError, key_path, details: {key: key.name.to_s})
            end
          end

          return unless type.strict?

          known = type.keys.map(&:name)
          extras = input.keys.map { |k| k.to_sym } - known
          return if extras.empty?

          emit(:unknown_keys, UnknownKeysError, path, details: {keys: extras.map(&:to_s)})
        end

        def walk_default(type, input, path, raised_error, target_path)
          return if Undefined.equal?(input)

          walk(type.type, input, path, raised_error: raised_error, target_path: target_path)
        end

        def walk_sum(type, input, path, raised_error, target_path)
          candidates = sum_branches(type)
          rejected = candidates.reject { |branch| structurally_accepts?(branch, input) }

          if rejected.empty?
            # Ambiguous at the structural level; follow the left branch, which
            # is the one dry-types tries first.
            walk(candidates.first, input, path,
                 branch: branch_id(candidates.first), raised_error: raised_error, target_path: target_path)
          elsif rejected.length == candidates.length
            rejected.each do |branch|
              walk(branch, input, path,
                   branch: branch_id(branch), raised_error: raised_error, target_path: target_path)
            end
          else
            # One branch accepts the value structurally; the constructor on that
            # branch may still have raised, so keep forwarding the exception and
            # let the constructor node claim it via the target path.
            accepted = candidates - rejected
            walk(accepted.first, input, path,
                 branch: branch_id(accepted.first), raised_error: raised_error, target_path: target_path)
          end
        end

        def walk_constructor(type, input, path, raised_error, target_path, branch: nil)
          # The function itself is never invoked here. When the wrapped type
          # rejects the value, record that structural failure; additionally, if
          # the captured exception belongs to this constructor, attribute it.
          applies = target_path.nil? || target_path == path

          if structurally_accepts?(type.type, input)
            emit_constructor(type, path, branch, raised_error) if applies
          else
            walk(type.type, input, path, branch: branch, raised_error: raised_error, target_path: target_path)
            emit_constructor(type, path, branch, raised_error) if applies && raised_error
          end
        end

        def emit_constructor(type, path, branch, raised_error)
          emit(
            :constructor,
            raised_error ? raised_error.class : CoercionError,
            path,
            branch: branch,
            details: constructor_details(type, raised_error)
          )
        end

        def constructor_details(type, raised_error)
          details = {constructor: constructor_name(type)}
          if raised_error
            details[:unhandled] = true
            details[:raised_error] = raised_error.class.name
          end
          details
        end

        def walk_constrained(type, input, path, branch: nil, raised_error: nil, target_path: nil)
          rule_result = type.rule.(input)

          if rule_result.success?
            walk(type.type, input, path, branch: branch, raised_error: raised_error, target_path: target_path)
          else
            emit(
              :constraint,
              ConstraintError,
              path,
              branch: branch,
              details: {rules: rule_details(type.rule.to_ast)}
            )
          end        end

        def walk_member(type, input, path, raised_error, target_path)
          unless input.is_a?(::Array)
            return emit(:type, CoercionError, path, details: {expected: "Array", actual: class_name(input)})
          end

          input.each_with_index do |element, index|
            element_path = path + [index]
            walk(type.member, element, element_path, raised_error: raised_error, target_path: target_path)
          end
        end

        def walk_nominal(type, input, path, branch: nil)
          return if input.is_a?(type.primitive)

          emit(
            :type,
            CoercionError,
            path,
            branch: branch,
            details: {expected: type.primitive.name, actual: class_name(input)}
          )
        end

        def walk_unknown(type, input, path)
          # Defensive fallback for type nodes without a dedicated structural
          # rule. The constructor is intentionally not invoked; we only record
          # that conversion could not be classified structurally.
          emit(:coercion, CoercionError, path, details: {type: safe_branch_id(type)})
        end

        def safe_branch_id(type)
          branch_id(type)
        rescue StandardError
          type.class.name
        end

        # Resolve the path of the constructor that raised, by matching the
        # exception's first user backtrace frame against constructor function
        # identities collected from the type tree. Returns nil when it cannot
        # be determined, in which case the structural heuristic is used.
        #
        # @return [Array, nil]
        def constructor_path(type, raised_error)
          index = {}
          index_constructors(type, EMPTY_ARRAY, index)

          frame = raised_error.backtrace.to_a.find do |line|
            !line.start_with?(TYPE_LIB_PREFIX)
          end
          return nil if frame.nil?

          index[frame]
        end

        def index_constructors(type, path, index)
          case type
          when Schema
            type.keys.each do |key|
              index_constructors(key.type, path + [key.name], index)
            end
          when Schema::Key
            index_constructors(type.type, path, index)
          when Default
            index_constructors(type.type, path, index)
          when Sum
            index_constructors(type.left, path, index)
            index_constructors(type.right, path, index)
          when Constructor
            register_constructor(type, path, index)
            index_constructors(type.type, path, index)
          when Constrained
            index_constructors(type.type, path, index)
          when Array::Member
            index_constructors(type.member, path, index)
          when Decorator
            index_constructors(type.type, path, index)
          end
        end

        def register_constructor(type, path, index)
          ast = type.fn.to_ast
          return unless ast.first.equal?(:method)

          _, target, name = ast
          location = method_source_location(target, name)
          return unless location

          # A Ruby backtrace frame for a method looks like:
          #   "/path/to/file.rb:12:in `build'"
          index["#{location[0]}:#{location[1]}:in `#{name}'"] = path
        end

        def method_source_location(target, name)
          target.method(name).source_location
        rescue StandardError
          nil
        end

        # Predicate used for sum branch selection. Pure by construction: it only
        # descends through decorators, applies logic rules and primitive checks.
        #
        # @return [Boolean]
        def structurally_accepts?(type, input)
          case type
          when Default
            Undefined.equal?(input) || structurally_accepts?(type.type, input)
          when Sum
            structurally_accepts?(type.left, input) || structurally_accepts?(type.right, input)
          when Constructor
            structurally_accepts?(type.type, input)
          when Constrained
            type.rule.(input).success? && structurally_accepts?(type.type, input)
          when Array::Member
            input.is_a?(::Array) && input.all? { |element| structurally_accepts?(type.member, element) }
          when Schema
            input.is_a?(::Hash)
          when Nominal
            input.is_a?(type.primitive)
          when Decorator
            structurally_accepts?(type.type, input)
          else
            type.valid?(input)
          end
        end

        def sum_branches(type)
          [type.left, type.right]
        end

        def branch_id(type)
          ast_summary(type.to_ast(meta: false))
        end

        def constructor_name(type)
          ast = type.fn.to_ast
          case ast.first
          when :method
            _, target, name = ast
            "#{target_name(target)}.#{name}"
          when :callable
            ast.last.class.name
          else
            ast.first.to_s
          end
        end

        def target_name(target)
          target.name || "##{target.object_id}"
        end

        # Human-readable, value-free label built from the type AST.
        #
        # @return [String]
        def ast_summary(node)
          kind, payload = node

          case kind
          when :nominal
            primitive = payload.is_a?(::Array) ? payload.first : payload
            "Nominal<#{primitive.name}>"
          when :constrained
            inner, rule = payload
            "#{ast_summary(inner)}[#{rule_summary(rule)}]"
          when :constructor
            inner, fn = payload
            "Constructor<#{ast_summary(inner)} #{fn_summary(fn)}>"
          when :sum
            left, right = payload
            "#{ast_summary(left)} | #{ast_summary(right)}"
          when :array
            member = payload.first
            "Array<#{ast_summary(member)}>"
          when :schema
            "Schema<#{payload.first.length} keys>"
          else
            kind.to_s
          end
        end

        def fn_summary(fn_ast)
          kind, payload = fn_ast
          case kind
          when :method
            _, target, name = fn_ast
            "#{target_name(target)}.#{name}"
          when :callable
            payload.class.name
          else
            kind.to_s
          end
        end

        def rule_summary(rule_ast)
          rule_details(rule_ast).map { |description|
            predicate = description.delete(:predicate)
            if description.empty?
              predicate.to_s
            else
              "#{predicate}(#{description.map { |k, v| "#{k}: #{redacted(v)}" }.join(", ")})"
            end
          }.join(" AND ")
        end

        # Flatten a dry-logic rule AST into value-free predicate descriptions.
        #
        # @return [Array<Hash{Symbol => Object}>]
        def rule_details(ast, acc = [])
          kind, payload = ast

          case kind
          when :and, :or
            payload.each { |child| rule_details(child, acc) }
          when :predicate
            name, args = payload
            description = {predicate: name.to_s.delete_suffix("?").to_sym}
            description.merge!(static_args(args))
            acc << description
          end

          acc
        end

        def static_args(args)
          args.each_with_object({}) do |entry, memo|
            # Each argument is a [:name, value] pair. [:input, Undefined]
            # describes the validated value and is deliberately skipped so no
            # raw value ever reaches a ticket.
            name, value = entry
            next if name.equal?(:input)

            memo[name] = redacted(value)
          end
        end

        def redacted(value)
          case value
          when ::Class then value.name
          when ::Symbol, ::Integer, ::Float, ::NilClass, ::TrueClass, ::FalseClass then value
          when ::Array then value.map { |item| redacted(item) }
          else value.class.name
          end
        end

        def class_name(input)
          input.class.name
        end
      end
    end
  end
end
