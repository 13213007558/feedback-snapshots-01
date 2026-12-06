# frozen_string_literal: true

require "json"

require "dry/monads/result"
require "dry/monads/try"
require "dry/monads/maybe"

module Dry
  module Monads
    module JSONCoder
      # Optional, language-neutral projection of Dry::Monads containers for the
      # `:json` extension.
      #
      # The default coder keeps the historical `json_class` tagged format and only
      # knows `Maybe`. This module adds an opt-in *portable* representation for
      # `Result::Success`, `Result::Failure`, `Try::Value`, `Try::Error` and
      # `Maybe` (plus any exception nested inside them). The projected document is
      # plain JSON data, so a peer service built with any JSON library can read the
      # container kind, the JSON Pointer to the container's position in the report
      # and the code/category registered for an exception class.
      #
      # The projection is a read-only view: the original `Result` and the exception
      # objects it carries are never wrapped, copied into the coder or mutated, so
      # the caller's own retry decisions keep using the original objects.
      #
      # Every container is projected at the exact position it occupies in the
      # reported tree. The encoder never deduplicates exception objects by identity,
      # so the same exception reused by two branches produces one error descriptor
      # per branch path; a branch that has already recovered to a success container
      # is projected as a success and emits no error path.
      #
      # @example registering error codes and writing a portable report
      #   Dry::Monads.load_extensions(:json)
      #
      #   registry = Dry::Monads::JSONPortable::Registry.new
      #   registry.register(MyService::RetryableError, code: "TICKET_RETRYABLE", category: "retryable")
      #
      #   coder = Dry::Monads.json_coder(portable: registry)
      #   coder.dump(report)
      #   # => '{"report":{"branches":{"open":{"portable":"dry-monads.portable/v1",
      #   #    "kind":"failure","monad":"Dry::Monads::Result::Failure",
      #   #    "path":"/report/branches/open",
      #   #    "error":{"type":"MyService::RetryableError","code":"TICKET_RETRYABLE",
      #   #    "category":"retryable","message":"...","cause":{...}}}}}}'
      #
      # Unregistered exceptions keep a stable `category` of `"unknown"` and a
      # `code` of `nil`; their class name is always published as `type`.
      #
      # @api public
      module Portable
        # Marker key carried by every projected monad container.
        MARKER_KEY = "portable"

        # Wire format version of container descriptors.
        FORMAT = "dry-monads.portable/v1"

        # Stable category used for exception classes without a registration.
        UNKNOWN_CATEGORY = "unknown"

        # Category used when a registration does not declare one.
        DEFAULT_CATEGORY = "error"

        # A Ruby-side reconstruction of a projected exception.
        #
        # The portable format is a projection, not a serialization of the original
        # exception object. `#load` rebuilds failure payloads as `PortableError`
        # carriers that preserve the published code, category, type and cause
        # chain, while the live exception in the original `Result` stays untouched.
        #
        # @api public
        class PortableError < ::StandardError
          # @return [String, nil] registered error code
          attr_reader :code

          # @return [String] stable error category
          attr_reader :category

          # @return [String] original exception class name
          attr_reader :error_type

          # @return [PortableError, nil] projected cause chain
          attr_reader :portable_cause

          def initialize(message, code: nil, category: UNKNOWN_CATEGORY, type: nil, portable_cause: nil)
            super(message.to_s)
            @code = code
            @category = category || UNKNOWN_CATEGORY
            @error_type = type
            @portable_cause = portable_cause
          end
        end

        # Maps exception classes (and their ancestors) to stable wire codes and
        # categories. Two services can share a registry or build a coder-local one.
        #
        # @api public
        class Registry
          # @api private
          Entry = Struct.new(:code, :category, :error_class, keyword_init: true)

          def initialize
            @entries = {}
            @mutex = ::Mutex.new
          end

          # Registers the portable code (and optional category) for an exception
          # class or a class name string. Subclasses resolve through their
          # superclass chain, so registering `StandardError` covers unregistered
          # standard exceptions as a last resort.
          #
          # @param error_class [Class, String] exception class or its name
          # @param code [#to_s] stable, peer-visible error code
          # @param category [#to_s] stable category, defaults to `"error"`
          # @return [Registry] self
          def register(error_class, code:, category: DEFAULT_CATEGORY)
            entry = Entry.new(code: code.to_s, category: category.to_s, error_class: error_class)

            @mutex.synchronize do
              if error_class.is_a?(Class)
                @entries[error_class] = entry
                @entries[error_class.name] = entry if error_class.name
              else
                @entries[error_class.to_s] = entry
              end
            end

            self
          end

          # @param error [Exception]
          # @return [Entry, nil]
          def entry_for(error)
            klass = error.class

            while klass.is_a?(Class)
              entry = @entries[klass] || (@entries[klass.name] if klass.name)
              return entry if entry

              klass = klass.superclass
            end

            nil
          end

          # @param error [Exception]
          # @return [String, nil]
          def code_for(error) = entry_for(error)&.code

          # @param error [Exception]
          # @return [String]
          def category_for(error) = entry_for(error)&.category || UNKNOWN_CATEGORY

          # @return [void]
          def clear!
            @mutex.synchronize { @entries.clear }
          end
        end

        class << self
          # Global registry used by {register_error} and by
          # `Dry::Monads.json_coder(portable: true)` without a registry.
          #
          # @return [Registry]
          def registry
            @registry ||= Registry.new
          end

          # Registers an error code on the global registry.
          #
          # @see Registry#register
          # @return [Registry]
          def register_error(error_class, code:, category: DEFAULT_CATEGORY)
            registry.register(error_class, code: code, category: category)
          end

          # Projects an arbitrary Ruby value into plain JSON data with portable
          # monad descriptors at their logical positions.
          #
          # @param value [Object] report root
          # @param registry [Registry] code registry
          # @return [Hash, Array, String, nil, true, false, Numeric]
          def encode(value, registry: self.registry)
            Encoder.new(registry).call(value, "")
          end

          # Rebuilds Dry::Monads containers from a portable document produced by
          # {encode} (or parsed from its JSON).
          #
          # @param data [Hash, Array, Object] parsed JSON value
          # @return [Object]
          def decode(data)
            Decoder.call(data)
          end

          # Writes a portable document as a JSON string using only the standard
          # library JSON generator.
          #
          # @return [String]
          def dump(value, registry: self.registry)
            ::JSON.generate(encode(value, registry: registry))
          end

          # Reads a portable JSON document back into Dry::Monads containers.
          #
          # @param source [String] JSON document
          # @return [Object]
          def load(source, registry: self.registry)
            decode(::JSON.parse(source))
          end

          # Builds a coder-like object exposing `#dump` and `#load`.
          #
          # @see Dry::Monads.json_coder
          # @return [Coder]
          def coder(registry: nil, as_json: nil, on_load: nil, **options)
            Coder.new(
              portable_registry: registry,
              as_json: as_json,
              on_load: on_load,
              **options
            )
          end
        end

        # Called by `JSON::Coder` for every parsed value, innermost first.
        #
        # @api private
        ON_LOAD = lambda { |value|
          value.is_a?(::Hash) && value[MARKER_KEY] == FORMAT ? Decoder.build_container(value) : value
        }.freeze

        # Generates the portable plain-data projection.
        #
        # @api private
        class Encoder
          def initialize(registry)
            @registry = registry
          end

          def call(value, path)
            encode(value, path)
          end

          private

          def encode(value, path)
            case value
            when Dry::Monads::Result::Success
              success_descriptor(value, path, value.value!)
            when Dry::Monads::Result::Failure
              encode_result_failure(value, path)
            when Dry::Monads::Try::Value
              encode_try_value(value, path)
            when Dry::Monads::Try::Error
              encode_try_error(value, path)
            when Dry::Monads::Maybe::Some
              success_descriptor(value, path, value.value!)
            when Dry::Monads::Maybe::None
              empty_descriptor(path)
            when ::Exception
              error_info(value, [])
            when ::Hash
              encode_hash(value, path)
            when ::Array
              encode_array(value, path)
            else
              value
            end
          end

          def encode_result_failure(failure, path)
            payload = failure.failure

            if payload.is_a?(::Exception)
              failure_descriptor(
                Dry::Monads::Result::Failure.name, path,
                error: error_info(payload, [])
              )
            else
              failure_descriptor(
                Dry::Monads::Result::Failure.name, path,
                value: encode(payload, child_path(path, "value"))
              )
            end
          end

          def encode_try_value(value, path)
            descriptor = success_descriptor(value, path, value.value!)
            descriptor["catchable"] = Array(value.catchable).map { |klass|
              klass.respond_to?(:name) ? klass.name : klass.to_s
            }
            descriptor
          end

          def encode_try_error(error, path)
            failure_descriptor(
              Dry::Monads::Try::Error.name, path,
              error: error_info(error.exception, [])
            )
          end

          def success_descriptor(monad, path, inner_value)
            {
              MARKER_KEY => FORMAT,
              "kind" => "success",
              "monad" => monad.class.name,
              "path" => path,
              "value" => encode(inner_value, child_path(path, "value"))
            }
          end

          def failure_descriptor(monad_name, path, error: nil, value: nil)
            descriptor = {
              MARKER_KEY => FORMAT,
              "kind" => "failure",
              "monad" => monad_name,
              "path" => path
            }
            descriptor["error"] = error unless error.nil?
            descriptor["value"] = value if !error || !value.nil?
            descriptor
          end

          def empty_descriptor(path)
            {
              MARKER_KEY => FORMAT,
              "kind" => "empty",
              "monad" => Dry::Monads::Maybe::None.name,
              "path" => path,
              "value" => nil
            }
          end

          def error_info(exception, seen)
            return cyclic_error_info(exception) if seen.include?(exception.object_id)

            seen << exception.object_id
            entry = @registry.entry_for(exception)

            info = {
              "type" => exception.class.name,
              "code" => entry&.code,
              "category" => entry&.category || UNKNOWN_CATEGORY,
              "message" => exception.message.to_s
            }

            cause = exception.cause
            if cause.is_a?(::Exception)
              info["cause"] = error_info(cause, seen)
            end

            info
          end

          def cyclic_error_info(exception)
            {
              "type" => exception.class.name,
              "code" => @registry.code_for(exception),
              "category" => @registry.category_for(exception),
              "message" => exception.message.to_s,
              "cause" => nil,
              "cyclic" => true
            }
          end

          def encode_hash(hash, path)
            hash.each_with_object({}) do |(key, val), out|
              segment = key.is_a?(::String) ? key : key.to_s
              out[segment] = encode(val, child_path(path, segment))
            end
          end

          def encode_array(array, path)
            array.each_with_index.map do |item, index|
              encode(item, child_path(path, index.to_s))
            end
          end

          # Builds an RFC 6901 JSON Pointer segment. The root pointer is `""`.
          def child_path(path, segment)
            "#{path}/#{segment.to_s.gsub("~", "~0").gsub("/", "~1")}"
          end
        end

        # Rebuilds Dry::Monads containers from projected descriptor hashes.
        #
        # @api private
        module Decoder
          module_function

          # Bottom-up decode used by {Portable.decode}.
          def call(value)
            case value
            when ::Array
              value.map { |item| call(item) }
            when ::Hash
              children = value.transform_values { |child| call(child) }
              return build_container(children) if children[MARKER_KEY] == FORMAT

              children
            else
              value
            end
          end

          # Rebuilds a single descriptor. Values nested inside it have already
          # been rebuilt by `JSON::Coder` (innermost first) when used via
          # {Portable::ON_LOAD}.
          def build_container(descriptor)
            case descriptor["kind"]
            when "success" then build_success(descriptor)
            when "failure" then build_failure(descriptor)
            when "empty" then Dry::Monads::Maybe::None.instance
            else descriptor
            end
          end

          def build_success(descriptor)
            inner = descriptor["value"]

            case descriptor["monad"]
            when Dry::Monads::Try::Value.name
              catchable = Array(descriptor["catchable"]).filter_map { |name| safe_const_get(name) }
              exceptions = catchable.empty? ? [::StandardError] : catchable
              Dry::Monads::Try::Value.new(exceptions, inner)
            when Dry::Monads::Maybe::Some.name
              Dry::Monads::Maybe::Some.new(inner)
            else
              Dry::Monads::Result::Success.new(inner)
            end
          end

          def build_failure(descriptor)
            payload =
              if descriptor["error"].is_a?(::Hash)
                build_error(descriptor["error"])
              else
                descriptor["value"]
              end

            if descriptor["monad"] == Dry::Monads::Try::Error.name
              Dry::Monads::Try::Error.new(payload)
            else
              Dry::Monads::Result::Failure.new(payload)
            end
          end

          def build_error(hash)
            cause = hash["cause"].is_a?(::Hash) ? build_error(hash["cause"]) : nil

            PortableError.new(
              hash["message"],
              code: hash["code"],
              category: hash["category"] || UNKNOWN_CATEGORY,
              type: hash["type"],
              portable_cause: cause
            )
          end

          def safe_const_get(name)
            ::Object.const_get(name)
          rescue ::NameError
            nil
          end
        end

        # Coder-compatible entry returned by `Dry::Monads.json_coder(portable: true)`.
        #
        # The projection is performed as a path-aware tree walk before JSON
        # generation, while the final `JSON::Coder` still runs user `as_json:` /
        # `on_load:` callbacks and accepts the usual coder options.
        #
        # @api public
        class Coder
          def initialize(portable_registry: nil, as_json: nil, on_load: nil, **options)
            @registry = portable_registry || Portable.registry

            load_callback = ON_LOAD
            load_callback = load_callback >> on_load if on_load

            @json_coder = ::JSON::Coder.new(on_load: load_callback, **options) do |object, as_key|
              as_json ? as_json.call(object, as_key) : object
            end
          end

          # Writes `object` as a portable JSON document.
          #
          # @param object [Object] report root
          # @return [String]
          def dump(object)
            projected = Encoder.new(@registry).call(object, "")
            @json_coder.dump(projected)
          end

          # Reads a portable JSON document back into Dry::Monads containers.
          #
          # @param source [String] JSON document
          # @return [Object]
          def load(source)
            @json_coder.load(source)
          end
        end
      end
    end

    # Public shortcut for the portable representation layer.
    #
    # @see JSONCoder::Portable
    JSONPortable = JSONCoder::Portable
  end
end
