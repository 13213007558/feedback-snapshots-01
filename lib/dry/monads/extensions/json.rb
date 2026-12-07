# frozen_string_literal: true

require "json"

# Require json 2.15, the first version with everything this extension needs:
#
# - json 2.10 has `JSON::Coder`, but ignores the `on_load:` option
# - json 2.11 through 2.14 never pass the hash key flag to the `as_json` callback
#
# Both of these gaps are silent and may lead to incorrect serialization, so refuse to load instead.
if Gem::Version.new(::JSON::VERSION) < Gem::Version.new("2.15.0")
  raise "The Dry Monads :json extension needs json 2.15.0 or later, but json #{::JSON::VERSION} is loaded"
end

module Dry
  module Monads
    # Reads and writes monads as JSON via `JSON::Coder`.
    #
    # This replaces the old `json/add/dry/monads/maybe` file, no longer working from json 3.0, which
    # removed the whole `json/add` mechanism, so monads can no longer serialize via `JSON.dump` and
    # `JSON.load` globally. A coder does the same job locally, without patching anything.
    #
    # The wire format remains unchanged, so JSON written by older versions still loads.
    #
    # @example
    #   Dry::Monads.load_extensions(:json)
    #
    #   coder = Dry::Monads.json_coder
    #   coder.dump(Some(3)) # => %({"json_class":"Dry::Monads::Maybe::Some","value":3})
    #   coder.load(%({"json_class":"Dry::Monads::Maybe::Some","value":3})) # => Some(3)
    #
    # @api public
    module JSONCoder
      # Key used to tag a serialized monad.
      JSON_CLASS_KEY = "json_class"

      # Keys used by the restricted Failure envelope. They are prefixed so a public payload field
      # can never collide with them.
      PAYLOAD_CLASS_KEY = "payload_class"
      PUBLIC_FIELDS_KEY = "public_fields"
      REDACTED_KEY = "redacted"

      # Value of {JSON_CLASS_KEY} on a restricted Failure envelope.
      RESTRICTED_FAILURE_TAG = "Dry::Monads::RestrictedFailure"

      # Marker returned by {.restricted_json_coder} when a registered field holds no value.
      REDACTED_VALUE = "[REDACTED]".freeze

      # Builds the `as_json` callback for a coder.
      #
      # @param allowed_fields [Hash{Class => Array<Symbol>}, nil] when nil, monads are written in
      #   full. When given, Failures are redacted through this registry instead.
      # @return [Proc]
      # @api private
      def self.as_json(allowed_fields)
        lambda { |object, *|
          case object
          when RestrictedFailure
            {
              JSON_CLASS_KEY => RESTRICTED_FAILURE_TAG,
              PAYLOAD_CLASS_KEY => object.payload_class,
              PUBLIC_FIELDS_KEY => object.public_fields,
              REDACTED_KEY => object.redacted?
            }
          when Maybe
            {JSON_CLASS_KEY => object.class.name, "value" => object.none? ? nil : object.value!}
          when Result::Success
            {JSON_CLASS_KEY => Result::Success.name, "value" => object.value!}
          when Result::Failure
            if allowed_fields
              restricted_failure(object.failure, allowed_fields)
            else
              {JSON_CLASS_KEY => Result::Failure.name, "value" => object.failure}
            end
          else
            object
          end
        }
      end

      # Builds the `on_load` callback for a coder.
      #
      # @param restricted [Boolean] whether restricted Failure envelopes become
      #   {RestrictedFailure} summaries. In every mode, envelopes this coder does not recognize are
      #   left as plain Hashes instead of being turned into monads.
      # @return [Proc]
      # @api private
      def self.on_load(restricted:)
        lambda { |value|
          next value unless value.is_a?(::Hash) && value.key?(JSON_CLASS_KEY)

          case value[JSON_CLASS_KEY]
          when Maybe::Some.name then Maybe::Some.new(value["value"])
          when Maybe::None.name then Maybe::None.instance
          when Result::Success.name then Result::Success.new(value["value"])
          when Result::Failure.name then Result::Failure.new(value["value"])
          when RESTRICTED_FAILURE_TAG
            if restricted
              RestrictedFailure.new(
                value[PAYLOAD_CLASS_KEY],
                value[PUBLIC_FIELDS_KEY] || {},
                value.fetch(REDACTED_KEY, true)
              )
            else
              value
            end
          else
            value
          end
        }
      end

      # Turns a Failure payload into its restricted, JSON-native envelope.
      #
      # @return [Hash]
      # @api private
      def self.restricted_failure(payload, allowed_fields)
        registered = allowed_fields.find { |klass, _| payload.is_a?(klass) }

        unless registered
          return {
            JSON_CLASS_KEY => RESTRICTED_FAILURE_TAG,
            PAYLOAD_CLASS_KEY => payload.class.name,
            PUBLIC_FIELDS_KEY => {},
            REDACTED_KEY => true
          }
        end

        fields = registered.last.to_h { |name|
          [name.to_s, public_value(payload.public_send(name))]
        }

        {
          JSON_CLASS_KEY => RESTRICTED_FAILURE_TAG,
          PAYLOAD_CLASS_KEY => payload.class.name,
          PUBLIC_FIELDS_KEY => fields,
          REDACTED_KEY => true
        }
      end

      # Redacts one registered field value. Nested monads are walked by the generator itself, so
      # only plain, JSON-safe values pass through unchanged.
      #
      # @return [Object]
      # @api private
      def self.public_value(value)
        case value
        when nil, true, false, Integer, Float, String, Symbol, Array, Hash
          value
        else
          REDACTED_VALUE
        end
      end
    end

    # Returns a coder that reads and writes monads in full.
    #
    # The dump round-trips {Maybe} and {Result} monads, including a Failure's business object, so
    # this coder is for restoring application state inside a trusted boundary. Anything the
    # restricted coder redacted stays a plain Hash on load: a shared, restricted file can never
    # silently turn back into a Failure.
    #
    # Unknown objects raise `JSON::GeneratorError`.
    #
    # A `JSON::Coder` is frozen on creation, so you cannot add monad support to an existing coder.
    # Build your coder here instead: provide `as_json:` to write your own types, and `on_load:` to
    # read them back. Both will run after the monad callbacks, and both see every value, so pass
    # through anything you do not recognize.
    #
    # @example a coder that reads and writes monads and times
    #   coder = Dry::Monads.json_coder(
    #     as_json: ->(object, *) {
    #       object.is_a?(Time) ? {"json_class" => "Time", "value" => object.iso8601} : object
    #     },
    #     on_load: ->(value) {
    #       if value.is_a?(Hash) && value["json_class"] == "Time"
    #         Time.iso8601(value["value"])
    #       else
    #         value
    #       end
    #     }
    #   )
    #
    #   coder.dump(Some(Time.utc(2026)))
    #   # => %({"json_class":"Dry::Monads::Maybe::Some","value":{"json_class":"Time","value":"2026-01-01T00:00:00Z"}})
    #
    # Monads nest inside your types and the other way around, because the generator and the
    # parser walk the whole document and call both callbacks at every step.
    #
    # `as_json:` takes a second argument, which is `true` when the object is a hash key, and
    # `false` everywhere else. Use it if you write a type that can be a key, because for a key you
    # must return a String or a Symbol. Anything else raises `JSON::GeneratorError`:
    #
    #   as_json: ->(object, as_key) {
    #     next object unless object.is_a?(Time)
    #     as_key ? object.iso8601 : {"json_class" => "Time", "value" => object.iso8601}
    #   }
    #
    # Even if you don't need this argument, your lambda must accept it (as in `->(object, *)`), or
    # you will see an `ArgumentError` on the first dump.
    #
    # @param as_json [#call, nil] runs on every object the generator cannot write natively, after
    #   the monad callback
    # @param on_load [#call, nil] runs on every parsed value, after the monad callback
    # @param options [Hash] passed on to `JSON::Coder.new`
    # @return [JSON::Coder]
    #
    # @api public
    def self.json_coder(as_json: nil, on_load: nil, **options, &block)
      build_coder(
        JSONCoder.as_json(nil),
        JSONCoder.on_load(restricted: false),
        as_json: as_json,
        on_load: on_load,
        **options,
        &block
      )
    end

    # Returns a coder for handoff to readers without access to Failure business objects.
    #
    # Success and Maybe monads keep their normal tagged shape. A Failure is replaced by a
    # restricted envelope: it names the payload class and only the fields registered in
    # `allowed_fields`, and withholds everything else. On load the envelope becomes a
    # {RestrictedFailure} summary, never a {Result::Failure}, so the original business state cannot
    # be recovered from the JSON.
    #
    # The registry maps a payload class to the reader methods whose results are safe to share.
    # Subclasses match their registered ancestors. A payload with no registered class shares no
    # fields at all, only its class name. A registered value that is not JSON-native is replaced by
    # {JSONCoder::REDACTED_VALUE}.
    #
    # @example
    #   PaymentError = Struct.new(:code, :cardholder, :internal_note)
    #
    #   coder = Dry::Monads.restricted_json_coder(allowed_fields: {PaymentError => %i[code]})
    #   coder.dump(Failure(PaymentError.new(:declined, "Ada Lovelace", "retry queue #4")))
    #   # => %({"json_class":"Dry::Monads::RestrictedFailure","payload_class":"PaymentError",
    #   #      "public_fields":{"code":"declined"},"redacted":true})
    #
    #   coder.load(_1) # => RestrictedFailure("PaymentError", {"code" => "declined"})
    #
    # @param allowed_fields [Hash{Class => Array<Symbol, String>}] payload classes and their
    #   publicly shareable fields
    # @param as_json [#call, nil] runs on every object the generator cannot write natively, after
    #   the monad callback
    # @param on_load [#call, nil] runs on every parsed value, after the monad callback
    # @param options [Hash] passed on to `JSON::Coder.new`
    # @return [JSON::Coder]
    #
    # @api public
    def self.restricted_json_coder(allowed_fields:, as_json: nil, on_load: nil, **options, &block)
      allowed_fields.each_key do |klass|
        unless klass.is_a?(::Class)
          raise ArgumentError, "allowed_fields keys must be classes, got #{klass.inspect}"
        end
      end

      build_coder(
        JSONCoder.as_json(allowed_fields),
        JSONCoder.on_load(restricted: true),
        as_json: as_json,
        on_load: on_load,
        **options,
        &block
      )
    end

    # @api private
    def self.build_coder(monad_as_json, monad_on_load, as_json:, on_load:, **options, &block)
      # `JSON::Coder.new` takes its `as_json` callback as a block. We've opted to make it an keyword
      # argument for consistency alongside `on_load:`.
      #
      # A user familiar with `JSON::Coder` may provide a block, so raise an error just in case.
      raise ArgumentError, "pass the as_json callback as `as_json:`, not as a block" if block

      ::JSON::Coder.new(
        on_load: on_load ? monad_on_load >> on_load : monad_on_load,
        **options
      ) do |object, as_key|
        json = monad_as_json.call(object, as_key)
        as_json ? as_json.call(json, as_key) : json
      end
    end
  end
end
