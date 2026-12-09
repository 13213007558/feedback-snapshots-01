# frozen_string_literal: true

class Redis
  module DeviceCatalog
    # One effective device-catalog change.
    #
    # A commit is the durable unit the index synchronization reasons about: the
    # producer assigns a globally monotonic +version+ and a unique +id+, writes
    # the same JSON record to the immutable commit key
    # (<prefix>:commit:<id>) and to the device's current key
    # (<prefix>:device:<device_id>). Keyspace notifications only wake the
    # synchronizer; this record is the payload that makes application
    # idempotent and ordering explicit.
    #
    # Instances are deep-frozen value objects and safe to share between the
    # listener, applier and query threads.
    class Commit
      # @return [String] globally unique effective-commit identifier
      attr_reader :id
      # @return [String] device (catalog entity) this change belongs to
      attr_reader :device_id
      # @return [Integer] monotonic version; larger wins for the same device
      attr_reader :version
      # @return [String] catalog state after the change (e.g. +"online"+)
      attr_reader :state
      # @return [Hash, Array, nil] arbitrary change payload
      attr_reader :payload
      # @return [String, nil] label of the producer that emitted the record
      attr_reader :source_tag
      # @return [Float, nil] epoch seconds stamped by the producer before write
      attr_reader :written_at
      # @return [Boolean] whether this commit tombstones (removes) the device
      attr_reader :deleted

      # @param id [String]
      # @param device_id [String]
      # @param version [Integer]
      # @param state [String]
      # @param payload [Hash, Array, nil]
      # @param source_tag [String, nil]
      # @param written_at [Float, nil] epoch seconds
      # @param deleted [Boolean]
      def initialize(id:, device_id:, version:, state:, payload: nil,
                    source_tag: nil, written_at: nil, deleted: false)
        @id = id.to_s.freeze
        @device_id = device_id.to_s.freeze
        @version = Integer(version)
        @state = state.to_s.freeze
        @payload = deep_freeze(payload)
        @source_tag = source_tag.nil? ? nil : source_tag.to_s.freeze
        @written_at = written_at.nil? ? nil : Float(written_at)
        @deleted = deleted ? true : false
        freeze
      end

      # @param prefix [String]
      # @param id [String]
      # @return [String] the immutable per-commit record key
      def self.commit_key(prefix, id)
        "#{prefix}:#{SEGMENT_COMMIT}:#{id}"
      end

      # @param prefix [String]
      # @param device_id [String]
      # @return [String] the device's current-value key
      def self.device_key(prefix, device_id)
        "#{prefix}:#{SEGMENT_DEVICE}:#{device_id}"
      end

      # Classify a Redis key under +prefix+.
      #
      # @param prefix [String]
      # @param key [String]
      # @return [Array(Symbol, String), nil] +[:commit, id]+, +[:device, device_id]+
      #   or +nil+ for keys that are not catalog records
      def self.parse_key(prefix, key)
        raw = key.to_s
        head = "#{prefix}:"
        return nil unless raw.start_with?(head)

        rest = raw.byteslice(head.bytesize..)
        segment, ident = rest.to_s.split(":", 2)
        return nil if ident.nil? || ident.empty?

        case segment
        when SEGMENT_COMMIT then [:commit, ident]
        when SEGMENT_DEVICE then [:device, ident]
        end
      end

      # @param json [String]
      # @return [Commit]
      # @raise [ArgumentError] when the record lacks id/device/version/state
      def self.from_json(json)
        data = JSON.parse(json.to_s)
        raise ArgumentError, "commit record is not a JSON object" unless data.is_a?(Hash)

        new(
          id: data["id"] || data[:id],
          device_id: data["device_id"] || data["device"],
          version: data["version"],
          state: data["state"],
          payload: data["payload"],
          source_tag: data["source_tag"] || data["source"],
          written_at: data["written_at"],
          deleted: data["deleted"] == true
        )
      rescue JSON::ParserError => e
        raise ArgumentError, "invalid commit record JSON: #{e.message}"
      end

      # @return [Hash] JSON-serializable representation with string keys
      def to_h
        {
          "id" => id,
          "device_id" => device_id,
          "version" => version,
          "state" => state,
          "payload" => payload,
          "source_tag" => source_tag,
          "written_at" => written_at,
          "deleted" => deleted
        }
      end

      # @return [String]
      def to_json(*args)
        JSON.generate(to_h, *args)
      end

      # @param other [Commit]
      # @return [Boolean]
      def ==(other)
        other.is_a?(Commit) && other.id == id
      end
      alias eql? ==

      def hash
        id.hash
      end

      private

      SEGMENT_COMMIT = "commit"
      SEGMENT_DEVICE = "device"
      private_constant :SEGMENT_COMMIT, :SEGMENT_DEVICE

      def deep_freeze(value)
        case value
        when Hash
          value.each_with_object({}) { |(key, val), memo| memo[key.to_s.freeze] = deep_freeze(val) }.freeze
        when Array
          value.map { |item| deep_freeze(item) }.freeze
        when String
          value.dup.freeze
        else
          value
        end
      end
    end
  end
end
