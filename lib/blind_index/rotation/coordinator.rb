module BlindIndex
  module Rotation
    # Binds the three approved channels of a rotation to the same FieldRef and
    # generation registry:
    #
    # 1. Model write channel  - +write_field+ always computes with the active
    #    generation pin and updates the revision together with the index.
    # 2. Batch backfill       - SafeBackfill opens one frozen pin per batch and
    #    uses conditional writes (see Backfill).
    # 3. Read channels        - +read_active+ uses the current pin and only
    #    returns rows whose index agrees with the present field value;
    #    +read_legacy+ serves confirmed old-generation indexes while the
    #    compatibility window is open.
    class Coordinator
      attr_reader :registry, :store, :logger

      def initialize(registry:, store:, logger: NullLogger.new)
        @registry = registry
        @store = store
        @logger = logger
      end

      # Approved model write path for a fictional (or adapter-backed) record.
      def write_field(id, value)
        pin = registry.active_pin
        raise ChannelClosed, "No active key generation for #{registry.field.log_id}" unless pin

        revision = store.mutate_field!(id, value)
        index = pin.compute(value)
        store.write_index!(id, pin.generation_id, index, key_ref: pin.key_ref)

        logger.event(
          "model_write",
          field: registry.field.log_id,
          id: id,
          generation: pin.generation_id,
          key_ref: pin.key_ref,
          revision: revision
        )

        WriteReceipt.new(
          id: id,
          generation_id: pin.generation_id,
          key_ref: pin.key_ref,
          revision: revision
        )
      end

      # Creates a record in its already-committed historical state and installs
      # the index for an existing generation (used to seed the double with the
      # old-generation indexes the compatibility window must keep serving).
      def seed_record(id, value, generation_id: 1)
        pin = registry.pin(generation_id)
        store.add_record(id: id, value: value, revision: 1)
        index = pin.compute(value)
        store.write_index!(id, pin.generation_id, index, key_ref: pin.key_ref)

        logger.event(
          "seed_write",
          field: registry.field.log_id,
          id: id,
          generation: pin.generation_id,
          key_ref: pin.key_ref,
          revision: 1
        )

        WriteReceipt.new(id: id, generation_id: pin.generation_id, key_ref: pin.key_ref, revision: 1)
      end

      # New read channel: pinned to the active generation used by current
      # writes. Results are additionally verified against each record's current
      # field value, so a stale or superseded index can never produce a hit.
      def read_active(value)
        pin = registry.active_pin
        raise ChannelClosed, "No active read generation for #{registry.field.log_id}" unless pin

        query(pin, value, channel: :active)
      end

      # Approved legacy read channel for a retired generation still inside its
      # compatibility window. It queries the confirmed old index slot only;
      # it never computes with the new key and never touches current slots.
      # +matches+ is the authoritative legacy answer (the confirmed old index);
      # +current_matches+ separately flags rows whose field has not moved.
      def read_legacy(value, generation_id: nil)
        generation_id = generation_id || registry.legacy_pins.first&.generation_id
        raise ChannelClosed, "No approved legacy generation for #{registry.field.log_id}" if generation_id.nil?

        generation_id = generation_id.to_i
        unless registry.legacy_window_open?(generation_id)
          raise ChannelClosed,
                "Legacy read channel for #{registry.field.log_id} generation #{generation_id} is closed"
        end

        query(registry.pin(generation_id), value, channel: :legacy)
      end

      # True when the stored index for +pin+'s generation equals the index the
      # record's present field value would produce under that pin.
      def index_matches_current_value?(id, pin)
        stored = store.index_for(id, pin.generation_id)
        return false if stored.nil?

        current = store.snapshot(id).value
        stored == pin.compute(current)
      end

      private

      def query(pin, value, channel:)
        index = pin.compute(value)
        matches = store.find_ids_by_index(pin.generation_id, index)
        current_matches = matches.select { |id| index_matches_current_value?(id, pin) }

        logger.event(
          "read_query",
          channel: channel,
          field: pin.field.log_id,
          generation: pin.generation_id,
          key_ref: pin.key_ref,
          hits: matches.size,
          verified_hits: current_matches.size
        )

        QueryResult.new(
          channel: channel,
          pin: pin,
          matches: matches,
          current_matches: current_matches
        )
      end
    end
  end
end
