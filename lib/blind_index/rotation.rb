require_relative "rotation/field_ref"
require_relative "rotation/generation"
require_relative "rotation/pin"
require_relative "rotation/safe_logger"
require_relative "rotation/store"
require_relative "rotation/report"
require_relative "rotation/registry"
require_relative "rotation/coordinator"
require_relative "rotation/backfill"
require_relative "rotation/pause_gate"

module BlindIndex
  # Generation-pinned key rotation safety layer.
  #
  # See docs/key-rotation-safety.md and examples/rotation_rehearsal.rb for the
  # end-to-end pausable-record-double rehearsal.
  module Rotation
    # Builds the usual wiring for a field rotation over the local record
    # double: one FieldRef, a Registry with the given generations, a
    # MemoryRecordStore seeded with +records+, a SafeLogger and a Coordinator.
    #
    # +generations+ is a hash of generation id => key (hex or binary) or
    # +:derive+ to derive the key from BlindIndex's master key via
    # KeyGenerator with the generation-specific index attribute label.
    def self.build(field_table:, field_attribute:, bidx_attribute: nil,
                    generations:, active: nil, records: [], logger: nil,
                    index_options: {})
      field = FieldRef.new(
        table: field_table,
        attribute: field_attribute,
        bidx_attribute: bidx_attribute,
        index_options: index_options
      )
      logger ||= SafeLogger.new
      registry = Registry.new(field, logger: logger)

      generations.each do |generation_id, key|
        options = {}
        if key == :derive
          options[:master_key] = BlindIndex.master_key
        else
          options[:key] = key
        end
        registry.add_generation(id: generation_id, **options)
      end

      registry.activate!(active || generations.keys.min) if active || generations.any?

      store = MemoryRecordStore.new(records)
      coordinator = Coordinator.new(registry: registry, store: store, logger: logger)

      Wiring.new(field: field, registry: registry, store: store,
                 coordinator: coordinator, logger: logger)
    end

    Wiring = Struct.new(:field, :registry, :store, :coordinator, :logger) do
      def backfill_target(generation_id)
        registry.pin(generation_id)
      end

      def run_backfill(generation_id, batch_size:, on_batch_read: nil)
        backfill = SafeBackfill.new(
          coordinator: coordinator,
          pin: registry.pin(generation_id),
          batch_size: batch_size,
          logger: logger,
          on_batch_read: on_batch_read
        )
        backfill.perform
      end
    end

    # Returns a key provider suitable for the +key:+ option of
    # +BlindIndex::Model#blind_index+. With +generation: :active+ (default)
    # every model write resolves the registry's current generation pin, so
    # the model write channel is fixed to the same generation the cutover
    # approved. Pass an explicit generation id to pin a declaration to one
    # generation (for example a legacy read-side declaration).
    def self.model_key_provider(registry, generation: :active)
      -> do
        pin = generation == :active ? registry.active_pin : registry.pin(generation)
        pin.key
      end
    end
  end
end
