module BlindIndex
  module Rotation
    # Tracks the key generations approved for one FieldRef.
    #
    # - The active generation is the pin used by model writes and the new read
    #   channel after cutover.
    # - Previous generations stay in the legacy read compatibility window and
    #   remain queryable through the approved legacy channel until closed.
    #
    # Switching the active generation never mutates Pins already handed to a
    # running batch; each BatchReport records the single generation its batch
    # was pinned to.
    class Registry
      attr_reader :field

      def initialize(field, logger: NullLogger.new)
        @field = field
        @logger = logger
        @generations = {}
        @active_id = nil
        @legacy_windows = {}
        @mutex = Mutex.new
      end

      def add_generation(id:, key: nil, master_key: nil, **options)
        generation = Generation.new(
          id: id,
          key: key,
          master_key: master_key,
          field: field,
          **options
        )
        synchronize do
          raise ArgumentError, "Duplicate generation #{id} for #{field.log_id}" if @generations.key?(generation.id)
          @generations[generation.id] = generation
        end
        generation
      end

      def generation(id)
        @generations[id.to_i] || raise(ArgumentError, "Unknown generation #{id}")
      end

      def active_generation
        synchronize { @active_id && @generations[@active_id] }
      end

      def active_pin
        generation = active_generation
        generation && Pin.new(field: field, generation: generation)
      end

      def pin(id)
        Pin.new(field: field, generation: generation(id))
      end

      # Cuts the active write/read pin over to +id+. The previous active
      # generation enters the legacy compatibility window.
      def activate!(id, legacy_expires_at: nil)
        id = id.to_i
        synchronize do
          raise ArgumentError, "Unknown generation #{id}" unless @generations.key?(id)

          previous_id = @active_id
          @active_id = id
          if previous_id && previous_id != id
            @legacy_windows[previous_id] = {opened_at: Time.now.utc, expires_at: legacy_expires_at}
          end

          @logger.event(
            "generation_activated",
            field: field.log_id,
            from: previous_id || "-",
            to: id,
            generation: id,
            key_ref: @generations[id].key_ref
          )
          Pin.new(field: field, generation: @generations[id])
        end
      end

      def approve_legacy!(id, expires_at: nil)
        id = id.to_i
        synchronize do
          raise ArgumentError, "Unknown generation #{id}" unless @generations.key?(id)
          @legacy_windows[id] = {opened_at: Time.now.utc, expires_at: expires_at}
          @logger.event("legacy_window_opened", field: field.log_id, generation: id, key_ref: @generations[id].key_ref)
        end
      end

      def close_legacy_window!(id)
        id = id.to_i
        synchronize do
          existed = @legacy_windows.delete(id)
          @logger.event("legacy_window_closed", field: field.log_id, generation: id) if existed
          existed ? true : false
        end
      end

      def legacy_window_open?(id)
        entry = synchronize { @legacy_windows[id.to_i] }
        return false unless entry

        expires_at = entry[:expires_at]
        expires_at.nil? || Time.now.utc < expires_at
      end

      # Pins currently approved for legacy reads, oldest first.
      def legacy_pins
        synchronize do
          @legacy_windows.keys.sort.select { |id| window_open_locked?(id) }
        end.map { |id| Pin.new(field: field, generation: @generations[id]) }
      end

      def approved_generation_id?(id)
        id = id.to_i
        id == @active_id || legacy_window_open?(id)
      end

      def generation_ids
        synchronize { @generations.keys.sort }
      end

      private

      def synchronize(&block)
        @mutex.synchronize(&block)
      end

      def window_open_locked?(id)
        entry = @legacy_windows[id]
        return false unless entry

        expires_at = entry[:expires_at]
        expires_at.nil? || Time.now.utc < expires_at
      end
    end
  end
end
