# frozen_string_literal: true

module Rack
  class Attack
    class Cache
      attr_accessor :prefix
      attr_reader :last_epoch_time

      def self.default_store
        if Object.const_defined?(:Rails) && Rails.respond_to?(:cache)
          ::Rails.cache
        end
      end

      def initialize(store: self.class.default_store)
        self.store = store
        @prefix = 'rack::attack'
      end

      attr_reader :store

      def store=(store)
        @store =
          if (proxy = BaseProxy.lookup(store))
            proxy.new(store)
          else
            store
          end
        if @store
          check_store_methods_presence(:read, :write, :delete, :increment)
        end
      end

      def count(unprefixed_key, period)
        key, expires_in = key_and_expiry(unprefixed_key, period)
        do_count(key, expires_in)
      end

      def read(unprefixed_key)
        raise Rack::Attack::MissingStoreError if store.nil?

        store.read("#{prefix}:#{unprefixed_key}")
      end

      def write(unprefixed_key, value, expires_in)
        raise Rack::Attack::MissingStoreError if store.nil?

        store.write("#{prefix}:#{unprefixed_key}", value, expires_in: expires_in)
      end

      def reset_count(unprefixed_key, period)
        key, _ = key_and_expiry(unprefixed_key, period)
        store.delete(key)
      end

      def delete(unprefixed_key)
        store.delete("#{prefix}:#{unprefixed_key}")
      end

      def reset!
        if store.respond_to?(:delete_matched)
          store.delete_matched(/#{prefix}*/)
        else
          raise(
            Rack::Attack::IncompatibleStoreError,
            "Configured store #{store.class.name} doesn't respond to #delete_matched method"
          )
        end
      end

      # A scoped cleanup plan. Captures the observed state token of every
      # in-scope entry whose retention had expired at planning time, so a
      # later execution can tell observed expired state apart from state
      # that became valid again in the meantime.
      class CleanupPlan
        attr_reader :candidates

        def initialize(candidates)
          @candidates = candidates
        end

        def empty?
          candidates.empty?
        end
      end

      # Outcome of executing a CleanupPlan.
      #
      # +deleted+   entries actually deleted by this run.
      # +preserved+ entries that still existed but whose state had changed
      #             since observation (e.g. refreshed by another worker),
      #             and were therefore kept.
      class CleanupResult
        attr_reader :deleted, :preserved

        def initialize(deleted:, preserved:)
          @deleted = deleted
          @preserved = preserved
        end
      end

      # Observes the entries for the given scope of unprefixed keys and plans
      # deletion of those whose retention has expired. Entries that are still
      # valid are never planned for deletion.
      def plan_cleanup(unprefixed_keys)
        raise Rack::Attack::MissingStoreError if store.nil?
        check_cleanup_support!

        candidates = {}
        Array(unprefixed_keys).each do |unprefixed_key|
          key = "#{prefix}:#{unprefixed_key}"
          entry = read_entry(key)
          candidates[key] = entry_token(entry) if entry && entry.expired?
        end
        CleanupPlan.new(candidates)
      end

      # Deletes planned entries only while their state is provably unchanged
      # since observation. A plan may be taken before a normal new request
      # forms fresh state on a planned key; such entries are preserved.
      def execute_cleanup(plan)
        raise Rack::Attack::MissingStoreError if store.nil?
        check_cleanup_support!

        deleted = []
        preserved = []
        plan.candidates.each do |key, token|
          entry = read_entry(key)
          if entry && entry_token(entry) == token
            delete_entry(key)
            deleted << key
          elsif entry
            preserved << key
          end
        end
        CleanupResult.new(deleted: deleted, preserved: preserved)
      end

      private

      def check_cleanup_support!
        unless store.respond_to?(:read_entry, true) && store.respond_to?(:delete_entry, true)
          raise(
            Rack::Attack::IncompatibleStoreError,
            "Configured store #{store.class.name} cannot prove cached state is unchanged; " \
            "scoped cleanup requires a record store exposing #read_entry and #delete_entry"
          )
        end
      end

      def read_entry(key)
        store.send(:read_entry, normalize_key(key))
      end

      def delete_entry(key)
        store.send(:delete_entry, normalize_key(key))
      end

      def normalize_key(key)
        if store.respond_to?(:normalize_key, true)
          store.send(:normalize_key, key, nil)
        else
          key
        end
      end

      def entry_token(entry)
        [entry.value, entry.expires_at]
      end

      def key_and_expiry(unprefixed_key, period)
        @last_epoch_time = Time.now.to_i
        # Add 1 to expires_in to avoid timing error: https://github.com/rack/rack-attack/pull/85
        expires_in = (period - (@last_epoch_time % period) + 1).to_i
        ["#{prefix}:#{(@last_epoch_time / period).to_i}:#{unprefixed_key}", expires_in]
      end

      def do_count(key, expires_in)
        raise Rack::Attack::MissingStoreError if store.nil?

        result = store.increment(key, 1, expires_in: expires_in)

        # NB: Some stores return nil when incrementing uninitialized values
        if result.nil?
          store.write(key, 1, expires_in: expires_in)
        end
        result || 1
      end

      def check_store_methods_presence(*method_names)
        missing = method_names.reject { |m| store.respond_to?(m) }
        unless missing.empty?
          missing = missing.map { |m| "##{m}" }.join(", ")
          warn "[rack-attack] Configured store #{store.class.name} doesn't respond to #{missing}"
        end
      end
    end
  end
end
