# frozen_string_literal: true

require 'json'

module Rack
  class Attack
    # Persists one entry per layered quota attempt. Entries are addressed by an
    # opaque ref derived from the caller token and the resolved layer
    # discriminators, so the same token cannot replay another tenant's receipt.
    #
    # Only pending entries are indexed. Settled receipts stay reachable by ref
    # for the duration of their TTL, which is what makes caller retries
    # idempotent without making every successful request pay for index growth.
    class QuotaLedger
      INDEX_TTL = 30 * 24 * 60 * 60

      attr_reader :cache

      def initialize(cache = Rack::Attack.cache)
        raise Rack::Attack::MissingStoreError if cache.nil? || cache.store.nil?

        @cache = cache
      end

      def read(throttle, ref)
        raw = cache.read(entry_key(throttle, ref))
        return nil if raw.nil?

        parsed = JSON.parse(raw)
        parsed.is_a?(Hash) ? parsed : nil
      rescue JSON::ParserError
        nil
      end

      def write(entry)
        ttl = [entry.fetch('expires_at').to_i - Time.now.to_i, 1].max
        cache.write(entry_key(entry.fetch('throttle'), entry.fetch('ref')), JSON.generate(entry), ttl)
        entry
      end

      def create(entry, index: true)
        write(entry)
        index_ref(entry.fetch('throttle'), entry.fetch('ref')) if index
        entry
      end

      def delete(throttle, ref)
        cache.delete(entry_key(throttle, ref))
        unindex(throttle, ref)
      end

      def refs(throttle)
        raw = cache.read(index_key(throttle))
        return [] if raw.nil?

        parsed = JSON.parse(raw)
        parsed.is_a?(Array) ? parsed : []
      rescue JSON::ParserError
        []
      end

      def replace_index(throttle, refs)
        refs = refs.uniq
        if refs.empty?
          cache.delete(index_key(throttle))
        else
          cache.write(index_key(throttle), JSON.generate(refs), INDEX_TTL)
        end
      end

      def index_ref(throttle, ref)
        existing = refs(throttle)
        return if existing.include?(ref)

        replace_index(throttle, existing << ref)
      end

      def unindex(throttle, ref)
        existing = refs(throttle)
        return unless existing.include?(ref)

        replace_index(throttle, existing - [ref])
      end

      private

      def entry_key(throttle, ref)
        "quota:#{throttle}:#{ref}"
      end

      def index_key(throttle)
        "quota:#{throttle}:index"
      end
    end
  end
end
