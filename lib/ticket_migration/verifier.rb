# frozen_string_literal: true

module TicketMigration
  # Acceptance checks for a migration round trip. All assertions are anchored to
  # two authoritative signals named in the task:
  #
  #   * the server-side absolute expiry (PEXPIRETIME / its fake equivalent), and
  #   * the client-side receipts captured by {TicketStore}.
  #
  # Nothing here trusts client-computed TTLs; the deadline is always read back
  # from the server that currently owns the key.
  class Verifier
    Result = Struct.new(:checks, :failures, :max_abs_drift_ms, :drift_samples, keyword_init: true) do
      def ok?
        failures.empty?
      end
    end

    # @param migrator [Migrator]
    # @param writers [Array<Writer>] all writers whose failures must be zero
    # @param max_drift_ms [Integer] allowed absolute expiry divergence
    # @param now [Proc] clock returning authoritative ms for comparing live keys
    def initialize(migrator, writers: [], max_drift_ms: 100,
                   now: -> { migrator.source.backend.now_ms })
      @migrator = migrator
      @writers = writers
      @max_drift_ms = max_drift_ms
      @now = now
      @checks = 0
      @failures = []
      @drift = []
    end

    def verify(stores: [@migrator.source, @migrator.target])
      verify_no_client_failures
      verify_tombstones_never_revived(stores)
      verify_deadline_promises(stores)
      verify_cross_server_drift(stores)
      verify_receipts_match_server(stores)
      Result.new(checks: @checks, failures: @failures,
                 max_abs_drift_ms: @drift.map { |sample| sample[1] }.max.to_i,
                 drift_samples: @drift)
    end

    # Every writer must report zero unexpected failures. Tombstone rejections on
    # renew are expected (receipt.ok == false) and are not counted.
    def verify_no_client_failures
      @writers.each do |writer|
        check "writer #{writer.name} zero failures" do
          raise("writer #{writer.name} saw #{writer.failures.size} failures: " \
                "#{writer.failures.first(3).inspect}") unless writer.failures.empty?
        end
      end
    end

    # A withdrawn key must be absent on every side and remain tombstoned there.
    def verify_tombstones_never_revived(stores)
      withdrawn_keys = gather_receipts(stores).select { |r| r.op == :withdraw }.map(&:key).uniq
      withdrawn_keys.each do |key|
        stores.each do |store|
          check "withdrawn #{key} not alive on #{store.name}" do
            raise "revived: #{key} alive on #{store.name}" if store.alive?(key)
          end
          check "withdrawn #{key} tombstoned on #{store.name}" do
            raise "missing tombstone for #{key} on #{store.name}" unless store.tombstoned?(key)
          end
        end
      end
    end

    # A key that a successful receipt says should still be live must carry the
    # promised deadline (or a later one from a subsequent renewal), and must not
    # have expired before that instant.
    def verify_deadline_promises(stores)
      latest = latest_upsert_receipts(stores)
      now_ms = @now.call
      latest.each do |key, receipt|
        next unless receipt.ok
        next if withdrawn?(stores, key)

        stores.each do |store|
          deadline = store.deadline_of(key)
          if now_ms < receipt.expire_at
            check "live promise #{key} on #{store.name}" do
              raise "#{key} expired early on #{store.name}: pexpiretime=#{deadline} " \
                    "promised=#{receipt.expire_at} now=#{now_ms}" if deadline.negative?
              raise "#{key} deadline #{deadline} earlier than promised " \
                    "#{receipt.expire_at}" if deadline < receipt.expire_at
            end
          end
        end
      end
    end

    # For keys live on both servers, the two absolute PEXPIRETIME values must
    # agree within the allowed drift.
    def verify_cross_server_drift(stores)
      return unless stores.size >= 2

      a, b = stores[0], stores[1]
      shared = (live_keys(a) & live_keys(b))
      shared.each do |key|
        da = a.deadline_of(key)
        db = b.deadline_of(key)
        diff = (da - db).abs
        @drift << [key, diff, da, db]
        check "drift #{key} <= #{@max_drift_ms}ms" do
          raise "#{key} drift #{diff}ms (#{da} vs #{db})" unless within_budget?(diff)
        end
      end
    end

    # Each acknowledged upsert receipt must match what the server now reports:
    # the server deadline is never behind the receipt the client trusted.
    def verify_receipts_match_server(stores)
      gather_receipts(stores).select { |r| r.op != :withdraw && r.ok }.each do |receipt|
        stores.each do |store|
          deadline = store.deadline_of(receipt.key)
          next if deadline == -2 # expired naturally or withdrawn later; covered elsewhere

          check "receipt #{receipt.id} honored on #{store.name}" do
            if deadline != -1 && deadline < receipt.expire_at
              raise "receipt promised #{receipt.expire_at}, server has #{deadline}"
            end
          end
        end
      end
    end

    private

    def within_budget?(absolute_drift_ms)
      absolute_drift_ms <= @max_drift_ms
    end

    def check(label)
      @checks += 1
      yield
    rescue StandardError => e
      @failures << "#{label}: #{e.message}"
    end

    def gather_receipts(stores)
      stores.flat_map(&:receipts)
    end

    def withdrawn?(stores, key)
      gather_receipts(stores).any? { |r| r.op == :withdraw && r.key == key }
    end

    def latest_upsert_receipts(stores)
      gather_receipts(stores).select { |r| r.op != :withdraw }
                             .sort_by(&:at_ms)
                             .each_with_object({}) { |r, hash| hash[r.key] = r }
    end

    def live_keys(store)
      store.backend.scan_keys("#{@migrator.key_prefix}*").select { |key| store.alive?(key) }
    end
  end
end
