# frozen_string_literal: true

# notify_cutover: post-commit notification correspondence for two independent
# PostgreSQL shards during a gradual cutover.
#
# The hard invariant implemented here: a notification receipt exists iff the
# matching outbox/order row was really committed on the SAME database. Sequel's
# Database#after_commit is the commit-bound callback; its scope follows the
# connection/transaction it is registered on (outer transaction vs savepoint),
# which is why every helper below binds the hook to the same ShardStore/DB that
# owns the row and never registers a callback on the other (non-transactional)
# database. A durable outbox scan is the recovery safety net for lost hints and
# interrupted connections, and the receipt ledger deduplicates deliveries.

require 'sequel'
require 'json'
require 'digest'
require 'securerandom'
require 'thread'
require 'fileutils'
require 'time'

module NotifyCutover
  VERSION = '1.0.0'

  MONO = Process::CLOCK_MONOTONIC

  module_function

  def mono
    Process.clock_gettime(MONO)
  end

  def now_real
    Process.clock_gettime(Process::CLOCK_REALTIME)
  end

  # Stable, source-scoped identity for a logical submission. Retries with the
  # same (run_id, source, credential) converge on one event even when the
  # connection died before the caller saw the result.
  def event_key(run_id, source, credential)
    Digest::SHA1.hexdigest("#{run_id}\0#{source}\0#{credential}")[0, 32]
  end

  def percentile(sorted_values, percentile)
    values = sorted_values.compact.sort
    return nil if values.empty?
    index = ((values.size - 1) * percentile).round
    values[index]
  end

  def stats_block(values_ms)
    samples = values_ms.compact
    {
      samples: samples.size,
      p50_ms: percentile(samples, 0.50)&.round(3),
      p95_ms: percentile(samples, 0.95)&.round(3),
      p99_ms: percentile(samples, 0.99)&.round(3),
      max_ms: samples.empty? ? nil : samples.max.round(3),
      mean_ms: samples.empty? ? nil : (samples.sum / samples.size).round(3)
    }
  end

  # Durable "notification inbox" / receipt ledger. One row per delivered
  # notification, uniquely keyed by (source, event_key), so repeated delivery
  # (commit hook plus outbox scan, or a retry) records exactly one receipt.
  class ReceiptLedger
    def initialize(path)
      @path = path
      FileUtils.mkdir_p(File.dirname(path))
      @db = Sequel.sqlite(path)
      @db.run('PRAGMA journal_mode=WAL') rescue nil
      @db.run('PRAGMA busy_timeout=8000') rescue nil
      @mutex = Mutex.new
      @db.create_table?(:nc_receipt) do
        String :source, null: false
        String :event_key, null: false
        String :run_id
        String :credential
        String :phase
        String :kind
        String :origin
        Float  :hook_at
        Float  :delivered_at, null: false
        Float  :latency_ms
        Time   :created_at, default: Sequel::CURRENT_TIMESTAMP
        primary_key [:source, :event_key], name: :nc_receipt_pk
      end
    end

    attr_reader :path

    # Record a delivery. Returns true when this call inserted the receipt,
    # false when an identical receipt already existed.
    def record(source:, event_key:, run_id: nil, credential: nil, phase: nil,
               kind: nil, origin: 'unknown', hook_at: nil)
      @mutex.synchronize do
        return false if @db[:nc_receipt].where(source: source, event_key: event_key).any?

        delivered_at = NotifyCutover.now_real
        latency_ms = hook_at ? ((delivered_at - hook_at) * 1000.0).round(3) : nil
        @db[:nc_receipt].insert(
          source: source, event_key: event_key, run_id: run_id, credential: credential,
          phase: phase, kind: kind, origin: origin, hook_at: hook_at,
          delivered_at: delivered_at, latency_ms: latency_ms
        )
        true
      end
    rescue Sequel::UniqueConstraintViolation
      false
    end

    def exists?(source:, event_key:)
      @db[:nc_receipt].where(source: source, event_key: event_key).any?
    end

    def receipts(run_id = nil)
      ds = @db[:nc_receipt]
      ds = ds.where(run_id: run_id) if run_id
      ds.order(:delivered_at).all
    end

    def count(run_id = nil)
      ds = @db[:nc_receipt]
      ds = ds.where(run_id: run_id) if run_id
      ds.count
    end

    # Number of committed outbox events that still lack a receipt.
    def missing_keys(source_to_keys)
      missing = []
      source_to_keys.each do |source, keys|
        keys.each do |key|
          missing << [source, key] unless exists?(source: source, event_key: key)
        end
      end
      missing
    end

    def close
      @db.disconnect
    end
  end

  # One independent database side (old or new). In the lab this is a real
  # PostgreSQL instance reached through LAB_* variables; in local validation it
  # is a file-backed SQLite database exercising the same transaction/savepoint
  # and hook code paths.
  class ShardStore
    attr_reader :name, :mode, :db, :spec, :app_name

    def initialize(name, target, mode:, run_id:)
      @name = name
      @mode = mode
      @run_id = run_id
      @app_name = "t17-#{name}-#{run_id[0, 12]}"
      if mode == :pg
        @spec = target
        @db = Sequel.connect(
          adapter: :postgres,
          host: target[:host],
          port: target[:port],
          database: target[:database],
          user: target[:user],
          password: target[:password],
          connect_timeout: 10,
          max_connections: target[:max_connections] || 12,
          driver_options: { application_name: @app_name }
        )
      else
        @spec = nil
        FileUtils.mkdir_p(File.dirname(target))
        @db = Sequel.sqlite(target)
        @db.run('PRAGMA journal_mode=WAL') rescue nil
        @db.run('PRAGMA busy_timeout=8000') rescue nil
      end
      create_schema
    end

    def create_schema
      @db.create_table?(:nc_outbox) do
        String :event_key, primary_key: true
        String :run_id, null: false
        String :credential, null: false
        String :source, null: false
        String :phase
        String :kind
        String :payload, text: true
        Float  :created_at, null: false
        Float  :hint_at
        Float  :relayed_at
        unique [:run_id, :credential], name: :nc_outbox_run_cred_uk
      end
    end

    def insert_outbox!(attrs)
      @db[:nc_outbox].insert(attrs)
    end

    def row(event_key)
      @db[:nc_outbox].where(event_key: event_key).first
    end

    def rows
      @db[:nc_outbox].order(:created_at, :event_key).all
    end

    def keys
      @db[:nc_outbox].select_map(:event_key)
    end

    def count
      @db[:nc_outbox].count
    end

    def mark_hint(event_key, at)
      @db[:nc_outbox].where(event_key: event_key).update(hint_at: at)
    rescue StandardError
      # telemetry only; the outbox scan is the durability path
      nil
    end

    def mark_relayed(event_key, at)
      @db[:nc_outbox].where(event_key: event_key).update(relayed_at: at)
    rescue StandardError
      nil
    end

    # A raw driver connection for deterministic fault injection (PG mode).
    def raw_pg_connection(app_name:)
      require 'pg'
      PG.connect(
        host: @spec[:host], port: @spec[:port], dbname: @spec[:database],
        user: @spec[:user], password: @spec[:password], connect_timeout: 5,
        application_name: app_name
      )
    end

    def disconnect
      @db.disconnect
    end

    alias close disconnect
  end

  class BusPaused < StandardError; end

  # The notification recipient boundary. #deliver records a receipt; when
  # paused it behaves like an unavailable recipient (the commit hook contains
  # the failure and the outbox scanner retries), which builds the recovery
  # backlog used by the 2-second drain check.
  class NotificationBus
    attr_reader :deliveries, :attempts

    def initialize(ledger)
      @ledger = ledger
      @mutex = Mutex.new
      @paused = false
      @deliveries = 0
      @attempts = 0
    end

    def pause!
      @mutex.synchronize { @paused = true }
    end

    def resume!
      @mutex.synchronize { @paused = false }
    end

    def paused?
      @mutex.synchronize { @paused }
    end

    def deliver(event, origin)
      @attempts += 1
      raise BusPaused, 'notification recipient is paused' if paused?

      inserted = @ledger.record(
        source: event[:source], event_key: event[:event_key], run_id: event[:run_id],
        credential: event[:credential], phase: event[:phase], kind: event[:kind],
        origin: origin, hook_at: event[:hook_at]
      )
      @deliveries += 1 if inserted
      inserted
    end
  end
end
