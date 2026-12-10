# frozen_string_literal: true

require 'sequel'

# DeviceRegistry implements the single-active-record-per-device lifecycle store
# described in the exercise, backed by SQLite (WAL mode) through Sequel.
#
# Design summary:
#
# * device_records is append-oriented: registration inserts a new row,
#   retirement only flips the active row to RETIRED. Rows are never deleted,
#   so decommissioned history survives forever. A partial unique index
#   (WHERE status = 'ACTIVE') makes it impossible for one device to have two
#   active rows, even under concurrent writers or crash/retry interleavings.
#   Triggers additionally make retired rows immutable at the database level.
# * request_ledger is an append-only, WITHOUT ROWID idempotency ledger keyed
#   by the caller-supplied request id. Every accepted or explicitly rejected
#   request is committed in the SAME transaction as the data change, so a
#   receipt can never exist without its change (or vice versa). Retries with
#   the same request id return the previously stored receipt, which always
#   points at the row that actually changed.
# * All writers use BEGIN IMMEDIATE, acquiring the WAL write lock up front.
#   Two concurrent requests (e.g. retire + re-register) therefore serialize
#   instead of each starting a deferred transaction and failing with
#   SQLITE_BUSY at commit time.
# * Long-running reports run in a deferred read transaction on the same
#   connection: SQLite keeps their snapshot stable while writers continue.
# * Recovery needs no full-history scan: WAL commit is atomic, the ledger is
#   keyed for O(log n) point lookups and active-row lookups use a covering
#   partial index. See Store#recover! and Store#verify! for details.
module DeviceRegistry
  class Error < StandardError; end

  # Raised when a ledger/database constraint is violated even though the
  # application checks expected the write to succeed. The idempotency
  # helpers normally swallow these and re-read the committed answer.
  class Conflict < Error; end

  def self.open(path, **opts)
    Store.open(path, **opts)
  end

  class Store
  SCHEMA_VERSION = 1
  ACTIVE = 'ACTIVE'
  RETIRED = 'RETIRED'

  module SQL
    PRAGMAS = <<~SQL
      PRAGMA journal_mode=WAL;
      PRAGMA synchronous=NORMAL;
      PRAGMA foreign_keys=ON;
      PRAGMA busy_timeout=5000;
    SQL

    # Kept as one multi-statement string: trigger bodies themselves contain
    # semicolons, so the DDL must be handed to SQLite as a single batch
    # instead of being naively split on ';'.
    SCHEMA = <<~SQL
      CREATE TABLE IF NOT EXISTS registry_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      ) WITHOUT ROWID;

      CREATE TABLE IF NOT EXISTS device_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_id TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED')),
        request_id TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        retired_at TEXT
      );

      CREATE UNIQUE INDEX IF NOT EXISTS device_records_active_ux
        ON device_records(device_id)
        WHERE status = 'ACTIVE';

      CREATE INDEX IF NOT EXISTS device_records_device_ix
        ON device_records(device_id, id);

      CREATE TABLE IF NOT EXISTS request_ledger (
        request_id TEXT PRIMARY KEY,
        request_kind TEXT NOT NULL CHECK (request_kind IN ('REGISTER', 'RETIRE')),
        device_id TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK (outcome IN (
          'REGISTERED', 'RETIRED', 'DUPLICATE_REJECTED', 'NOT_ACTIVE'
        )),
        device_record_id INTEGER REFERENCES device_records(id),
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
      ) WITHOUT ROWID;

      CREATE INDEX IF NOT EXISTS request_ledger_record_ix
        ON request_ledger(device_record_id);

      CREATE TRIGGER IF NOT EXISTS device_records_retired_immutable
      BEFORE UPDATE ON device_records
      WHEN OLD.status = 'RETIRED'
      BEGIN
        SELECT RAISE(ABORT, 'retired device records are immutable');
      END;

      CREATE TRIGGER IF NOT EXISTS device_records_no_delete
      BEFORE DELETE ON device_records
      BEGIN
        SELECT RAISE(ABORT, 'device records must be retained for history');
      END;
    SQL
  end
  private_constant :SQL

  # Opens (or creates) the registry database at +path+ and ensures the schema
  # exists. Pass ":memory:" for an ephemeral database (WAL is unavailable on
  # shared in-memory databases, so :memory: keeps the default rollback journal;
  # durability semantics are otherwise identical).
  def self.open(path, logger: nil)
    raise ArgumentError, 'path is required' if path.nil? || path.to_s.empty?

    db = Sequel.sqlite(path, logger: logger)
    store = Store.new(db, owns_connection: true, memory: path.to_s == ':memory:')
    store.bootstrap!
    store
  end

  # Wraps an already-configured Sequel SQLite database.
  def initialize(db, owns_connection: false, memory: false)
    @db = db
    @owns_connection = owns_connection
    @memory = memory
    install_immediate_transactions
  end

  attr_reader :db

  def bootstrap!
    @db.run(SQL::PRAGMAS) unless @memory
    @db.run(SQL::SCHEMA)
    @db[:registry_meta].insert_conflict.insert(
      key: 'schema_version', value: SCHEMA_VERSION.to_s
    )
    self
  end

  # Re-arms durability pragmas after an unclean exit and runs a passive WAL
  # checkpoint. SQLite itself replays/rolls back the WAL atomically when the
  # first connection opens, so there is never a partial transaction to repair;
  # this method is O(1) and deliberately does not scan device history.
  def recover!
    @db.run(SQL::PRAGMAS) unless @memory
    @db.run('PRAGMA wal_checkpoint(PASSIVE)') unless @memory
    verify!
    self
  end

  # Cheap structural consistency checks, all served by indexes:
  # * schema metadata is present,
  # * no device has more than one active row (would violate the partial index),
  # * every receipt that names a record still resolves to that record.
  # Returns a small hash so callers can log/assert on it.
  def verify!
    version = @db[:registry_meta].where(key: 'schema_version').get(:value)
    raise Error, 'registry schema is not initialised' unless version

    duplicate_devices = @db[:device_records]
      .where(status: ACTIVE)
      .group_and_count(:device_id)
      .having { count > 1 }
      .map(:device_id)
    raise Error, "multiple active rows for #{duplicate_devices.inspect}" unless duplicate_devices.empty?

    dangling = @db[:request_ledger]
      .where { device_record_id !~ nil }
      .left_join(:device_records, id: :device_record_id)
      .where(Sequel[:device_records][:id] => nil)
      .count
    raise Error, "#{dangling} receipts no longer resolve to a device record" unless dangling.zero?

    { schema_version: version.to_i, dangling_receipts: dangling,
      active_devices: @db[:device_records].where(status: ACTIVE).count }
  end

  # Registers a device. If the device already has an active row the request is
  # recorded as DUPLICATE_REJECTED (without creating a second active row and
  # without touching retired history) and the existing row is returned.
  #
  # +request_id+ is the caller's idempotency token; repeating a completed
  # request always returns the original receipt.
  def register(device_id:, request_id:)
    validate_ids!(device_id, request_id)
    with_idempotency(request_id, 'REGISTER') do
      active = active_row(device_id)
      if active
        ledger_entry(request_id, 'REGISTER', device_id,
                     'DUPLICATE_REJECTED', active[:id])
        receipt(device_id, 'DUPLICATE_REJECTED', active, request_id)
      else
        # RETURNING hands back the whole row in the same round trip instead
        # of issuing a follow-up SELECT by id.
        row = @db[:device_records]
               .returning
               .insert(device_id: device_id, status: ACTIVE, request_id: request_id)
               .first
        ledger_entry(request_id, 'REGISTER', device_id, 'REGISTERED', row[:id])
        receipt(device_id, 'REGISTERED', row, request_id)
      end
    end
  end

  # Retires the active row for +device_id+. If no active row exists the
  # request is recorded as NOT_ACTIVE and +device_record_id+ is nil. Retired
  # rows stay in place and are never modified or deleted afterwards.
  def retire(device_id:, request_id:)
    validate_ids!(device_id, request_id)
    with_idempotency(request_id, 'RETIRE') do
      active = active_row(device_id)
      if active.nil?
        ledger_entry(request_id, 'RETIRE', device_id, 'NOT_ACTIVE', nil)
        receipt(device_id, 'NOT_ACTIVE', nil, request_id)
      else
        # Let SQLite stamp retired_at with its clock inside the statement,
        # avoiding a Ruby Time.now/strftime and an extra bound value.
        row = @db[:device_records]
                .where(id: active[:id])
                .returning
                .update(status: RETIRED,
                        retired_at: Sequel.lit("strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"))
                .first
        ledger_entry(request_id, 'RETIRE', device_id, 'RETIRED', row[:id])
        receipt(device_id, 'RETIRED', row, request_id)
      end
    end
  end

  # Resolves a previously acknowledged request id to its stored receipt.
  # Indexed primary-key lookup; raises for unknown request ids.
  def receipt_for(request_id)
    entry = @db[:request_ledger].where(request_id: request_id).first
    raise Error, "unknown request id: #{request_id.inspect}" unless entry

    record = entry[:device_record_id] && record_by_id(entry[:device_record_id])
    receipt(entry[:device_id], entry[:outcome], record, request_id)
  end

  def active_record(device_id)
    active_row(device_id)
  end

  # Full lifecycle history for a device, oldest first; index-served.
  def history(device_id)
    @db[:device_records].where(device_id: device_id).order(:id).to_a
  end

  # Runs +block+ inside a deferred read transaction whose snapshot stays
  # stable for the whole block even while other connections keep writing
  # (WAL readers never block writers). Queries issued inside the block use
  # the same connection and therefore the same snapshot.
  def snapshot(&block)
    @db.transaction(rollback: :always, deferrable: true, &block)
  end

  def close
    @db.disconnect if @owns_connection
  end

  private

  # BEGIN IMMEDIATE takes SQLite's write lock immediately. With the default
  # deferred BEGIN, two writers can each start a transaction and the second
  # fails with SQLITE_BUSY only when it first writes; up-front locking makes
  # retire/re-register races serialize cleanly (busy_timeout handles waiting).
  def install_immediate_transactions
    db = @db
    db.singleton_class.send(:define_method, :begin_new_transaction) do |conn, opts = Sequel::OPTS|
      log_connection_execute(conn, opts[:deferrable] ? 'BEGIN' : 'BEGIN IMMEDIATE')
    end
  end

  def validate_ids!(device_id, request_id)
    raise ArgumentError, 'request_id is required' if request_id.nil? || request_id.to_s.empty?
    raise ArgumentError, 'device_id is required' if device_id.nil? || device_id.to_s.empty?
  end

  # Runs +block+ inside one BEGIN IMMEDIATE transaction. A pre-existing ledger
  # row for +request_id+ means a durable receipt already exists: if it is for
  # the same kind of request the original answer is returned and the block
  # never runs; reusing an id for a different kind is a client error. Checking
  # inside the write transaction removes a round trip and makes the check
  # race-free: a concurrent writer either commits before we take the lock (we
  # see its ledger row) or waits for us.
  def with_idempotency(request_id, kind)
    with_write_retry do
      result = nil
      @db.transaction do
        existing = @db[:request_ledger].where(request_id: request_id).first
        if existing
          unless existing[:request_kind] == kind
            raise Conflict,
                  "request id #{request_id.inspect} is already used for " \
                  "#{existing[:request_kind]}, cannot reuse it for #{kind}"
          end
          return receipt_for(request_id)
        end

        result = yield
      end
      result
    end
  rescue Sequel::UniqueConstraintViolation
    # Ledger primary key or the partial active-row index lost a race against
    # another connection. SQLite rolled the whole transaction back; re-read
    # the durable answer instead of applying the write a second time.
    stored = @db[:request_ledger].where(request_id: request_id).first
    if stored
      raise Conflict,
            "request id #{request_id.inspect} is already used for " \
            "#{stored[:request_kind]}, cannot reuse it for #{kind}" unless stored[:request_kind] == kind

      return receipt_for(request_id)
    end

    # The conflict was a peer's concurrent register with a different request
    # id. Replay once: the active row now exists, so we take the
    # duplicate/not-active branch and record this request id exactly once.
    with_write_retry { @db.transaction { yield } }
  end

  # busy_timeout normally makes BEGIN IMMEDIATE wait for the WAL write lock,
  # but under extreme contention SQLite can still surface SQLITE_BUSY. Retry
  # a small bounded number of times with backoff rather than failing the
  # request; the write itself is idempotent, so a safe retry never double
  # applies a change.
  def with_write_retry(attempts = 5)
    tries = 0
    begin
      yield
    rescue Sequel::DatabaseError => e
      raise unless busy_error?(e)
      tries += 1
      raise if tries >= attempts

      sleep(0.001 * (2 ** (tries - 1)))
      retry
    end
  end

  def busy_error?(error)
    wrapped = error.wrapped_exception
    wrapped.is_a?(SQLite3::BusyException)
  end

  def active_row(device_id)
    @db[:device_records].where(device_id: device_id, status: ACTIVE).first
  end

  def record_by_id(id)
    @db[:device_records].where(id: id).first
  end

  def ledger_entry(request_id, kind, device_id, outcome, record_id)
    @db[:request_ledger].insert(
      request_id: request_id,
      request_kind: kind,
      device_id: device_id,
      outcome: outcome,
      device_record_id: record_id
    )
  end

  def receipt(device_id, outcome, record, request_id)
    {
      request_id: request_id,
      device_id: device_id,
      outcome: outcome,
      device_record_id: record && record[:id],
      status: record && record[:status],
      # Sequel builds a fresh row hash per query, so referencing it directly
      # avoids allocating a second identical hash on the write hot path.
      record: record
    }
  end
  end
end
