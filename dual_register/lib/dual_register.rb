# frozen_string_literal: true

require "sqlite3"

# DualRegister coordinates one business confirmation across two SQLite
# databases: a records store and a manifest store.
#
# A receipt is only handed back to the caller once BOTH databases have
# committed the registration. Each database keeps a sidecar table
# (receipt_sidecar) next to its business table; the business row and the
# sidecar row for the same database always commit in one transaction, so a
# single database can never be half-written. The only inconsistent state a
# crash can leave behind is *across* the two databases.
#
# Recovery reconciles that cross-database state before the service answers
# any query:
#
#   * receipts whose sidecar is "confirmed" in BOTH databases stay confirmed
#     (each database's confirmed sidecar records are preserved as-is), and
#     any confirmed receipt missing a business row is reported as degraded;
#   * every other receipt known to either database (pending on one side,
#     confirmed on only one side, missing on one side) is stamped
#     "incomplete" in BOTH databases, so an unconfirmed combination is always
#     distinguishable from a confirmed one;
#   * queries only expose a record together with its manifest entry when both
#     sidecars confirm the same receipt, so the associated record and the
#     manifest listing always come from the same business confirmation.
#
# Recovery never checkpoints or truncates the WAL, so pre-existing readers
# keep their snapshots untouched.
module DualRegister
  STATUS_PENDING = "pending"
  STATUS_CONFIRMED = "confirmed"
  STATUS_INCOMPLETE = "incomplete"

  class SimulatedCrash < StandardError; end

  SCHEMA_SQL = <<~SQL
    CREATE TABLE IF NOT EXISTS business_entries (
      receipt_id TEXT PRIMARY KEY,
      payload    TEXT NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS receipt_sidecar (
      receipt_id TEXT PRIMARY KEY,
      status     TEXT NOT NULL CHECK (status IN ('pending', 'confirmed', 'incomplete')),
      updated_at REAL NOT NULL
    ) WITHOUT ROWID;
  SQL

  def self.schema_for(schema)
    SCHEMA_SQL
      .gsub("business_entries", "#{schema}.business_entries")
      .gsub("receipt_sidecar", "#{schema}.receipt_sidecar")
  end

  # One of the two stores. WAL + NORMAL synchronous keeps healthy commits in
  # the low-millisecond range while remaining crash-safe for process kills.
  class Database
    attr_reader :path, :handle

    def initialize(path)
      @path = path
      @handle = SQLite3::Database.new(path)
      @handle.execute("PRAGMA journal_mode=WAL")
      @handle.execute("PRAGMA synchronous=NORMAL")
      @handle.execute("PRAGMA busy_timeout=5000")
      @handle.execute_batch(SCHEMA_SQL)
    end

    def transaction(mode = :deferred, &block)
      @handle.transaction(mode, &block)
    end

    def execute(sql, params = [])
      @handle.execute(sql, params)
    end

    def statement(key, sql)
      @statements ||= {}
      @statements[key] ||= @handle.prepare(sql)
    end

    def close
      @handle.close unless @handle.closed?
    end
  end

  # Drives the four commit phases of one business confirmation. The receipt
  # is returned to the caller only after the last phase commits.
  class Coordinator
    PHASES = %i[records_prepare records_confirm manifest_prepare manifest_confirm].freeze

    def initialize(records, manifest, fault_after: nil, &clock)
      @records = records
      @manifest = manifest
      @fault_after = fault_after
      @clock = clock || -> { Process.clock_gettime(Process::CLOCK_REALTIME) }
    end

    def confirm(receipt_id, record_payload, manifest_payload)
      now = @clock.call

      @records.transaction(:immediate) do
        insert_entry(@records, receipt_id, record_payload, now)
      end
      inject_fault(:records_prepare, receipt_id)

      confirm_sidecar(@records, receipt_id, now)
      inject_fault(:records_confirm, receipt_id)

      @manifest.transaction(:immediate) do
        insert_entry(@manifest, receipt_id, manifest_payload, now)
      end
      inject_fault(:manifest_prepare, receipt_id)

      confirm_sidecar(@manifest, receipt_id, now)
      inject_fault(:manifest_confirm, receipt_id)

      receipt_id
    end

    private

    def insert_entry(db, receipt_id, payload, now)
      db.statement(:insert_entry, <<~SQL).execute(receipt_id, payload)
        INSERT INTO business_entries (receipt_id, payload) VALUES (?, ?)
      SQL
      db.statement(:insert_sidecar, <<~SQL).execute(receipt_id, now)
        INSERT INTO receipt_sidecar (receipt_id, status, updated_at) VALUES (?, 'pending', ?)
      SQL
    end

    def confirm_sidecar(db, receipt_id, now)
      db.statement(:confirm_sidecar, <<~SQL).execute(now, receipt_id)
        UPDATE receipt_sidecar SET status = 'confirmed', updated_at = ? WHERE receipt_id = ?
      SQL
    end

    def inject_fault(phase, receipt_id)
      return unless @fault_after == phase

      raise SimulatedCrash, "simulated crash after #{phase} (receipt #{receipt_id})"
    end
  end

  # Startup reconciliation between the two stores. Runs to completion before
  # the service accepts queries, and never checkpoints the WAL so existing
  # readers keep their snapshots.
  class Recovery
    Report = Struct.new(:confirmed, :incomplete, :degraded, :duration_seconds, keyword_init: true)

    # Every receipt known to either side that is NOT confirmed in both
    # sidecars is stamped "incomplete" in this schema. Receipts confirmed in
    # both are untouched, so each database's confirmed sidecar records are
    # preserved as-is.
    RECONCILE_SQL = <<~SQL
      INSERT INTO %<schema>s.receipt_sidecar (receipt_id, status, updated_at)
      SELECT u.receipt_id, 'incomplete', :now
      FROM (
        SELECT receipt_id FROM main.receipt_sidecar
        UNION
        SELECT receipt_id FROM manifest.receipt_sidecar
      ) AS u
      WHERE NOT EXISTS (
        SELECT 1
        FROM main.receipt_sidecar AS a
        JOIN manifest.receipt_sidecar AS b ON b.receipt_id = a.receipt_id
        WHERE a.receipt_id = u.receipt_id
          AND a.status = 'confirmed'
          AND b.status = 'confirmed'
      )
      ON CONFLICT(receipt_id) DO UPDATE SET
        status = 'incomplete',
        updated_at = excluded.updated_at
    SQL

    # Consistency audit: a jointly confirmed receipt must have its business
    # row in both databases. With the coordinator's same-transaction writes
    # this cannot happen, so any hit means page-level loss; recovery reports
    # such receipts as degraded instead of fabricating one side's payload
    # from the other.
    DEGRADED_SQL = <<~SQL
      SELECT u.receipt_id
      FROM (
        SELECT a.receipt_id
        FROM main.receipt_sidecar AS a
        JOIN manifest.receipt_sidecar AS b ON b.receipt_id = a.receipt_id
        WHERE a.status = 'confirmed' AND b.status = 'confirmed'
      ) AS u
      WHERE NOT EXISTS (
        SELECT 1 FROM main.business_entries AS be WHERE be.receipt_id = u.receipt_id
      ) OR NOT EXISTS (
        SELECT 1 FROM manifest.business_entries AS be WHERE be.receipt_id = u.receipt_id
      )
    SQL

    def initialize(records_path, manifest_path, &clock)
      @records_path = records_path
      @manifest_path = manifest_path
      @clock = clock || -> { Process.clock_gettime(Process::CLOCK_REALTIME) }
    end

    def run
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      db = SQLite3::Database.new(@records_path)
      begin
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("ATTACH DATABASE ? AS manifest", [@manifest_path])
        db.execute_batch(DualRegister.schema_for("main"))
        db.execute_batch(DualRegister.schema_for("manifest"))

        statuses = joint_status_map(db)
        confirmed = statuses.select { |_, pair| pair == %w[confirmed confirmed] }.keys
        incomplete = statuses.keys - confirmed

        now = @clock.call
        unless incomplete.empty?
          db.transaction(:immediate) do
            db.execute(format(RECONCILE_SQL, schema: "main"), "now" => now)
          end
          db.transaction(:immediate) do
            db.execute(format(RECONCILE_SQL, schema: "manifest"), "now" => now)
          end
        end

        degraded = db.execute(DEGRADED_SQL).flatten

        Report.new(
          confirmed: confirmed,
          incomplete: incomplete,
          degraded: degraded,
          duration_seconds: Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
        )
      ensure
        db.close
      end
    end

    private

    def joint_status_map(db)
      rows = db.execute(<<~SQL)
        SELECT u.receipt_id, a.status, b.status
        FROM (
          SELECT receipt_id FROM main.receipt_sidecar
          UNION
          SELECT receipt_id FROM manifest.receipt_sidecar
        ) AS u
        LEFT JOIN main.receipt_sidecar AS a ON a.receipt_id = u.receipt_id
        LEFT JOIN manifest.receipt_sidecar AS b ON b.receipt_id = u.receipt_id
      SQL
      rows.to_h { |receipt_id, a, b| [receipt_id, [a, b]] }
    end
  end

  # The serving layer. Constructed only after Recovery has completed, so no
  # query can observe an unreconciled pair of stores.
  class Service
    attr_reader :recovery_report

    def self.start(records_path, manifest_path, **coordinator_options)
      report = Recovery.new(records_path, manifest_path).run
      new(records_path, manifest_path, report, **coordinator_options)
    end

    def initialize(records_path, manifest_path, recovery_report, **coordinator_options)
      @recovery_report = recovery_report
      @records = Database.new(records_path)
      @manifest = Database.new(manifest_path)
      @manifest.execute("ATTACH DATABASE ? AS records", [records_path])
      @coordinator = Coordinator.new(@records, @manifest, **coordinator_options)
      @write_mutex = Mutex.new
    end

    def confirm(receipt_id, record_payload, manifest_payload)
      @write_mutex.synchronize do
        @coordinator.confirm(receipt_id, record_payload, manifest_payload)
      end
    end

    # Joint status of a receipt: "confirmed" only when BOTH stores confirmed
    # it, "incomplete" for a combination recovery found unconfirmed,
    # "pending" while a confirmation is in flight, nil when unknown.
    def receipt_status(receipt_id)
      a = @records.handle.get_first_value(
        "SELECT status FROM receipt_sidecar WHERE receipt_id = ?", [receipt_id]
      )
      b = @manifest.handle.get_first_value(
        "SELECT status FROM receipt_sidecar WHERE receipt_id = ?", [receipt_id]
      )
      self.class.joint_status(a, b)
    end

    def self.joint_status(a, b)
      return nil if a.nil? && b.nil?
      return STATUS_CONFIRMED if a == STATUS_CONFIRMED && b == STATUS_CONFIRMED
      return STATUS_INCOMPLETE if a == STATUS_INCOMPLETE || b == STATUS_INCOMPLETE

      STATUS_PENDING
    end

    # The manifest listing only contains receipts confirmed in both stores,
    # so a listed entry always has its associated record confirmed as well.
    def confirmed_manifest
      @manifest.execute(<<~SQL)
        SELECT e.receipt_id, e.payload
        FROM main.business_entries AS e
        JOIN main.receipt_sidecar AS ms
          ON ms.receipt_id = e.receipt_id AND ms.status = 'confirmed'
        JOIN records.receipt_sidecar AS rs
          ON rs.receipt_id = e.receipt_id AND rs.status = 'confirmed'
        ORDER BY e.receipt_id
      SQL
    end

    # The associated record is served only together with its manifest entry
    # from the same jointly confirmed receipt; otherwise nil.
    def confirmed_record(receipt_id)
      return nil unless receipt_status(receipt_id) == STATUS_CONFIRMED

      record = @records.handle.get_first_value(
        "SELECT payload FROM business_entries WHERE receipt_id = ?", [receipt_id]
      )
      entry = @manifest.handle.get_first_value(
        "SELECT payload FROM business_entries WHERE receipt_id = ?", [receipt_id]
      )
      return nil if record.nil? || entry.nil?

      {"record" => record, "manifest" => entry}
    end

    def close
      @records.close
      @manifest.close
    end
  end
end
