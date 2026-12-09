# frozen_string_literal: true

require_relative 'notify_cutover'

module NotifyCutover
  # The write side of the cutover notification system.
  #
  # Correctness rules encoded here (each one is exercised by the drill):
  #
  # * The outbox row and the business write are inserted inside ONE transaction
  #   on the committing ShardStore. The notification callback is registered on
  #   that same Database, so Sequel invokes it only after the outer transaction
  #   really commits on that connection.
  # * Savepoint-scoped writes register with after_commit(savepoint: true): a
  #   rolled-back savepoint drops the callback together with its rows; a
  #   released savepoint propagates the callback to the enclosing transaction.
  # * A failed outer transaction (including a cross-shard connection
  #   interruption raised inside the block) rolls the rows back and never runs
  #   the commit callbacks.
  # * Callback delivery errors are contained: the committed write still returns
  #   success, and the outbox scanner relays any missing receipt.
  class WriteService
    attr_reader :run_id, :stores, :bus, :hook_errors, :rolled_back_keys

    def initialize(run_id:, stores:, bus:)
      @run_id = run_id
      @stores = stores
      @bus = bus
      @hook_errors = []
      @hook_errors_mutex = Mutex.new
      @rolled_back_keys = []
      @rb_mutex = Mutex.new
    end

    def event_for(side, credential, phase:, kind:)
      key = NotifyCutover.event_key(@run_id, side, credential)
      {
        event_key: key, run_id: @run_id, source: side, credential: credential,
        phase: phase, kind: kind
      }
    end

    # Insert one committed outbox event and register its post-commit hint.
    # Returns a result hash; duplicate credentials converge on the existing
    # event (idempotent retry / duplicate submission).
    def submit(side, credential, phase: 'normal', kind: 'normal', payload: nil,
               register_hook: true)
      store = @stores.fetch(side.to_s)
      event = event_for(side, credential, phase: phase, kind: kind)
      created_at = NotifyCutover.now_real
      attrs = event.merge(
        payload: payload.nil? ? nil : JSON.generate(payload),
        created_at: created_at
      )

      store.db.transaction do
        store.insert_outbox!(attrs)

        if register_hook
          # Bound to this store/connection and to the outer transaction scope
          # (plain after_commit = transaction scope, not savepoint scope).
          store.db.after_commit do
            hook_at = NotifyCutover.now_real
            begin
              @bus.deliver(event.merge(hook_at: hook_at), 'commit_hook')
              store.mark_hint(event[:event_key], hook_at)
            rescue StandardError => e
              # Recipient/bus failure must not fail an already-committed write;
              # the scanner reconciles the missing receipt.
              @hook_errors_mutex.synchronize do
                @hook_errors << { event_key: event[:event_key], error: "#{e.class}: #{e.message}" }
              end
            end
          end
        end
      end

      { ok: true, outcome: 'created', **event }
    rescue Sequel::UniqueConstraintViolation, Sequel::ConstraintViolation => e
      existing = store.row(event[:event_key]) ||
                 store.db[:nc_outbox].where(run_id: @run_id, credential: credential).first
      if existing
        { ok: true, outcome: 'replayed',
          event_key: existing[:event_key], source: existing[:source].to_s,
          credential: existing[:credential], phase: existing[:phase], kind: existing[:kind],
          reason: e.class.name }
      else
        raise
      end
    end

    # A deliberately rolled-back inner savepoint beside a sibling event that
    # commits with the outer transaction. Returns the sibling identity and the
    # doomed identity; the doomed event must never produce a receipt.
    def savepoint_rollback_scenario(side, credential)
      store = @stores.fetch(side.to_s)
      sibling = event_for(side, credential, phase: 'savepoint', kind: 'sibling_committed')
      doomed_credential = "#{credential}#rb-sp"
      doomed = event_for(side, doomed_credential, phase: 'savepoint', kind: 'doomed_savepoint')

      store.db.transaction do
        store.insert_outbox!(sibling.merge(created_at: NotifyCutover.now_real))
        store.db.after_commit do
          safe_deliver(sibling, 'commit_hook')
        end

        # Nested savepoint: its row and its savepoint-scoped hook both vanish
        # when the segment is rolled back.
        store.db.transaction(savepoint: true) do
          store.insert_outbox!(doomed.merge(created_at: NotifyCutover.now_real))
          store.db.after_commit(savepoint: true) do
            safe_deliver(doomed, 'savepoint_hook')
          end
          raise Sequel::Rollback
        end
      end

      mark_rolled_back(doomed[:event_key], side, doomed_credential)
      { sibling: sibling, doomed: doomed }
    end

    # A released savepoint whose enclosing outer transaction then fails. The
    # savepoint commit hook is propagated to the outer transaction's commit
    # list and must be discarded by the outer rollback.
    def outer_failure_after_release_scenario(side, credential)
      store = @stores.fetch(side.to_s)
      outer = event_for(side, credential, phase: 'outer_fail', kind: 'outer_doomed')
      sp_credential = "#{credential}#rb-sp2"
      sp = event_for(side, sp_credential, phase: 'outer_fail', kind: 'released_sp_doomed')

      begin
        store.db.transaction do
          store.insert_outbox!(outer.merge(created_at: NotifyCutover.now_real))
          store.db.after_commit { safe_deliver(outer, 'commit_hook') }

          store.db.transaction(savepoint: true) do
            store.insert_outbox!(sp.merge(created_at: NotifyCutover.now_real))
            store.db.after_commit(savepoint: true) { safe_deliver(sp, 'savepoint_hook') }
          end

          raise Sequel::Rollback
        end
      rescue Sequel::Rollback
        # Sequel swallows Rollback for :rollback default semantics; kept for
        # adapters/options that re-raise.
      end

      mark_rolled_back(outer[:event_key], side, credential)
      mark_rolled_back(sp[:event_key], side, sp_credential)
      { outer: outer, released_sp: sp }
    end

    # The headline incident: while the outer write on +authority+ is open, the
    # independent +target+ shard's connection is interrupted. The resulting
    # error aborts the authority transaction, so its commit callback must not
    # run and its row must be absent afterwards.
    def cross_shard_interruption_incident(authority:, target:, credential:, injector:)
      authority_store = @stores.fetch(authority.to_s)
      target_store = @stores.fetch(target.to_s)
      event = event_for(authority, credential, phase: 'incident', kind: 'cross_shard_kill')
      error = nil

      begin
        authority_store.db.transaction do
          authority_store.insert_outbox!(event.merge(created_at: NotifyCutover.now_real))
          authority_store.db.after_commit { safe_deliver(event, 'commit_hook') }

          # The outer write touches the independent target library before it
          # finishes; that target connection drops mid-call.
          injector.interrupt_query!(target_store)
        end
      rescue StandardError => e
        error = { class: e.class.name, message: e.message.to_s[0, 300] }
      end

      mark_rolled_back(event[:event_key], authority, credential)
      { event: event, error: error,
        authority_rows_after: authority_store.row(event[:event_key]) ? 1 : 0 }
    end

    # Seed a committed outbox row with NO commit callback (lost hint / legacy
    # writer / process crash after commit). Only the scanner can deliver it.
    def seed_orphan(side, credential, phase: 'recovery')
      store = @stores.fetch(side.to_s)
      event = event_for(side, credential, phase: phase, kind: 'recovery_orphan')
      store.insert_outbox!(event.merge(created_at: NotifyCutover.now_real))
      event
    end

    # Reproduce the original anti-pattern against Sequel's documented behavior:
    # registering after_commit on a DIFFERENT database that has no open
    # transaction makes Sequel yield the block immediately, inside the outer
    # write on the other shard. Returns the false sends so the drill can prove
    # the corrected wiring never does this.
    def naive_cross_db_callback_repro(authority:, target:, credential:)
      authority_store = @stores.fetch(authority.to_s)
      target_store = @stores.fetch(target.to_s)
      false_sends = []
      key = NotifyCutover.event_key(@run_id, authority, credential)

      authority_store.db.transaction do
        authority_store.insert_outbox!(
          event_for(authority, credential, phase: 'naive', kind: 'naive_doomed')
            .merge(created_at: NotifyCutover.now_real)
        )
        # WRONG: callback bound to the target DB, which is not in a
        # transaction on this thread -> Sequel runs the block right now.
        target_store.db.after_commit do
          false_sends << key
        end
        raise Sequel::Rollback
      end

      { key: key, false_sends: false_sends.size,
        row_persisted: authority_store.row(key) ? true : false }
    end

    def rolled_back?(event_key)
      @rb_mutex.synchronize { @rolled_back_keys.include?(event_key) }
    end

    private

    def safe_deliver(event, origin)
      hook_at = NotifyCutover.now_real
      @bus.deliver(event.merge(hook_at: hook_at), origin)
    rescue StandardError => e
      @hook_errors_mutex.synchronize do
        @hook_errors << { event_key: event[:event_key], error: "#{e.class}: #{e.message}" }
      end
    end

    def mark_rolled_back(event_key, side, credential)
      @rb_mutex.synchronize do
        @rolled_back_keys << { event_key: event_key, source: side.to_s, credential: credential }
      end
    end
  end

  # Deterministic connection-interruption injection. In PostgreSQL mode it
  # terminates the exact backend running a long query on the target shard via
  # pg_stat_activity + pg_terminate_backend (the same kill points used by the
  # live cutover drills). In SQLite/local mode it raises the equivalent
  # disconnect error so the transaction-rollback semantics are still exercised.
  module FaultInjector
    module_function

    def interrupt_query!(store)
      if store.mode == :pg
        interrupt_pg!(store)
      else
        raise Sequel::DatabaseDisconnectError,
              'simulated brief interruption of the target shard connection'
      end
    end

    def interrupt_pg!(store, sleep_seconds: 3.0)
      marker = store.app_name
      admin = store.raw_pg_connection(app_name: "#{marker}-fault-admin")
      killer = Thread.new do
        deadline = NotifyCutover.mono + 8
        loop do
          begin
            row = admin.exec_params(
              "SELECT pid, query FROM pg_stat_activity " \
              'WHERE application_name = $1 AND pid <> pg_backend_pid()',
              [marker]
            ).to_a.first
            if row && row['query'].to_s.include?('pg_sleep')
              admin.exec_params('SELECT pg_terminate_backend($1)', [row['pid']])
              break
            end
          rescue PG::Error
            break
          end
          break if NotifyCutover.mono > deadline

          sleep 0.01
        end
      end

      begin
        # Goes through Sequel's pooled connection for this store; the adapter
        # converts the driver disconnect into Sequel::DatabaseDisconnectError
        # and the pool evicts the dead connection.
        store.db.fetch("SELECT pg_sleep(#{sleep_seconds}) AS interrupted").all
      ensure
        killer.join(8)
        admin.close rescue nil
      end
    end
  end

  # Polls every shard's outbox and delivers any event missing a receipt. This
  # is the durability net for lost commit hints, recipient outages and
  # commit-ack ambiguity.
  class Scanner
    def initialize(stores:, bus:, ledger:, interval: 0.1)
      @stores = stores
      @bus = bus
      @ledger = ledger
      @interval = interval
      @stop = false
      @thread = nil
      @ticks = 0
      @relayed = 0
      @mutex = Mutex.new
    end

    attr_reader :ticks, :relayed

    def start
      @thread = Thread.new { run }
    end

    def run
      until @stop
        tick
        sleep @interval
      end
    end

    def tick
      @mutex.synchronize { @ticks += 1 }
      @stores.each_value do |store|
        store.rows.each do |row|
          next if @ledger.exists?(source: row[:source].to_s, event_key: row[:event_key])

          event = {
            event_key: row[:event_key], run_id: row[:run_id], source: row[:source].to_s,
            credential: row[:credential], phase: row[:phase], kind: row[:kind]
          }
          begin
            if @bus.deliver(event, 'outbox_scan')
              store.mark_relayed(row[:event_key], NotifyCutover.now_real)
              @mutex.synchronize { @relayed += 1 }
            end
          rescue StandardError
            # recipient still unavailable; retry on the next tick
          end
        end
      end
    end

    # Block until every key in source_to_keys has a receipt or timeout.
    def drain!(source_to_keys, timeout: 30, poll: 0.01)
      deadline = NotifyCutover.mono + timeout
      loop do
        return true if @ledger.missing_keys(source_to_keys).empty?
        return false if NotifyCutover.mono > deadline

        sleep poll
      end
    end

    def stop(timeout: 5)
      @stop = true
      @thread&.join(timeout)
    end
  end
end
