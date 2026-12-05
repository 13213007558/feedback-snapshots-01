# frozen-string-literal: true
#
# The prepared_statement_receipts extension adds an optional, public
# execution receipt for Sequel prepared statements.
#
# The SQL available on a ticket is usually the *rendered* SQL: on
# adapters that emulate prepared statements (including the mock
# adapter) the bound values have already been interpolated into the
# string, and on native adapters the log only shows the server-side
# statement name.  Rendered SQL cannot answer the audit question
# "which prepared statement instance did Sequel actually use?":
#
#   * The same display name (for example :find_user) can be prepared on
#     more than one Database or connection (two services, two shards,
#     a blue/green handover).  Database#prepared_statements is keyed by
#     name and the newest preparation wins that registry slot.
#   * A failure can occur in three distinct stages: preparing the
#     statement (Dataset#prepare), handing the name to the registry
#     (Database#call), or executing the real adapter call.
#
# This extension records a Receipt for every preparation.  Each receipt
# is a public, serializable certificate carrying the preparation
# provenance (a stable receipt id, the display name, the placeholder
# SQL template, a digest of that template, the caller location and the
# Database/connection origin) plus one Hit per actual call, recording
# which receipt instance was hit, the connection used, the correlated
# adapter call id, the outcome and the failure stage.
#
# Bound parameters are never copied into a receipt.  The public
# Receipt#to_h / inspect / JSON views contain only the placeholder
# template (with +?+ placeholders).  The raw adapter event stream kept
# in the ledger is internal audit data and may contain rendered SQL or
# bind arguments; hits correlate with those events by id.
#
# Identity is assigned to the prepared statement *instance*, not to the
# name, so two statements that share a name but live on different
# connections each keep their own receipt and origin.  The module-level
# Sequel::PreparedStatementReceipts.receipts_for_name aggregates
# receipts across every Database that loaded the extension.
#
# Usage:
#
#   DB.extension :prepared_statement_receipts
#
#   ps = DB[:users].where(name: :$name).prepare(:first, :find_user)
#   ps.call(name: 'alice')
#
#   DB.prepared_statement_receipts.receipts_named(:find_user)
#   # => [#<Sequel::PreparedStatementReceipts::Receipt id="psr-1"
#   #     name=:find_user db="db-123" prepare=:prepared hits=1
#   #     sql="SELECT * FROM users WHERE (name = ?)">]
#
#   DB.prepared_statement_receipts.report.failures
#   Sequel::PreparedStatementReceipts.receipts_for_name(:find_user)
#
# The extension is opt-in and does not change SQL generation or the
# result of any call; it only observes the prepare, handoff and
# adapter-execution seams.
#
# Related: Sequel::PreparedStatementReceipts::Ledger,
# Sequel::PreparedStatementReceipts::Reconciler.

require "digest"

module Sequel
  # Base class for errors raised by the prepared statement receipts
  # extension.
  class PreparedStatementReceiptError < Error
  end

  # Raised by the +prepared_statement_receipts+ extension when
  # Database#call is asked for a name that has no registered prepared
  # statement.  This is the handoff-stage failure, distinct from a
  # preparation failure or an adapter execution failure.
  class PreparedStatementHandoffError < PreparedStatementReceiptError
  end

  module PreparedStatementReceipts
    # Thread-local stack of in-flight hit states, used to correlate
    # adapter calls observed during a traced call with the hit.
    THREAD_STACK_KEY = :sequel_prepared_statement_receipt_hit_stack

    # Human-readable stage labels used by reconciliation reports.
    STAGE_LABELS = {
      :prepare => "prepare",
      :handoff => "handoff",
      :execute => "execute"
    }.freeze

    # A public, immutable record of one actual prepared-statement call.
    # It never contains bound parameters or rendered SQL.
    class Hit
      attr_reader :seq, :at, :duration_ms, :outcome, :stage,
                  :connection_id, :server, :adapter_call_ids,
                  :result_class, :error_class, :error_message

      def initialize(attrs = OPTS)
        @seq = attrs[:seq]
        @at = attrs[:at]
        @duration_ms = attrs[:duration_ms]
        @outcome = attrs[:outcome] # :success or :failure
        @stage = :execute
        @connection_id = attrs[:connection_id]
        @server = attrs[:server]
        @adapter_call_ids = Array(attrs[:adapter_call_ids]).freeze
        @result_class = attrs[:result_class]
        @error_class = attrs[:error_class]
        @error_message = attrs[:error_message]
        freeze
      end

      def success?
        @outcome == :success
      end

      def failure?
        @outcome == :failure
      end

      # Public-safe hash.  Bound parameters are intentionally absent.
      def to_h
        {
          seq: @seq,
          at: @at && @at.utc.iso8601(3),
          duration_ms: @duration_ms,
          outcome: @outcome,
          stage: @stage,
          connection_id: @connection_id,
          server: @server,
          adapter_call_ids: @adapter_call_ids,
          result_class: @result_class,
          error_class: @error_class,
          error_message: @error_message
        }
      end

      def inspect
        "#<#{self.class} seq=#{@seq} outcome=#{@outcome} " \
          "adapter_calls=#{@adapter_call_ids.size} " \
          "connection=#{@connection_id.inspect}#{error_inspect}>"
      end

      private

      def error_inspect
        failure? ? " error=#{@error_class}: #{@error_message}" : ""
      end
    end

    # Public certificate for one prepared statement *instance*.  It
    # retains the preparation information and the ordered hit records,
    # but not the bound parameters used by any hit.
    class Receipt
      attr_reader :id, :name, :sql, :sql_digest, :prepared_at,
                  :prepare_source, :db_token, :database_type, :server,
                  :prepare_status, :prepare_error_class, :prepare_error_message

      def initialize(attrs = OPTS)
        @id = attrs[:id]
        @name = attrs[:name]
        @sql = attrs[:sql]
        @sql_digest = attrs[:sql_digest]
        @prepared_at = attrs[:prepared_at]
        @prepare_source = attrs[:prepare_source]
        @db_token = attrs[:db_token]
        @database_type = attrs[:database_type]
        @server = attrs[:server]
        @prepare_status = attrs[:prepare_status] || :preparing
        @prepare_error_class = nil
        @prepare_error_message = nil
        @hits = []
      end

      def mark_prepared(sql)
        @sql = sql
        @sql_digest = sql ? Digest::SHA256.hexdigest(sql) : nil
        @prepare_status = :prepared
      end

      def mark_failed(error)
        @prepare_status = :failed
        @prepare_error_class = error.class.name
        @prepare_error_message = error.message
      end

      def add_hit(hit)
        Sequel.synchronize { @hits << hit }
      end

      def prepared?
        @prepare_status == :prepared
      end

      def prepare_failed?
        @prepare_status == :failed
      end

      def hits
        Sequel.synchronize { @hits.dup }
      end

      def hit_count
        @hits.size
      end

      def success_count
        @hits.count(&:success?)
      end

      def failure_count
        @hits.count(&:failure?)
      end

      # The failure stage implied by this certificate: :prepare when
      # the statement never prepared, :execute when one of its hits
      # failed, or nil when everything observed so far succeeded.
      def failure_stage
        return :prepare if prepare_failed?
        :execute if @hits.any?(&:failure?)
      end

      # Public-safe representation.  +sql+ is the placeholder template,
      # never the rendered SQL with bound values.
      def to_h
        {
          id: @id,
          name: @name,
          sql: @sql,
          sql_digest: @sql_digest,
          prepared_at: @prepared_at && @prepared_at.utc.iso8601(3),
          prepare_source: @prepare_source,
          db_token: @db_token,
          database_type: @database_type,
          server: @server,
          prepare_status: @prepare_status,
          prepare_error_class: @prepare_error_class,
          prepare_error_message: @prepare_error_message,
          hit_count: hit_count,
          success_count: success_count,
          failure_count: failure_count,
          failure_stage: failure_stage,
          hits: @hits.map(&:to_h)
        }
      end

      def inspect
        "#<#{self.class} id=#{@id.inspect} name=#{@name.inspect} " \
          "db=#{@db_token} server=#{@server.inspect} " \
          "prepare=#{@prepare_status} hits=#{hit_count} " \
          "failures=#{failure_count} sql=#{@sql.inspect}>"
      end
    end

    # Internal record of a single real adapter call observed through
    # Database#log_connection_yield.  Unlike Receipt and Hit this may
    # hold the raw SQL (with interpolated values on emulated adapters)
    # and bind arguments; the ledger adapter stream is internal audit
    # data and must not be treated as part of the public credential.
    class AdapterCall
      attr_reader :id, :at, :sql, :arguments, :connection_id, :server,
                  :receipt_id, :hit_seq

      def initialize(attrs = OPTS)
        @id = attrs[:id]
        @at = attrs[:at]
        @sql = attrs[:sql]
        @arguments = attrs[:arguments]
        @connection_id = attrs[:connection_id]
        @server = attrs[:server]
        @receipt_id = attrs[:receipt_id]
        @hit_seq = attrs[:hit_seq]
      end

      def to_h
        {
          id: @id,
          at: @at && @at.utc.iso8601(3),
          sql: @sql,
          arguments: @arguments,
          connection_id: @connection_id,
          server: @server,
          receipt_id: @receipt_id,
          hit_seq: @hit_seq
        }
      end
    end

    # Record of a Database#call name handoff, including names that
    # could not be resolved to a registered statement.
    class HandoffEvent
      attr_reader :seq, :at, :name, :resolved, :receipt_id, :ps_id,
                  :error_class, :error_message

      def initialize(attrs = OPTS)
        @seq = attrs[:seq]
        @at = attrs[:at]
        @name = attrs[:name]
        @resolved = attrs[:resolved]
        @receipt_id = attrs[:receipt_id]
        @ps_id = attrs[:ps_id]
        @error_class = attrs[:error_class]
        @error_message = attrs[:error_message]
      end

      def resolved?
        @resolved
      end

      def to_h
        {
          seq: @seq,
          at: @at && @at.utc.iso8601(3),
          name: @name,
          resolved: @resolved,
          receipt_id: @receipt_id,
          ps_id: @ps_id,
          error_class: @error_class,
          error_message: @error_message
        }
      end
    end

    # One reconciled execution entry joining a receipt hit with the
    # adapter calls correlated with it.
    class Entry
      attr_reader :receipt, :hit, :adapter_calls

      def initialize(receipt, hit, adapter_calls)
        @receipt = receipt
        @hit = hit
        @adapter_calls = adapter_calls
      end

      def matched_adapter?
        !@hit.nil? && @hit.adapter_call_ids.any? &&
          @hit.adapter_call_ids.all? { |id| @adapter_calls.any? { |call| call.id == id } }
      end

      def failure_stage
        @hit && @hit.failure? ? :execute : nil
      end

      def to_h
        {
          receipt_id: @receipt && @receipt.id,
          name: @receipt && @receipt.name,
          hit: @hit && @hit.to_h,
          adapter_call_ids: @hit && @hit.adapter_call_ids,
          connection_id: @hit && @hit.connection_id,
          matched_adapter: matched_adapter?
        }
      end
    end

    # Reconciliation report for one ledger.
    class Report
      attr_reader :ledger, :entries, :prepare_failures, :handoff_failures

      def initialize(ledger, entries, prepare_failures, handoff_failures)
        @ledger = ledger
        @entries = entries
        @prepare_failures = prepare_failures
        @handoff_failures = handoff_failures
      end

      # Every failure annotation with the stage the on-call needs.
      def failures
        @prepare_failures + @handoff_failures +
          @entries.select { |entry| entry.hit && entry.hit.failure? }.map do |entry|
            {
              stage: :execute,
              stage_label: STAGE_LABELS[:execute],
              name: entry.receipt.name,
              receipt_id: entry.receipt.id,
              connection_id: entry.hit.connection_id,
              hit_seq: entry.hit.seq,
              error_class: entry.hit.error_class,
              error_message: entry.hit.error_message
            }
          end
      end

      def stage_counts
        counts = { :prepare => 0, :handoff => 0, :execute => 0 }
        failures.each { |failure| counts[failure[:stage]] += 1 }
        counts
      end

      # True when there are no failures and every observed hit was
      # correlated with at least one real adapter call.
      def consistent?
        failures.empty? && @entries.all?(&:matched_adapter?)
      end

      def to_h
        {
          db_token: @ledger.token,
          database_type: @ledger.database_type,
          receipt_count: @ledger.receipts.size,
          hit_count: @entries.size,
          stage_counts: stage_counts,
          consistent: consistent?,
          failures: failures,
          entries: @entries.map(&:to_h)
        }
      end
    end

    # Joins the ledger's public receipts/hits with its internal adapter
    # event stream to produce a Report.
    class Reconciler
      def initialize(ledger)
        @ledger = ledger
      end

      def report
        adapter_by_id = @ledger.adapter_calls.each_with_object({}) { |call, hash| hash[call.id] = call }

        entries = @ledger.receipts.flat_map do |receipt|
          receipt.hits.map do |hit|
            calls = hit.adapter_call_ids.map { |id| adapter_by_id[id] }.compact
            Entry.new(receipt, hit, calls)
          end
        end

        prepare_failures = @ledger.receipts.select(&:prepare_failed?).map do |receipt|
          {
            stage: :prepare,
            stage_label: STAGE_LABELS[:prepare],
            name: receipt.name,
            receipt_id: receipt.id,
            db_token: receipt.db_token,
            error_class: receipt.prepare_error_class,
            error_message: receipt.prepare_error_message
          }
        end

        handoff_failures = @ledger.handoff_events.reject(&:resolved?).map do |event|
          {
            stage: :handoff,
            stage_label: STAGE_LABELS[:handoff],
            name: event.name,
            handoff_seq: event.seq,
            error_class: event.error_class,
            error_message: event.error_message
          }
        end

        Report.new(@ledger, entries, prepare_failures, handoff_failures)
      end
    end

    # Per-Database recorder and query surface.  A Database that loads
    # the extension owns exactly one ledger.
    class Ledger
      attr_reader :db, :token, :database_type

      # Process-wide sequence so a receipt id is an unambiguous handle
      # even when the same statement name is prepared on several
      # Database/connection ledgers.
      @@global_receipt_seq = 0

      def self.next_receipt_id
        Sequel.synchronize do
          @@global_receipt_seq += 1
          "psr-#{@@global_receipt_seq}"
        end
      end

      def initialize(db)
        @db = db
        @token = "db-#{db.__id__}"
        @database_type = (db.respond_to?(:adapter_scheme) && db.adapter_scheme) || db.database_type
        @receipts = {}
        @receipts_by_name = Hash.new { |hash, key| hash[key] = [] }
        @adapter_calls = []
        @handoff_events = []
        @ps_receipts = {}.compare_by_identity
        @adapter_seq = 0
        @handoff_seq = 0
        @adapter_call_limit = 1000
        Sequel.synchronize { REGISTRY << self }
      end

      # All preparation certificates, in preparation order.
      def receipts
        Sequel.synchronize { @receipts.values.dup }
      end

      def receipt(id)
        Sequel.synchronize { @receipts[id] }
      end

      # All certificates ever prepared under +name+ on this Database,
      # including superseded and failed preparations.
      def receipts_named(name)
        Sequel.synchronize { @receipts_by_name[name.to_sym].dup }
      end

      # The certificate for the statement instance currently registered
      # under +name+ in Database#prepared_statements, or nil.
      def current_receipt(name)
        ps = @db.prepared_statement(name)
        ps && receipt_for_ps(ps)
      end

      # All hits recorded across all receipts.
      def all_hits
        receipts.flat_map(&:hits)
      end

      # Internal stream of real adapter calls.  May contain bound
      # values or rendered SQL; not part of the public receipt contract.
      def adapter_calls
        Sequel.synchronize { @adapter_calls.dup }
      end

      def handoff_events
        Sequel.synchronize { @handoff_events.dup }
      end

      def report
        Reconciler.new(self).report
      end

      # Reset all recorded state (primarily useful for tests).
      def reset!
        Sequel.synchronize do
          @receipts.clear
          @receipts_by_name.clear
          @adapter_calls.clear
          @handoff_events.clear
          @ps_receipts.clear
          @adapter_seq = 0
          @handoff_seq = 0
        end
        self
      end

      # --- recording API used by the extension hooks ---

      def begin_prepare(name, source:, server:)
        receipt_id = self.class.next_receipt_id
        Sequel.synchronize do
          receipt = Receipt.new(
            id: receipt_id,
            name: name.to_sym,
            prepared_at: Time.now,
            prepare_source: source,
            db_token: @token,
            database_type: @database_type,
            server: server || :default,
            prepare_status: :preparing
          )
          @receipts[receipt.id] = receipt
          @receipts_by_name[receipt.name] << receipt
          receipt
        end
      end

      def complete_prepare(receipt, template_sql)
        receipt.mark_prepared(template_sql)
        receipt
      end

      def fail_prepare(receipt, error)
        receipt.mark_failed(error)
        receipt
      end

      def bind_ps(ps, receipt)
        Sequel.synchronize { @ps_receipts[ps] = receipt }
      end

      def receipt_for_ps(ps)
        Sequel.synchronize { @ps_receipts[ps] }
      end

      def record_handoff(name, ps, receipt)
        event = HandoffEvent.new(
          seq: next_handoff_seq,
          at: Time.now,
          name: name.to_sym,
          resolved: true,
          receipt_id: receipt && receipt.id,
          ps_id: ps.__id__
        )
        Sequel.synchronize { @handoff_events << event }
        event
      end

      def record_handoff_failure(name, error)
        event = HandoffEvent.new(
          seq: next_handoff_seq,
          at: Time.now,
          name: name.to_sym,
          resolved: false,
          error_class: error.class.name,
          error_message: error.message
        )
        Sequel.synchronize { @handoff_events << event }
        event
      end

      # Observe a real adapter call from Database#log_connection_yield.
      def record_adapter_call(sql, conn, args)
        stack = Thread.current[THREAD_STACK_KEY]
        state = stack && stack.last
        call = AdapterCall.new(
          id: next_adapter_seq,
          at: Time.now,
          sql: sql,
          arguments: args,
          connection_id: connection_id(conn),
          server: connection_server(conn),
          receipt_id: state && state.receipt.id,
          hit_seq: state && state.seq
        )
        Sequel.synchronize do
          @adapter_calls << call
          @adapter_calls.shift while @adapter_calls.size > @adapter_call_limit
        end
        state.link_adapter_call(call) if state
        call
      end

      # Run a prepared-statement call while correlating adapter events.
      def trace_hit(receipt)
        state = HitState.new(receipt, receipt.hit_count + 1)
        stack = Thread.current[THREAD_STACK_KEY]
        unless stack
          stack = []
          Thread.current[THREAD_STACK_KEY] = stack
        end
        stack.push(state)
        timer = Sequel.start_timer
        begin
          result = yield
        rescue => error
          duration_ms = (Sequel.elapsed_seconds_since(timer) * 1000).round(3)
          hit = build_hit(receipt, state, :failure, duration_ms, error: error)
          receipt.add_hit(hit)
          raise
        else
          duration_ms = (Sequel.elapsed_seconds_since(timer) * 1000).round(3)
          hit = build_hit(receipt, state, :success, duration_ms, result: result)
          receipt.add_hit(hit)
          result
        ensure
          stack.pop if stack.last == state
        end
      end

      # Location of the prepare call outside Sequel and the Ruby
      # standard library, mirroring the provenance extension's caller
      # filtering.
      def prepare_caller_source
        sequel_lib = (File.expand_path("../../..", __FILE__) + "/").freeze
        stdlib = RbConfig::CONFIG["rubylibdir"]
        caller.find do |line|
          !(line.start_with?(sequel_lib, stdlib, "<internal"))
        end
      end

      private

      def build_hit(receipt, state, outcome, duration_ms, error: nil, result: nil)
        Hit.new(
          seq: state.seq,
          at: Time.now,
          duration_ms: duration_ms,
          outcome: outcome,
          connection_id: state.connection_id,
          server: state.server,
          adapter_call_ids: state.adapter_call_ids,
          result_class: outcome == :success && !result.nil? ? result.class.name : nil,
          error_class: error && error.class.name,
          error_message: error && error.message
        )
      end

      def next_adapter_seq
        Sequel.synchronize { @adapter_seq += 1 }
      end

      def next_handoff_seq
        Sequel.synchronize { @handoff_seq += 1 }
      end

      def connection_id(conn)
        conn ? "conn-#{conn.__id__}" : nil
      end

      def connection_server(conn)
        return nil unless conn.respond_to?(:server)
        server = conn.server
        server.is_a?(Symbol) ? server : server.to_s
      end

      # Mutable in-flight hit state used to correlate adapter events.
      class HitState
        attr_reader :receipt, :seq, :adapter_call_ids
        attr_accessor :connection_id, :server

        def initialize(receipt, seq)
          @receipt = receipt
          @seq = seq
          @adapter_call_ids = []
          @connection_id = nil
          @server = nil
        end

        def link_adapter_call(call)
          @adapter_call_ids << call.id
          @connection_id ||= call.connection_id
          @server ||= call.server
        end
      end
    end

    # Shared call wrapper installed on each prepared statement returned
    # by the instrumented #prepare.  It resolves the receipt bound to
    # the statement instance and traces the hit.
    module CallInstrumentation
      def call(bind_vars = OPTS, &block)
        ledger = db.respond_to?(:prepared_statement_receipt_ledger) ? db.prepared_statement_receipt_ledger : nil
        receipt = ledger && ledger.receipt_for_ps(self)
        if receipt
          ledger.trace_hit(receipt) { super(bind_vars, &block) }
        else
          super(bind_vars, &block)
        end
      end
    end

    # Database-side hooks: ledger ownership, name handoff and the real
    # adapter-call observation seam.
    module DatabaseMethods
      def self.extended(db)
        db.instance_exec do
          @prepared_statement_receipt_ledger ||= Ledger.new(self)
          unless @prepared_statement_receipt_datasets_extended
            extend_datasets(DatasetMethods)
            @prepared_statement_receipt_datasets_extended = true
          end
        end
      end

      attr_reader :prepared_statement_receipt_ledger

      # The ledger of public receipts and internal adapter events for
      # this Database.
      def prepared_statement_receipts
        @prepared_statement_receipt_ledger
      end

      # Instrument the name -> prepared-statement handoff.  A missing
      # name is recorded as a handoff-stage failure and raises a clear
      # Sequel::PreparedStatementHandoffError instead of a raw
      # NoMethodError on nil.
      def call(ps_name, hash = OPTS, &block)
        ledger = @prepared_statement_receipt_ledger
        ps = prepared_statement(ps_name)

        if ps.nil?
          error = PreparedStatementHandoffError.new(
            "No prepared statement is registered under name #{ps_name.inspect} on #{inspect}; " \
            "registered names: #{prepared_statements.keys.map(&:inspect).join(', ') || '(none)'}"
          )
          ledger.record_handoff_failure(ps_name, error)
          raise error
        end

        receipt = ledger.receipt_for_ps(ps)
        ledger.record_handoff(ps_name, ps, receipt)
        super(ps_name, hash, &block)
      end

      # Observe every real adapter call passing through Sequel's logging
      # seam, capturing the connection identity and (internally) the
      # SQL and arguments.
      def log_connection_yield(sql, conn, args = nil)
        @prepared_statement_receipt_ledger.record_adapter_call(sql, conn, args)
        super
      end
    end

    # Dataset-side hook around Dataset#prepare.
    module DatasetMethods
      def prepare(type, name, *values)
        ledger = db.prepared_statement_receipt_ledger
        source = ledger.prepare_caller_source
        server = @opts[:server]
        receipt = ledger.begin_prepare(name, source: source, server: server)

        ps =
          begin
            super(type, name, *values)
          rescue => error
            ledger.fail_prepare(receipt, error)
            raise
          end

        template = ps.prepared_sql
        ledger.complete_prepare(receipt, template)

        tracked = ps.with_extend(CallInstrumentation)
        ledger.bind_ps(tracked, receipt)
        db.set_prepared_statement(name, tracked)
        tracked
      end
    end

    # All ledgers for Databases that loaded the extension in this
    # process.
    REGISTRY = []

    module_function

    # Every ledger currently registered.
    def ledgers
      Sequel.synchronize { REGISTRY.dup }
    end

    # Every receipt prepared under +name+ across every instrumented
    # Database/connection.  Returns an array of [ledger, receipt]
    # pairs, so same-named statements on different connections can
    # each explain their own origin.
    def receipts_for_name(name)
      ledgers.flat_map do |ledger|
        ledger.receipts_named(name).map { |receipt| [ledger, receipt] }
      end
    end

    # Reconcile every ledger in the process.
    def reconcile_all
      ledgers.map(&:report)
    end
  end

  Database.register_extension(:prepared_statement_receipts, PreparedStatementReceipts::DatabaseMethods)
end
