# frozen_string_literal: true

class Redis
  module DeviceCatalog
    # Coordinates catalog synchronization across two independent Redis
    # instances during an authority cutover.
    #
    # Pipeline:
    #
    #   listener threads (one per Source manager)
    #     -> enqueue notify hints on a single Queue
    #   sweep thread (optional periodic reconciliation)
    #     -> enqueue reconcile jobs
    #   one applier thread
    #     -> resolve records / scan source
    #     -> StatusLedger#observe (dedup + lost/dup/authority classification)
    #     -> LocalIndex#apply! (exactly one change per effective commit)
    #
    # Serializing application on one thread makes the index mutation order and
    # the ledger transitions deterministic; query threads read the index
    # concurrently through its mutex.
    #
    # Authority model:
    # - While a single source is attached it is the authority.
    # - Attaching a second source enters +overlap+ (the dual-write window):
    #   a commit id presented by either source is claimed once, and every
    #   later observation of the same id is a distinguishable duplicate.
    # - {#handover!} drains in-flight hints, switches authority to the target
    #   and runs a catch-up reconciliation behind a barrier. Afterwards only the
    #   new authority's unknown commits are projected; unknown commits seen
    #   solely on the demoted source are recorded as +non_authoritative+.
    class CutoverSynchronizer
      # A completed authority transition.
      Handover = Struct.new(:from, :to, :at, :barrier_ms, keyword_init: true)

      # @param prefix [String] catalog key prefix shared by the sources
      # @param authority [String] initial authority source name
      # @param reconcile_interval [Float, nil] periodic sweep seconds; nil/0 disables
      # @param error_handler [#call, nil] receives background errors
      def initialize(prefix:, authority: "old", reconcile_interval: 2.0,
                     error_handler: nil)
        @prefix = prefix.to_s
        @authority = authority.to_s
        @overlap = false
        @state_mutex = Mutex.new
        @sources = {}
        @ledger = StatusLedger.new
        @index = LocalIndex.new
        @queue = Queue.new
        @handovers = []
        @change_hooks = []
        @reconcile_interval = reconcile_interval
        @error_handler = error_handler || ->(error) {
          warn "[device-catalog] #{error.class}: #{error.message}"
        }
        @listener_thread = nil
        @sweep_thread = nil
        @closing = false
      end

      attr_reader :prefix, :ledger, :index

      # Register a source and (by default) start its subscription. Registering a
      # second source opens the overlap window.
      #
      # @param source [Source]
      # @param start [Boolean] call {Source#start!} (blocks on subscribe ack)
      # @return [Source]
      def add_source(source, start: true)
        name = source.name
        @sources[name] = source
        source.on_notification { |src, notification| enqueue_notification(src, notification) }
        source.on_reconcile_request { |src| enqueue_reconcile(src.name) }
        source.start! if start
        @state_mutex.synchronize { @overlap = @sources.size >= 2 }
        source
      end

      # @param name [String]
      # @return [Source]
      def source(name)
        @sources[name.to_s] || raise(ArgumentError, "unknown catalog source: #{name.inspect}")
      end

      def sources
        @sources.dup
      end

      # Start the applier and periodic sweep threads.
      def start
        return if @listener_thread&.alive?

        @closing = false
        @listener_thread = Thread.new { applier_loop }
        @listener_thread.name = "device-catalog-applier"
        if @reconcile_interval && @reconcile_interval.positive?
          @sweep_thread = Thread.new { sweep_loop }
          @sweep_thread.name = "device-catalog-sweep"
        end
        true
      end

      # Run one reconciliation on a source and wait until its records and all
      # preceding queue jobs have been applied.
      def reconcile_source(name, timeout: 15, reason: nil)
        enqueue_reconcile(name.to_s, reason: reason)
        barrier(timeout: timeout)
      end

      # Reconcile every attached source and wait for the barrier.
      def reconcile_all(timeout: 20, reason: nil)
        @sources.each_key { |name| enqueue_reconcile(name, reason: reason) }
        barrier(timeout: timeout)
      end

      # Wait until every job enqueued before this call has been processed.
      def barrier(timeout: 15)
        done = Queue.new
        @queue << { kind: :barrier, done: done }
        popped = done.pop(timeout: timeout)
        raise Timeout::Error, "device-catalog barrier timed out after #{timeout}s" if popped.nil?

        true
      end

      # Smooth authority handover to +target+.
      #
      # The barrier first drains live hints already in flight; the authority
      # switch then happens under the state lock; a final reconciliation of
      # the new authority runs behind another barrier so that when this method
      # returns the target's full dataset is reflected in the index.
      #
      # @param target [String] attached source name
      # @param timeout [Float] per-barrier deadline
      # @return [Handover]
      def handover!(target, timeout: 20)
        target_name = target.to_s
        unless @sources.key?(target_name)
          raise ArgumentError, "cannot hand over to unknown source #{target_name.inspect}"
        end

        previous = authority
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        barrier(timeout: timeout)

        @state_mutex.synchronize do
          @authority = target_name
          @overlap = false
        end

        enqueue_reconcile(target_name, reason: :handover)
        barrier(timeout: timeout)

        handover = Handover.new(
          from: previous,
          to: target_name,
          at: Time.now,
          barrier_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round(2)
        )
        @handovers << handover
        handover
      end

      # @return [String] current authority source name
      def authority
        @state_mutex.synchronize { @authority }
      end

      # @return [Boolean] whether both sources are in the dual-write overlap window
      def overlap?
        @state_mutex.synchronize { @overlap }
      end

      # Block until a commit has produced its index change (or the deadline).
      # This is the query-visibility wait used by freshness probes.
      #
      # @param commit_id [String]
      # @param timeout [Float]
      # @return [Change, nil]
      def wait_for_commit(commit_id, timeout: 5)
        deadline = Time.now + timeout
        loop do
          change = @index.change_for(commit_id)
          return change if change

          remaining = deadline - Time.now
          return nil if remaining <= 0

          sleep([remaining, 0.002].min)
        end
      end

      # Register a hook called with every newly applied {LocalIndex::Change}.
      def on_change(&block)
        @change_hooks << block
      end

      # Snapshot of every observable outcome for the verification verdict.
      def report
        entries = @ledger.entries
        current_status = Hash.new(0)
        entries.each { |entry| current_status[entry.status] += 1 }

        changes = @index.changes
        live_latencies = changes
          .select { |change| change.status == Status::APPLIED_LIVE && change.latency_ms }
          .map(&:latency_ms)

        {
          prefix: @prefix,
          authority: authority,
          overlap: overlap?,
          sources: @sources.keys.sort,
          handovers: @handovers.map { |h| h.to_h.merge(at: h.at.to_f) },
          commit_count: entries.length,
          commit_status: current_status,
          outcome_counts: @ledger.outcome_counts,
          index_changes: changes.length,
          latency_ms: summarize_latencies(changes.map(&:latency_ms).compact),
          live_latency_ms: summarize_latencies(live_latencies),
          lost_recovered: entries
            .select { |entry| entry.status == Status::GAP_RECOVERED }
            .map { |entry| entry_to_h(entry) },
          duplicate_notifications: @ledger.duplicate_events.map do |event|
            event.merge(at: event[:at]&.to_f)
          end,
          non_authoritative: entries
            .select { |entry| entry.status == Status::NON_AUTHORITATIVE }
            .map(&:id),
          applied_on_handover: entries
            .select { |entry| entry.status == Status::APPLIED_ON_HANDOVER }
            .map(&:id),
          changes: changes.map { |change| change.to_h.merge(at: change.at.to_f) }
        }
      end

      # Shut down threads and source connections.
      def close
        @closing = true
        @queue << { kind: :stop } if @listener_thread&.alive?
        @listener_thread&.join(3)
        @sweep_thread&.kill
        @sweep_thread&.join(1)
        @sources.each_value { |source| source.close }
        true
      ensure
        @sources.clear
      end

      private

      def enqueue_notification(source, notification)
        @queue << {
          kind: :notify,
          source: source.name,
          key: notification.key.to_s,
          event: notification.event.to_s,
          at: Time.now
        }
      rescue ThreadError
        @error_handler.call(RuntimeError.new("catalog queue closed; dropping notification from #{source.name}"))
      end

      def enqueue_reconcile(name, reason: nil)
        @queue << { kind: :reconcile, source: name, reason: reason }
      rescue ThreadError
        nil
      end

      def applier_loop
        loop do
          job = @queue.pop
          case job[:kind]
          when :stop then break
          when :barrier then job[:done] << :ok
          when :reconcile then safely { process_reconcile(job) }
          when :notify then safely { process_notify(job) }
          end
        end
      rescue StandardError => error
        @error_handler.call(error)
      end

      def sweep_loop
        while sleep(@reconcile_interval)
          break if @closing

          @sources.each_key { |name| enqueue_reconcile(name) }
        end
      end

      def process_reconcile(job)
        source = @sources.fetch(job[:source])
        source.reconcile!.each do |commit|
          process_commit(commit, job[:source], :reconcile, promotion_reason: job[:reason])
        end
      end

      def process_notify(job)
        source = @sources[job[:source]]
        return unless source

        raw = source.command.get(job[:key])
        return if raw.nil? || raw.empty?

        commit = Commit.from_json(raw)
        process_commit(commit, job[:source], :notify)
      end

      def process_commit(commit, source_name, via, promotion_reason: nil)
        decision = @ledger.observe(
          commit,
          source: source_name,
          via: via,
          authority: authority,
          overlap: overlap?,
          promotion_reason: promotion_reason
        )
        return unless decision.apply?

        latency = commit.written_at ? ((Time.now.to_f - commit.written_at) * 1000.0) : nil
        change = @index.apply!(
          commit,
          source: source_name,
          via: via,
          status: decision.outcome,
          latency_ms: latency&.round(2)
        )

        if change
          @ledger.confirm_applied(decision.entry, change, latency)
          @change_hooks.each { |hook| hook.call(change) }
        else
          @ledger.mark_stale(decision.entry)
        end
      end

      def safely
        yield
      rescue StandardError => error
        @error_handler.call(error)
      end

      def summarize_latencies(values)
        return { count: 0 } if values.empty?

        sorted = values.sort
        {
          count: sorted.length,
          min: sorted.first.round(3),
          max: sorted.last.round(3),
          avg: (sorted.sum / sorted.length).round(3),
          p99: sorted[[(sorted.length * 0.99).ceil - 1, 0].max].round(3)
        }
      end

      def entry_to_h(entry)
        {
          id: entry.id,
          device_id: entry.device_id,
          version: entry.version,
          state: entry.state,
          status: entry.status,
          first_source: entry.first_source,
          first_via: entry.first_via,
          first_at: entry.first_at&.to_f,
          change_id: entry.change_id,
          latency_ms: entry.latency_ms,
          observations: entry.observations
        }
      end
    end
  end
end
