# frozen_string_literal: true

class Redis
  module DeviceCatalog
    # One independent Redis instance participating in a catalog cutover.
    #
    # A source owns two connections with disjoint roles:
    #
    # - +command+ is an ordinary client used for reconciliation scans, record
    #   reads and the server-side notification switch. It never subscribes.
    # - +manager+ is a {Redis::KeyspaceNotifications::Manager} with its own
    #   subscription connection and listener thread. Its handler only enqueues
    #   hints; all real work happens on the synchronizer's applier thread.
    #
    # The source does not decide authority or deduplicate; it transports
    # observations with its name attached, so the ledger can tell a mirror
    # notification from the other instance apart from the primary stream.
    class Source
      # @return [String] source identity ("old", "new", ...) used in every record
      attr_reader :name
      # @return [String] key prefix owned by this catalog run
      attr_reader :prefix
      # @return [Redis] ordinary command client
      attr_reader :command
      # @return [Redis::KeyspaceNotifications::Manager] subscription manager
      attr_reader :manager
      # @return [String, nil] subscribed psubscribe pattern
      attr_reader :pattern
      # @return [#call, nil] receives non-fatal source errors
      attr_reader :error_handler

      def initialize(name:, prefix:, command:, manager:, error_handler: nil)
        @name = name.to_s
        @prefix = prefix.to_s
        @command = command
        @manager = manager
        @error_handler = error_handler || self.class.default_error_handler(name)
        @notification_callback = nil
        @reconcile_requested = nil
        @pattern = nil
      end

      # Build a production source against one Redis endpoint.
      #
      # @param name [String]
      # @param host [String]
      # @param port [Integer]
      # @param prefix [String]
      # @param db [Integer]
      # @param timeout [Float]
      # @param error_handler [#call, nil]
      # @param reconnect_attempts [Integer, Array] manager reconnect schedule
      # @return [Source]
      def self.connect(name, host:, port:, prefix:, db: 0, timeout: 5,
                       error_handler: nil, reconnect_attempts: nil)
        command = Redis.new(
          host: host, port: port, db: db, timeout: timeout,
          connect_timeout: timeout, reconnect_attempts: 2
        )
        subscriber = Redis.new(
          host: host, port: port, db: db, timeout: timeout,
          connect_timeout: timeout, reconnect_attempts: 0
        )
        manager_error_handler = error_handler || default_error_handler(name)
        manager_options = { error_handler: manager_error_handler }
        manager_options[:reconnect_attempts] = reconnect_attempts if reconnect_attempts
        manager = subscriber.keyspace_notifications(**manager_options)
        new(name: name, prefix: prefix, command: command, manager: manager,
            error_handler: manager_error_handler)
      end

      # Register the callback invoked with each parsed {KeyspaceNotifications::Notification}.
      def on_notification(&block)
        @notification_callback = block
      end

      # Register the callback invoked when the subscription session reconnects
      # after a lossy gap (the safe moment to request reconciliation).
      def on_reconcile_request(&block)
        @reconcile_requested = block
      end

      # Subscribe to every catalog key under the prefix. Blocks until the server
      # acknowledges the psubscribe (see Manager#subscribe).
      #
      # @param pattern [String, nil] override the derived keyspace pattern
      def start!(pattern: nil)
        @pattern = (pattern || KeyspaceNotifications::Channels.keyspace("#{@prefix}:*", db: 0)).to_s.b
        @manager.on_reconnect { @reconcile_requested&.call(self) }
        @manager.subscribe(@pattern) { |notification| handle_notification(notification) }
        true
      end

      # Pull every catalog commit/device record currently visible on this source.
      # This is the gap-closing reconciliation: pub/sub only delivers events
      # emitted while subscribed, so the current dataset is re-read on attach,
      # after reconnect and on the periodic safety sweep.
      #
      # @return [Array<Commit>] parsed records (commit records plus current device
      #   records; the ledger deduplicates by commit id)
      def reconcile!
        catalog_keys = scan_catalog_keys
        return [] if catalog_keys.empty?

        raw_values = @command.pipelined do |pipeline|
          catalog_keys.each { |_kind, _ident, key| pipeline.get(key) }
        end

        records = []
        catalog_keys.each_with_index do |(_kind, _ident, key), index|
          raw = raw_values[index]
          next if raw.nil? || raw.empty?

          records << Commit.from_json(raw)
        rescue ArgumentError => error
          report_error(error)
        end
        records
      end

      # Enable classic keyspace notifications on the server (runtime CONFIG SET;
      # managed Redis may restrict this, in which case ops sets it in conf).
      def enable_notifications!(flags = "KEA")
        @command.config(:set, "notify-keyspace-events", flags)
      end

      def ping
        @command.ping
      end

      # Fault-injection hook for cutover drills: kill every pub/sub client on
      # this Redis (including this source's subscription connection) without
      # touching ordinary command connections. The manager detects the dead
      # session, reconnects and replays; events written in the gap are lost and
      # recovered by reconciliation.
      def kill_pubsub_connections!
        @command.client("kill", "type", "pubsub")
      end

      def close
        @manager.close(timeout: 2) rescue nil
        @command.close rescue nil
      end

      private

      def handle_notification(notification)
        @notification_callback&.call(self, notification)
      rescue StandardError => e
        report_error(e)
      end

      # @return [Array<Array(Symbol, String, String)>] [kind, ident, key]
      def scan_catalog_keys
        matches = @command.scan_each(match: "#{@prefix}:*", count: 256).to_a
        matches.filter_map do |key|
          classified = Commit.parse_key(@prefix, key)
          next unless classified

          kind, ident = classified
          [kind, ident, key.to_s]
        end
      end

      def report_error(error)
        @error_handler.call(error)
      end

      def self.default_error_handler(name)
        ->(error) { warn "[device-catalog:#{name}] #{error.class}: #{error.message}" }
      end
    end
  end
end
