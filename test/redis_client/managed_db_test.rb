# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)

require "minitest/autorun"
require "redis_client"
require_relative "../support/fake_transport"

class RedisClient
  # Exercises the managed logical-database lock against an in-memory transport.
  # No Redis server is required: the fake driver records every command sent so
  # the tests can assert which logical database the traffic belongs to.
  class ManagedDBTest < Minitest::Test
    SHARED_ADDRESS = { host: "shared.redis.internal", port: 6379 }.freeze

    def build_client(recorder, **overrides)
      driver = FakeTransport.build_driver(recorder)
      config = RedisClient.config(**SHARED_ADDRESS, driver: driver, protocol: 3, **overrides)
      config.new_client
    end

    # Two jobs share the same service address but are pinned to different dbs.
    def test_same_address_two_clients_stay_on_their_own_logical_db
      jobs_recorder = FakeTransport::Recorder.new
      metrics_recorder = FakeTransport::Recorder.new

      jobs = build_client(jobs_recorder, db: 1, permitted_dbs: [1, 2])
      metrics = build_client(metrics_recorder, db: 2, permitted_dbs: [1, 2])

      jobs.call("SET", "job", "queued")
      metrics.call("SET", "metric", "1")

      assert_equal ["HELLO", "SELECT", "SET"], jobs_recorder.command_names
      assert_equal ["HELLO", "SELECT", "SET"], metrics_recorder.command_names

      assert_equal [1], jobs_recorder.select_commands.map { |entry| entry[:command][1].to_i }
      assert_equal [2], metrics_recorder.select_commands.map { |entry| entry[:command][1].to_i }

      # The recorded business write is bound to the connection's logical db.
      assert_equal 1, jobs_recorder.commands.last[:db]
      assert_equal 2, metrics_recorder.commands.last[:db]

      assert_equal [1], jobs_recorder.connections
      assert_equal [2], metrics_recorder.connections
    end

    def test_missing_db_on_managed_config_is_distinctly_rejected
      error = assert_raises(RedisClient::MissingDBError) do
        build_client(FakeTransport::Recorder.new, permitted_dbs: [1, 2])
      end

      assert_kind_of RedisClient::ConfigError, error
      assert_includes error.message, "explicit logical database"
    end

    def test_db_outside_allowlist_is_distinctly_rejected
      error = assert_raises(RedisClient::DBNotPermittedError) do
        build_client(FakeTransport::Recorder.new, db: 9, permitted_dbs: [1, 2])
      end

      assert_kind_of RedisClient::ConfigError, error
      assert_includes error.message, "9"
    end

    def test_unmanaged_config_keeps_default_db_and_no_lock
      recorder = FakeTransport::Recorder.new
      client = build_client(recorder)

      refute_predicate client.config, :db_lock?
      client.call("PING")

      assert_equal ["HELLO", "PING"], recorder.command_names
      refute_includes recorder.command_names, "SELECT"
    end

    def test_empty_allowlist_is_rejected
      error = assert_raises(ArgumentError) do
        build_client(FakeTransport::Recorder.new, db: 1, permitted_dbs: [])
      end

      assert_includes error.message, "at least one database"
    end

    def test_non_integer_allowlist_entry_is_rejected
      error = assert_raises(ArgumentError) do
        build_client(FakeTransport::Recorder.new, db: 1, permitted_dbs: ["nope"])
      end

      assert_includes error.message, "must contain Integers"
    end

    def test_allowlist_accepts_single_value_and_numeric_strings
      recorder = FakeTransport::Recorder.new
      client = build_client(recorder, db: "1", permitted_dbs: 1)

      assert_equal [1], client.config.permitted_dbs
      assert_equal 1, client.config.db
      client.call("PING")
      assert_equal [1], recorder.selected_dbs
    end

    def test_managed_lock_works_with_a_redis_url
      recorder = FakeTransport::Recorder.new
      driver = FakeTransport.build_driver(recorder)
      config = RedisClient.config(url: "redis://shared.redis.internal:6379/1", driver: driver, permitted_dbs: [1, 2])
      client = config.new_client

      client.call("PING")
      assert_equal 1, config.db
      assert_equal [1], recorder.selected_dbs
    end

    def test_sentinel_applies_lock_to_data_node_but_not_sentinel_controls
      config = RedisClient.sentinel(
        name: "cache",
        sentinels: [{ host: "127.0.0.1", port: 26379 }],
        db: 1,
        permitted_dbs: [1, 2],
      )

      assert_predicate config, :db_lock?
      assert_equal 1, config.db
      refute_predicate config.sentinels.first, :db_lock?
      assert_equal 0, config.sentinels.first.db
    end

    def test_sentinel_lock_still_requires_an_explicit_db
      assert_raises(RedisClient::MissingDBError) do
        RedisClient.sentinel(
          name: "cache",
          sentinels: [{ host: "127.0.0.1", port: 26379 }],
          permitted_dbs: [1, 2],
        )
      end
    end

    def test_normal_reconnect_reissues_the_permitted_select
      recorder = FakeTransport::Recorder.new
      client = build_client(recorder, db: 1, permitted_dbs: [1, 2], reconnect_attempts: 1)

      client.call("PING")

      # Drop the underlying connection; the next command triggers a reconnect.
      raw = client.instance_variable_get(:@raw_connection)
      raw.close
      refute_predicate client, :connected?

      client.call("GET", "job")

      assert_equal 2, recorder.connections.size
      assert_equal [1, 1], recorder.connections
      assert_equal [1, 1], recorder.select_commands.map { |entry| entry[:command][1].to_i }
      assert_equal 1, recorder.commands.last[:db]
    end

    def test_reconnect_after_switch_reselects_the_current_permitted_db
      recorder = FakeTransport::Recorder.new
      client = build_client(recorder, db: 1, permitted_dbs: [1, 2])

      client.call("PING")
      client.select_db(2)
      client.instance_variable_get(:@raw_connection).close

      client.call("GET", "job")

      assert_equal [1, 2], recorder.connections
      assert_equal [1, 2, 2], recorder.select_commands.map { |entry| entry[:command][1].to_i }
      assert_equal 2, recorder.commands.last[:db]
    end

    def test_connection_failure_is_reported_and_does_not_bypass_the_lock
      recorder = FakeTransport::Recorder.new
      recorder.fail_next_connect = true
      client = build_client(recorder, db: 1, permitted_dbs: [1, 2])

      assert_raises(RedisClient::CannotConnectError) do
        client.call("PING")
      end

      # Nothing was ever sent because the transport refused to connect.
      assert_empty recorder.commands
      assert_empty recorder.connections
    end

    def test_explicit_switch_to_permitted_db_moves_later_traffic
      recorder = FakeTransport::Recorder.new
      client = build_client(recorder, db: 1, permitted_dbs: [1, 2])

      client.call("SET", "job", "a")
      client.select_db(2)

      assert_equal 2, client.config.db
      assert_equal [1, 2], recorder.selected_dbs

      client.call("SET", "job", "b")
      assert_equal 2, recorder.commands.last[:db]
      assert_equal [1, 1, 1, 2, 2], recorder.commands.map { |entry| entry[:db] }
    end

    def test_explicit_switch_to_unapproved_db_is_rejected_before_sending
      recorder = FakeTransport::Recorder.new
      client = build_client(recorder, db: 1, permitted_dbs: [1, 2])

      client.call("SET", "job", "a")
      sent_before = recorder.commands.size

      error = assert_raises(RedisClient::DBNotPermittedError) do
        client.select_db(9)
      end

      assert_kind_of RedisClient::ConfigError, error
      assert_equal 1, client.config.db
      assert_equal sent_before, recorder.commands.size
      assert_equal [1], recorder.selected_dbs

      # The client keeps working on the originally approved database.
      client.call("GET", "job")
      assert_equal 1, recorder.commands.last[:db]
    end

    def test_raw_select_to_unapproved_db_is_blocked
      recorder = FakeTransport::Recorder.new
      client = build_client(recorder, db: 1, permitted_dbs: [1, 2])
      client.call("PING")
      prelude_selects = recorder.select_commands.size

      error = assert_raises(RedisClient::DBNotPermittedError) do
        client.call("SELECT", "9")
      end

      assert_kind_of RedisClient::ConfigError, error
      assert_predicate error, :final?
      refute_nil error.config
      assert_includes error.message, "redis://shared.redis.internal:6379/1"
      assert_equal prelude_selects, recorder.select_commands.size
      assert_equal [1], recorder.selected_dbs
    end

    def test_pipelined_select_to_unapproved_db_is_blocked
      recorder = FakeTransport::Recorder.new
      client = build_client(recorder, db: 1, permitted_dbs: [1, 2])

      assert_raises(RedisClient::DBNotPermittedError) do
        client.pipelined do |pipeline|
          pipeline.call("SELECT", "9")
          pipeline.call("GET", "job")
        end
      end

      refute_includes recorder.command_names, "SELECT"
    end

    def test_config_errors_are_final_and_not_retried
      recorder = FakeTransport::Recorder.new
      client = build_client(recorder, db: 1, permitted_dbs: [1, 2], reconnect_attempts: 3)

      error = assert_raises(RedisClient::DBNotPermittedError) do
        client.select_db(9)
      end

      assert_predicate error, :final?
      refute_predicate error, :retriable?
      assert_empty recorder.connections
    end
  end
end
