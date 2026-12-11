# frozen_string_literal: true

# Focused integration tests for the T015 row-version claim contract.
# Runs inside the lab client container against the provided NEW Postgres:
#   ruby -I/work/lib ha/t015/version_contract_test.rb
#
# Uses only minitest + pg (the full Que spec_helper pulls gems that are not in
# the lab image), and migrates a private schema with the real Que migrations.

require 'minitest/autorun'
require_relative 'common'

class VersionContractTest < Minitest::Test
  def setup
    @dsn = T015::Common.new_dsn
    T015::Common.configure_que_pool(@dsn)
    Que.migrate!(version: Que::Migrations::CURRENT_VERSION)
    @admin = T015::Common.pg_connect(@dsn)
    @admin.exec('TRUNCATE que_jobs, que_lockers RESTART IDENTITY CASCADE')

    @pg = PG.connect(@dsn)
    @conn = Que::Connection.wrap(@pg)
    Que::Poller.setup(@conn)
  end

  def teardown
    @conn.execute('SELECT pg_advisory_unlock_all()') rescue nil
    Que::Poller.cleanup(@conn) rescue nil
    @pg.close rescue nil
    @admin.close rescue nil
  end

  def insert_job(version)
    row = @admin.exec_params(
      "INSERT INTO que_jobs
         (job_class, job_schema_version, args, kwargs, data)
       VALUES ('T015::DrillJob', $1, '[]'::jsonb, '{}'::jsonb, '{}'::jsonb)
       RETURNING id",
      [version]
    ).first
    row['id'].to_i
  end

  def locked_ids_on_poller
    @conn.execute(
      "SELECT ((classid::bigint << 32) + objid::bigint) AS id
       FROM pg_locks
       WHERE locktype = 'advisory' AND pid = pg_backend_pid()"
    ).map { |row| row[:id] }
  end

  def poll(claimable: nil, takeover: [])
    poller = Que::Poller.new(
      connection: @conn,
      queue: 'default',
      poll_interval: 1,
      claimable_versions: claimable,
      takeover_versions: takeover,
    )
    poller.poll(priorities: { 32_767 => 20 }, held_locks: [])
  end

  def test_default_policy_is_strict_native_version
    assert_equal [2], Que.claimable_job_schema_versions
    poller = Que::Poller.new(connection: @conn, queue: 'default', poll_interval: 1)
    assert_equal [2], poller.claimable_versions
    assert_equal [], poller.takeover_versions
  end

  def test_default_poll_claims_only_matching_version
    legacy_id = insert_job(1)
    current_id = insert_job(Que.job_schema_version)
    future_id = insert_job(999_999)

    jobs = poll
    assert_equal [current_id], jobs.map(&:id)

    locked = locked_ids_on_poller
    assert_includes locked, current_id
    refute_includes locked, legacy_id
    refute_includes locked, future_id
  end

  def test_explicit_claim_versions_include_legacy
    legacy_id = insert_job(1)
    current_id = insert_job(2)

    jobs = poll(claimable: [1, 2])
    assert_equal [legacy_id, current_id].sort, jobs.map(&:id).sort
  end

  def test_takeover_atomically_restamps_claimed_legacy_rows
    legacy_ids = 3.times.map { insert_job(1) }

    jobs = poll(claimable: [1, 2], takeover: [1])
    assert_equal legacy_ids.sort, jobs.map(&:id).sort
    jobs.each { |job| assert_equal 2, job.job[:job_schema_version] }

    flags = @admin.exec(
      "SELECT id, job_schema_version FROM que_jobs WHERE id IN (#{legacy_ids.join(',')}) ORDER BY id"
    ).to_a
    assert_equal [2, 2, 2], flags.map { |row| row['job_schema_version'].to_i }

    assert_equal legacy_ids.sort, locked_ids_on_poller.sort
  end

  def test_takeover_only_touches_configured_versions
    legacy_id = insert_job(1)
    other_id = insert_job(7)

    jobs = poll(claimable: [1, 7], takeover: [1])
    assert_equal [legacy_id, other_id].sort, jobs.map(&:id).sort

    legacy_flag = @admin.exec(
      "SELECT job_schema_version FROM que_jobs WHERE id = #{legacy_id}"
    ).first['job_schema_version'].to_i
    other_flag = @admin.exec(
      "SELECT job_schema_version FROM que_jobs WHERE id = #{other_id}"
    ).first['job_schema_version'].to_i
    assert_equal 2, legacy_flag
    assert_equal 7, other_flag
  end

  def test_version_coverage_detects_uncovered_backlog
    insert_job(1)

    @admin.exec_params(
      "INSERT INTO que_lockers
         (pid, worker_count, worker_priorities, ruby_pid, ruby_hostname, listening, queues, job_schema_version)
       VALUES ($1, 1, '{10}'::smallint[], $2, 'test-host', true, '{default}', 2)",
      [900_000 + rand(10_000), Process.pid]
    )

    assert_equal({ 1 => 1 }, Que.job_version_backlog)
    assert_equal [2], Que.locker_schema_versions
    assert_equal [1], Que.uncovered_job_versions

    @admin.exec_params(
      "INSERT INTO que_lockers
         (pid, worker_count, worker_priorities, ruby_pid, ruby_hostname, listening, queues, job_schema_version)
       VALUES ($1, 1, '{10}'::smallint[], $2, 'test-host', true, '{default}', 1)",
      [800_000 + rand(10_000), Process.pid]
    )

    assert_equal [1, 2], Que.locker_schema_versions.sort
    assert_equal [], Que.uncovered_job_versions
  end
end
