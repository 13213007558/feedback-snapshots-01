# frozen_string_literal: true

require 'spec_helper'

describe Que::Utils::VersionContract do
  let :connection do
    Que::Connection.wrap(EXTRA_PG_CONNECTION)
  end

  after do
    connection.execute 'SELECT pg_advisory_unlock_all()'
  end

  def insert_job_with_version(version)
    DB[:que_jobs].insert(
      job_class: 'Que::Job',
      priority: 100,
      job_schema_version: version,
    )
  end

  def poll_once(claimable: nil, takeover: [])
    Que::Poller.setup(connection)
    poller =
      Que::Poller.new(
        connection: connection,
        queue: 'default',
        poll_interval: 5,
        claimable_versions: claimable,
        takeover_versions: takeover,
      )
    metajobs = poller.poll(priorities: { 32_767 => 20 }, held_locks: [])
    Que::Poller.cleanup(connection)
    metajobs
  end

  it 'defaults the claim policy to the native job schema version' do
    assert_equal [Que.job_schema_version], Que.claimable_job_schema_versions

    poller = Que::Poller.new(connection: connection, queue: 'default', poll_interval: 5)
    assert_equal [Que.job_schema_version], poller.claimable_versions
    assert_equal [], poller.takeover_versions
  end

  it 'only claims rows whose version matches the default policy' do
    legacy_id  = insert_job_with_version(1)
    current_id = insert_job_with_version(Que.job_schema_version)
    foreign_id = insert_job_with_version(999_999)

    jobs = poll_once
    assert_equal [current_id], jobs.map(&:id)

    locked =
      connection.execute(
        "SELECT ((classid::bigint << 32) + objid::bigint) AS id
         FROM pg_locks
         WHERE locktype = 'advisory' AND pid = pg_backend_pid()"
      ).map { |row| row[:id] }

    assert_includes locked, current_id
    refute_includes locked, legacy_id
    refute_includes locked, foreign_id
  end

  it 'claims explicitly configured legacy versions' do
    legacy_id  = insert_job_with_version(1)
    current_id = insert_job_with_version(2)

    jobs = poll_once(claimable: [1, 2])
    assert_equal [legacy_id, current_id].sort, jobs.map(&:id).sort
  end

  it 'atomically re-stamps takeover versions at claim time' do
    legacy_ids = 3.times.map { insert_job_with_version(1) }

    jobs = poll_once(claimable: [1, 2], takeover: [1])
    assert_equal legacy_ids.sort, jobs.map(&:id).sort
    jobs.each { |job| assert_equal 2, job.job[:job_schema_version] }

    assert_equal(
      [2, 2, 2],
      legacy_ids.map { |id| DB[:que_jobs].where(id: id).get(:job_schema_version) }
    )
  end

  it 'reports backlog versions with no registered locker generation' do
    insert_job_with_version(1)

    DB[:que_lockers].insert(
      pid: 900_001,
      worker_count: 1,
      worker_priorities: [10],
      ruby_pid: Process.pid,
      ruby_hostname: 'spec-host',
      listening: true,
      queues: ['default'],
      job_schema_version: Que.job_schema_version,
    )

    assert_equal({ 1 => 1 }, Que.job_version_backlog)
    assert_equal [Que.job_schema_version], Que.locker_schema_versions
    assert_equal [1], Que.uncovered_job_versions
  end
end
