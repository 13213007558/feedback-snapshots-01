# frozen_string_literal: true

module Que
  VERSION = '2.4.1'

  # The job-row format version written by this build and understood by its
  # workers. It is deliberately distinct from Que::Migrations::CURRENT_VERSION,
  # which records the database schema version in the que_jobs table comment.
  #
  # Rows enqueued by Que 1.x carry 1 here (their keyword arguments live inside
  # `args`); rows from Que 2 carry 2 (positional args in `args`, keywords in
  # `kwargs`). The value is the authoritative "effective row version" used by
  # the claim contract.
  def self.job_schema_version
    2
  end

  # The row schema versions that lockers in this process are allowed to claim.
  #
  # The default is the single native version, preserving Que's generation
  # isolation: a locker only claims rows stamped by its own row format (this is
  # enforced by the "different job schema versions" coverage in
  # spec/que/locker_spec.rb). During the Que 1 -> 2 upgrade the supported
  # procedure is to keep a Que 1.x locker running until every version-1 row has
  # finished, since a Que 2 worker cannot safely interpret version-1 payloads.
  #
  # For an online takeover of an independent target database that already holds
  # forward-compatible backlog, a process may widen the set explicitly with
  # Que.claimable_job_schema_versions= or the `claim_versions:` Locker/Poller
  # option. Combined with `takeover_versions`, a claimed legacy row is
  # atomically re-stamped to #job_schema_version while its advisory lock is
  # held, so ownership moves to the current generation and the two generations'
  # eligible sets stop overlapping during a rollback window.
  def self.claimable_job_schema_versions
    configured = Array(@claimable_job_schema_versions).map(&:to_i).uniq.sort
    configured.empty? ? [job_schema_version] : configured
  end

  def self.claimable_job_schema_versions=(versions)
    @claimable_job_schema_versions = Array(versions)
  end
end
