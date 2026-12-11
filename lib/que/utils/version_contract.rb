# frozen_string_literal: true

module Que
  module Utils
    # Observability for the job row-version claim contract.
    #
    # A plain `SELECT count(*) FROM que_jobs` reports the total correctly even
    # when a whole backlog generation carries a flag no registered locker
    # claims. These helpers expose the effective per-version backlog and the
    # generations currently registered by live lockers, so an orphaned flag
    # group (never claimable) and a rollback overlap (two generations eligible
    # for one batch) are visible as data rather than inferred from totals.
    module VersionContract
      # Active jobs (neither finished nor expired) grouped by the effective
      # `job_schema_version` flag stamped on each row.
      def job_version_backlog
        result = execute <<~SQL
          SELECT job_schema_version AS version,
                 count(*)            AS count
          FROM public.que_jobs
          WHERE finished_at IS NULL
            AND expired_at IS NULL
          GROUP BY job_schema_version
          ORDER BY job_schema_version
        SQL

        result.each_with_object({}) do |row, hash|
          hash[row.fetch(:version)] = row.fetch(:count)
        end
      end

      # Row schema versions advertised by lockers currently registered in this
      # database's que_lockers table.
      def locker_schema_versions
        execute(
          <<~SQL
            SELECT DISTINCT job_schema_version AS version
            FROM public.que_lockers
            ORDER BY job_schema_version
          SQL
        ).map { |row| row.fetch(:version) }
      end

      # Active backlog versions for which no live locker of that generation is
      # registered. Rows of these versions are counted by the target's total
      # query but cannot be claimed by any current locker.
      def uncovered_job_versions
        job_version_backlog.keys - locker_schema_versions
      end
    end
  end
end
