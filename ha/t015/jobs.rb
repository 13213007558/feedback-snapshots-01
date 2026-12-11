# frozen_string_literal: true

# Job classes for the T015 row-version cutover drill.
#
# The same file is loaded inside the fixed generation (Que.job_schema_version
# == 2, /work/lib) and the legacy generation (flag == 1, ha/t015/legacy_lib).
# The special batches use positional arguments only, so the Que 1 `args` vs
# Que 2 `args`+`kwargs` payload distinction cannot change their meaning.

module T015
  class NotReady < StandardError; end

  # Gated business job. Every attempt is recorded in t015_attempts (including
  # attempts made while the handler is not ready). A success receipt in
  # t015_outputs is written only after the readiness gate opens, and the
  # upsert keeps an execution counter so a duplicated delivery is observable.
  #
  # The job finishes (rather than being destroyed) so the row remains with
  # finished_at set for final version/ownership inspection.
  class DrillJob < Que::Job
    self.retry_interval      = proc { |_count| 0.2 }
    self.maximum_retry_count = 10_000

    def run(scope, business_key, _phase = 'drill')
      row_version = que_attrs[:job_schema_version] || Que.job_schema_version

      Que.execute(
        'INSERT INTO t015_attempts (scope, business_key, row_version, at) ' \
        'VALUES ($1, $2, $3, now())',
        [scope, business_key, row_version]
      )

      gate = Que.execute(
        'SELECT ready, opened_at FROM t015_gate WHERE scope = $1',
        [scope]
      ).first

      unless gate && gate[:ready]
        raise NotReady, "handler for scope #{scope.inspect} is not ready"
      end

      Que.execute(
        <<~SQL,
          INSERT INTO t015_outputs
            (scope, business_key, row_version, exec_count, first_at, last_exec_at)
          VALUES ($1, $2, $3, 1, now(), now())
          ON CONFLICT (scope, business_key) DO UPDATE
            SET exec_count    = t015_outputs.exec_count + 1,
                row_version   = EXCLUDED.row_version,
                last_exec_at  = now()
        SQL
        [scope, business_key, row_version]
      )

      finish
    end
  end

  # Continuous healthy traffic. Always ready; writes one idempotent heartbeat
  # receipt per business key and finishes the row.
  class HealthJob < Que::Job
    self.retry_interval      = proc { |_count| 0.1 }
    self.maximum_retry_count = 1_000

    def run(side, business_key)
      row_version = que_attrs[:job_schema_version] || Que.job_schema_version

      Que.execute(
        <<~SQL,
          INSERT INTO t015_outputs
            (scope, business_key, row_version, exec_count, first_at, last_exec_at)
          VALUES ($1, $2, $3, 1, now(), now())
          ON CONFLICT (scope, business_key) DO UPDATE
            SET exec_count    = t015_outputs.exec_count + 1,
                row_version   = EXCLUDED.row_version,
                last_exec_at  = now()
        SQL
        ["health:#{side}", business_key, row_version]
      )

      finish
    end
  end
end
