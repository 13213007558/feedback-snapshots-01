CREATE TABLE solid_queue_jobs (
  id bigserial PRIMARY KEY,
  queue_name varchar NOT NULL,
  class_name varchar NOT NULL,
  arguments text,
  priority integer DEFAULT 0 NOT NULL,
  active_job_id varchar,
  scheduled_at timestamp(6),
  finished_at timestamp(6),
  concurrency_key varchar,
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL,
  batch_id bigint
);
CREATE INDEX index_solid_queue_jobs_on_active_job_id ON solid_queue_jobs (active_job_id);
CREATE INDEX index_solid_queue_jobs_on_class_name ON solid_queue_jobs (class_name);
CREATE INDEX index_solid_queue_jobs_on_finished_at ON solid_queue_jobs (finished_at);
CREATE INDEX index_solid_queue_jobs_for_filtering ON solid_queue_jobs (queue_name, finished_at);
CREATE INDEX index_solid_queue_jobs_for_alerting ON solid_queue_jobs (scheduled_at, finished_at);
CREATE INDEX index_solid_queue_jobs_on_batch_id ON solid_queue_jobs (batch_id);

CREATE TABLE solid_queue_ready_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  queue_name varchar NOT NULL,
  priority integer DEFAULT 0 NOT NULL,
  created_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_ready_executions_on_job_id ON solid_queue_ready_executions (job_id);
CREATE INDEX index_solid_queue_poll_all ON solid_queue_ready_executions (priority, id);
CREATE INDEX index_solid_queue_poll_by_queue ON solid_queue_ready_executions (queue_name, priority, id);

CREATE TABLE solid_queue_claimed_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  process_id bigint,
  created_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_claimed_executions_on_job_id ON solid_queue_claimed_executions (job_id);
CREATE INDEX index_solid_queue_claimed_executions_on_process_id_and_job_id ON solid_queue_claimed_executions (process_id, job_id);

CREATE TABLE solid_queue_failed_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  error text,
  failure_key varchar,
  failure_uid varchar,
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6)
);
CREATE UNIQUE INDEX index_solid_queue_failed_executions_on_job_id ON solid_queue_failed_executions (job_id);
CREATE UNIQUE INDEX index_solid_queue_failed_executions_on_failure_uid ON solid_queue_failed_executions (failure_uid);
CREATE INDEX index_solid_queue_failed_executions_on_failure_key ON solid_queue_failed_executions (failure_key);

CREATE TABLE solid_queue_failure_dispositions (
  id bigserial PRIMARY KEY,
  failure_key varchar NOT NULL,
  business_key varchar NOT NULL,
  intent_key varchar NOT NULL,
  status varchar NOT NULL,
  job_id bigint,
  finished_at timestamp(6),
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_dispositions_on_failure_key_and_intent_key ON solid_queue_failure_dispositions (failure_key, intent_key);
CREATE INDEX index_solid_queue_failure_dispositions_on_business_key ON solid_queue_failure_dispositions (business_key);
CREATE INDEX index_solid_queue_failure_dispositions_on_job_id ON solid_queue_failure_dispositions (job_id);

CREATE TABLE solid_queue_failure_disposition_attempts (
  id bigserial PRIMARY KEY,
  failure_disposition_id bigint NOT NULL,
  failure_key varchar NOT NULL,
  intent_key varchar NOT NULL,
  job_id bigint NOT NULL,
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_disposition_attempts_on_key_and_job ON solid_queue_failure_disposition_attempts (failure_key, intent_key, job_id);

CREATE TABLE solid_queue_blocked_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  queue_name varchar NOT NULL,
  priority integer DEFAULT 0 NOT NULL,
  concurrency_key varchar NOT NULL,
  expires_at timestamp(6) NOT NULL,
  created_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_blocked_executions_on_job_id ON solid_queue_blocked_executions (job_id);
CREATE INDEX index_solid_queue_blocked_executions_for_release ON solid_queue_blocked_executions (concurrency_key, priority, job_id);
CREATE INDEX index_solid_queue_blocked_executions_for_maintenance ON solid_queue_blocked_executions (expires_at, concurrency_key);

CREATE TABLE solid_queue_scheduled_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  queue_name varchar NOT NULL,
  priority integer DEFAULT 0 NOT NULL,
  scheduled_at timestamp(6) NOT NULL,
  created_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_scheduled_executions_on_job_id ON solid_queue_scheduled_executions (job_id);
CREATE INDEX index_solid_queue_dispatch_all ON solid_queue_scheduled_executions (scheduled_at, priority, job_id);

CREATE TABLE solid_queue_recurring_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  task_key varchar NOT NULL,
  run_at timestamp(6) NOT NULL,
  created_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_recurring_executions_on_job_id ON solid_queue_recurring_executions (job_id);
CREATE UNIQUE INDEX index_solid_queue_recurring_executions_on_task_key_and_run_at ON solid_queue_recurring_executions (task_key, run_at);

CREATE TABLE solid_queue_recurring_tasks (
  id bigserial PRIMARY KEY,
  key varchar NOT NULL,
  schedule varchar NOT NULL,
  command varchar(2048),
  class_name varchar,
  arguments text,
  queue_name varchar,
  priority integer DEFAULT 0,
  static boolean DEFAULT true NOT NULL,
  description text,
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_recurring_tasks_on_key ON solid_queue_recurring_tasks (key);
CREATE INDEX index_solid_queue_recurring_tasks_on_static ON solid_queue_recurring_tasks (static);

CREATE TABLE solid_queue_semaphores (
  id bigserial PRIMARY KEY,
  key varchar NOT NULL,
  value integer DEFAULT 1 NOT NULL,
  expires_at timestamp(6) NOT NULL,
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_semaphores_on_key ON solid_queue_semaphores (key);
CREATE INDEX index_solid_queue_semaphores_on_key_and_value ON solid_queue_semaphores (key, value);
CREATE INDEX index_solid_queue_semaphores_on_expires_at ON solid_queue_semaphores (expires_at);

CREATE TABLE solid_queue_pauses (
  id bigserial PRIMARY KEY,
  queue_name varchar NOT NULL,
  created_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_pauses_on_queue_name ON solid_queue_pauses (queue_name);

CREATE TABLE solid_queue_processes (
  id bigserial PRIMARY KEY,
  kind varchar NOT NULL,
  last_heartbeat_at timestamp(6) NOT NULL,
  supervisor_id bigint,
  pid integer NOT NULL,
  hostname varchar,
  metadata text,
  created_at timestamp(6) NOT NULL,
  name varchar NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_processes_on_name_and_supervisor_id ON solid_queue_processes (name, supervisor_id);
CREATE INDEX index_solid_queue_processes_on_last_heartbeat_at ON solid_queue_processes (last_heartbeat_at);
CREATE INDEX index_solid_queue_processes_on_supervisor_id ON solid_queue_processes (supervisor_id);

CREATE TABLE solid_queue_batches (
  id bigserial PRIMARY KEY,
  active_job_batch_id varchar,
  description varchar,
  on_finish text,
  on_success text,
  on_failure text,
  metadata text,
  total_jobs integer DEFAULT 0 NOT NULL,
  completed_jobs integer DEFAULT 0 NOT NULL,
  failed_jobs integer DEFAULT 0 NOT NULL,
  enqueued_at timestamp(6),
  finished_at timestamp(6),
  failed_at timestamp(6),
  created_at timestamp(6) NOT NULL,
  updated_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_batches_on_active_job_batch_id ON solid_queue_batches (active_job_batch_id);
CREATE INDEX index_solid_queue_batches_on_finished_at ON solid_queue_batches (finished_at);

CREATE TABLE solid_queue_batch_executions (
  id bigserial PRIMARY KEY,
  job_id bigint NOT NULL REFERENCES solid_queue_jobs(id) ON DELETE CASCADE,
  batch_id bigint NOT NULL REFERENCES solid_queue_batches(id) ON DELETE CASCADE,
  created_at timestamp(6) NOT NULL
);
CREATE UNIQUE INDEX index_solid_queue_batch_executions_on_job_id ON solid_queue_batch_executions (job_id);
CREATE INDEX index_solid_queue_batch_executions_on_batch_id ON solid_queue_batch_executions (batch_id);

CREATE TABLE verification_artifacts (
  id bigserial PRIMARY KEY,
  reference varchar NOT NULL,
  active_job_id varchar,
  pid integer,
  ran_at timestamp(6) NOT NULL
);
CREATE INDEX index_verification_artifacts_on_reference ON verification_artifacts (reference);
