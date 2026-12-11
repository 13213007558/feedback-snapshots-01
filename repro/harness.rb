# Standalone Solid Queue dual-Postgres failover harness.
# Drives the real Solid Queue models (Semaphore, BlockedExecution, Ready/Claimed)
# against two independent Postgres databases, simulating workers on three containers.
require "active_record"
require "active_record/connection_adapters/postgresql_adapter"
require "active_support"
require "active_support/core_ext"
require "active_job"
require "active_job/railtie"
require "active_record/railtie"
require "rails"
require "concurrent"
require "solid_queue"

# The Rails engine initializer does this inside a full app; do it explicitly standalone.
ActiveJob::Base.include(ActiveJob::BatchId)
ActiveJob::Base.include(ActiveJob::ConcurrencyControls)

# The Rails engine normally adds app/{models,jobs} to the autoload path; replicate it standalone.
APP_ROOT = File.expand_path("..", __dir__)
SQ_LOADER = Zeitwerk::Loader.new
SQ_LOADER.push_dir(File.join(APP_ROOT, "app/models/solid_queue"), namespace: SolidQueue)
SQ_LOADER.push_dir(File.join(APP_ROOT, "app/jobs/solid_queue"), namespace: SolidQueue)
SQ_LOADER.setup

OLD_CFG = { host: ENV.fetch("LAB_OLD_HOST"), port: ENV.fetch("LAB_OLD_PORT", "5432"),
        username: ENV.fetch("LAB_USER", "lab"), password: ENV.fetch("LAB_PASSWORD", "lab"),
        database: ENV.fetch("LAB_DB", "lab"), adapter: "postgresql" }
NEW_CFG = { host: ENV.fetch("LAB_NEW_HOST"), port: ENV.fetch("LAB_NEW_PORT", "5432"),
        username: ENV.fetch("LAB_USER", "lab"), password: ENV.fetch("LAB_PASSWORD", "lab"),
        database: ENV.fetch("LAB_DB", "lab"), adapter: "postgresql" }

class OldRecord < ActiveRecord::Base
  self.abstract_class = true
  establish_connection OLD_CFG
end
class NewRecord < ActiveRecord::Base
  self.abstract_class = true
  establish_connection NEW_CFG
end

class SchemaAdmin < ActiveRecord::Base
  self.abstract_class = true
end

SCHEMA = File.read(File.expand_path("../repro/schema.sql", __dir__))

def reset_db(cfg)
  SchemaAdmin.establish_connection(cfg)
  c = SchemaAdmin.connection
  c.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
  SCHEMA.split(";").each { |stmt| c.execute(stmt) unless stmt.strip.empty? }
  c.clear_cache!
  SolidQueue::Record.connection_handler.connection_pools.each do |pool|
    pool.connections.each(&:clear_cache!)
  rescue StandardError
    nil
  end
end

# Re-point every Solid Queue model at one physical database by re-establishing its connection.
def use_db(which)
  cfg = which == :new ? NEW_CFG : OLD_CFG
  SolidQueue::Record.connects_to(database: { writing: cfg, reading: cfg })
  SolidQueue::Record.connection
end

# Concurrency-limited job: at most 3 per device, default duration.
class DeviceJob < ActiveJob::Base
  limits_concurrency to: 3, key: ->(device, _id) { "device:#{device}" }, duration: 1.minute

  def perform(device, id)
    # Real job body would do work; the harness controls timing externally.
  end
end

class Harness
  attr_reader :process_seq
  def initialize
    @process_seq = 0
    @timeline = []
  end

  def log(event, **data)
    line = "[t+#{"%.2f" % ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - @t0))}s] #{event} #{data.compact.inspect}"
    @timeline << line
    puts line
  end

  def register_worker
    @process_seq += 1
    SolidQueue::Process.register(kind: "Worker", pid: 1000 + @process_seq, name: "worker-#{@process_seq}")
  end

  # Enqueue through Active Job so the full concurrency dance runs; returns the SolidQueue::Job.
  def enqueue(device, id)
    active_job = DeviceJob.perform_later(device, id)
    SolidQueue::Job.find_by!(active_job_id: active_job.job_id)
  end

  def job_for(active_job)
    SolidQueue::Job.find_by!(active_job_id: active_job.job_id)
  end

  def claim_one(process)
    SolidQueue::ReadyExecution.claim(["default"], 1, process.id)
    exec = SolidQueue::ClaimedExecution.find_by(process_id: process.id)
    exec
  end

  def semaphores
    SolidQueue::Semaphore.all.map { |s| { id: s.id, key: s.key, value: s.value, expires_at: s.expires_at } }
  end
end
