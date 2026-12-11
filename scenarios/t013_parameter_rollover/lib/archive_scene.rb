# frozen_string_literal: true

# T013 reference scene: ActiveJob parameter-version rolling switch through
# GoodJob across two independent PostgreSQL databases and four Linux-lab
# client containers (roles dispatched by LAB_PEER in run_scene.rb).
#
# The business is an archive export/download service. Every business request
# number (e.g. ARCH-0001) exists in BOTH generations with different actual
# parameters and therefore different artifact bytes/digests. The scene verifies
# that GoodJob's versioned parameter boundary preserves each generation's
# arguments and artifacts, keeps same-number requests isolated per generation
# and database, rejects unprocessable formats deterministically, and keeps
# healthy enqueue P95 within the 1.25x rollover budget.

require "digest"
require "fileutils"
require "json"
require "logger"
require "pg"
require "active_record"
require "active_job"
require "zeitwerk"

SCENARIO_ROOT = File.expand_path("..", __dir__)
RUN_ROOT = File.join(SCENARIO_ROOT, "run")

module ArchiveScene
  LEGACY_FORMAT = "archive-params/legacy-v1"
  NEW_FORMAT = "archive-params/new-v2"
  FUTURE_FORMAT = "archive-params/future-v9"

  WINDOW_SECONDS = 30
  WORK_SECONDS = 78
  DRAIN_DEADLINE_WAIT = 120

  module_function

  def experiment
    ENV["LAB_EXPERIMENT"] || "local"
  end

  def run_dir
    File.join(RUN_ROOT, experiment)
  end

  def markers_dir
    File.join(run_dir, "markers")
  end

  def results_dir
    File.join(run_dir, "results")
  end

  def artifacts_root
    File.join(run_dir, "artifacts")
  end

  def events_path
    File.join(run_dir, "events.jsonl")
  end

  def ensure_dirs
    [run_dir, markers_dir, results_dir, artifacts_root].each { |d| FileUtils.mkdir_p(d) }
  end

  def log(message)
    line = "[#{Process.pid} peer=#{ENV["LAB_PEER"] || "-"} #{Time.now.utc.iso8601(3)}] #{message}"
    puts line
    $stdout.flush
    append_event({ type: "log", message: message, peer: ENV["LAB_PEER"].to_i })
  end

  def append_event(payload)
    ensure_dirs
    payload = payload.merge(at: Time.now.utc.iso8601(3), pid: Process.pid, peer: ENV["LAB_PEER"].to_i)
    File.open(events_path, "a") do |file|
      file.flock(File::LOCK_EX)
      file.puts(JSON.generate(payload))
      file.flock(File::LOCK_UN)
    end
  rescue StandardError => e
    warn("event log failed: #{e.class}: #{e.message}")
  end

  def write_json_atomic(path, object)
    FileUtils.mkdir_p(File.dirname(path))
    tmp = "#{path}.tmp-#{Process.pid}-#{SecureRandom.hex(4)}"
    File.write(tmp, JSON.pretty_generate(object))
    File.rename(tmp, path)
  end

  def write_peer_result(peer, payload)
    write_json_atomic(File.join(results_dir, "peer-#{peer}.json"), payload)
  end

  def read_peer_result(peer)
    path = File.join(results_dir, "peer-#{peer}.json")
    JSON.parse(File.read(path)) if File.exist?(path)
  end

  def marker_path(name)
    File.join(markers_dir, "#{name}.ready")
  end

  def write_marker(name, payload = {})
    write_json_atomic(marker_path(name), payload.merge(at: Time.now.utc.iso8601(3), host: ENV["LAB_#{name == "old" ? "OLD" : "NEW"}_HOST"]))
  end

  def wait_for_marker(name, timeout: 90)
    path = marker_path(name)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until File.exist?(path)
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.25
    end
    true
  end

  def side_host(side)
    side == "old" ? ENV.fetch("LAB_OLD_HOST") : ENV.fetch("LAB_NEW_HOST")
  end

  def side_port(side)
    (side == "old" ? ENV["LAB_OLD_PORT"] : ENV["LAB_NEW_PORT"]) || "5432"
  end

  def pg_conn(side)
    PG.connect(
      host: side_host(side), port: side_port(side).to_i,
      user: ENV.fetch("LAB_USER", "lab"), password: ENV.fetch("LAB_PASSWORD", "lab"),
      dbname: ENV.fetch("LAB_DB", "lab"), connect_timeout: 15
    )
  end

  def connect_ar!(side)
    ActiveRecord::Base.establish_connection(
      adapter: "postgresql",
      host: side_host(side),
      port: side_port(side).to_i,
      username: ENV.fetch("LAB_USER", "lab"),
      password: ENV.fetch("LAB_PASSWORD", "lab"),
      database: ENV.fetch("LAB_DB", "lab"),
      pool: 12,
      reconnect: true
    )
    ActiveRecord::Base.logger = nil
    ActiveRecord::Base.connection
  end

  # Bootstrap GoodJob from the mounted workspace without booting the full demo
  # Rails application (the lab image ships the runtime gems but not bundler).
  def bootstrap_good_job!
    workspace_root = File.expand_path("../..", SCENARIO_ROOT)
    if File.directory?("/work/lib/good_job")
      require "/work/lib/good_job"
    else
      require File.join(workspace_root, "lib/good_job.rb")
    end
    raise "GoodJob::ParameterFormat missing" unless defined?(GoodJob::ParameterFormat)

    loader = Zeitwerk::Loader.new
    loader.push_dir("/work/app/models/concerns")
    loader.push_dir("/work/app/models")
    loader.setup

    GoodJob.configuration = GoodJob::Configuration.new({ dequeue_query_sort: :created_at, enable_pauses: false })
    GoodJob.preserve_job_records = true
    GoodJob.retry_on_unhandled_error = false
    ActiveRecord::Base.logger = nil
    ActiveJob::Base.logger = Logger.new(File::NULL)
    nil
  end

  # Load the current GoodJob schema (generated by the frozen demo app) into the
  # freshly provisioned lab database, minus optional extensions that are not
  # needed (gen_random_uuid is built into PostgreSQL 13+).
  def setup_schema!(side)
    connect_ar!(side)
    schema_file = "/work/demo/db/schema.rb"
    schema = File.read(schema_file).lines.reject { |line| line.include?("enable_extension") }.join
    eval(schema, TOPLEVEL_BINDING, schema_file) # rubocop:disable Security/Eval

    ActiveRecord::Base.connection.execute(<<~SQL)
      CREATE TABLE IF NOT EXISTS t013_archive_artifacts (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        side text NOT NULL,
        request_no text NOT NULL,
        generation text NOT NULL,
        active_job_id text,
        good_job_id text,
        args_digest text NOT NULL,
        artifact_sha256 text NOT NULL,
        artifact_path text NOT NULL,
        worker_peer integer,
        worker_pid integer,
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (side, request_no, generation)
      )
    SQL
    write_marker("schema-#{side}", { tables: ActiveRecord::Base.connection.tables.count })
    log("schema ready on #{side} (#{side_host(side)})")
  end

  def install_decoders!(generations)
    GoodJob::ParameterFormat.reset_registry!
    if generations.include?("legacy")
      GoodJob::ParameterFormat.register(LEGACY_FORMAT, generation: "legacy") do |data|
        payload = data.dig("arguments", "archive")
        unless payload.is_a?(Hash) && payload["req"].is_a?(String) && !payload["req"].empty?
          raise GoodJob::Job::UnsupportedParameterFormatError,
                "legacy-v1 payload is missing the 'archive.req' string for job #{data["job_id"].inspect}"
        end

        [
          payload["req"],
          {
            "generation" => "legacy",
            "template" => payload["fmt"],
            "body" => payload["data"],
            "tags" => Array(payload["tags"]),
          },
        ]
      end
    end

    if generations.include?("new")
      GoodJob::ParameterFormat.register(NEW_FORMAT, generation: "new") do |data|
        payload = data.dig("arguments", "archive_params")
        unless payload.is_a?(Hash) && payload["requestNumber"].is_a?(String) && !payload["requestNumber"].empty?
          raise GoodJob::Job::UnsupportedParameterFormatError,
                "new-v2 payload is missing the 'archive_params.requestNumber' string for job #{data["job_id"].inspect}"
        end

        [
          payload["requestNumber"],
          {
            "generation" => "new",
            "template" => payload["profile"],
            "body" => payload["bundle"],
            "tags" => Array(payload["labels"]),
          },
        ]
      end
    end
    log("decoders installed: #{GoodJob::ParameterFormat.registry.keys.sort.join(", ")}")
  end

  # Deterministic original parameter sets for the same business numbers across
  # the two generations. These are the source of truth for artifact digests.
  module Canonical
    PAIR_NUMBERS = (1..20).map { |index| format("ARCH-%04d", index) }.freeze
    LEGACY_BATCH = (1..24).map { |index| format("OLD-BATCH-%04d", index) }.freeze
    NEW_BATCH = (1..24).map { |index| format("NEW-BATCH-%04d", index) }.freeze
    MIGRATION_LEGACY = (1..10).map { |index| format("MIG-LEGACY-%04d", index) }.freeze
    CROSS_PAIR_NUMBERS = (1..3).map { |index| format("CROSS-%04d", index) }.freeze
    CROSS2_NUMBERS = (1..4).map { |index| format("CROSS2-%04d", index) }.freeze

    module_function

    def params(generation, request_no)
      case generation
      when "legacy"
        {
          "generation" => "legacy",
          "template" => "legacy-zip",
          "body" => "LEGACY-ARCHIVE-BODY-#{request_no}",
          "tags" => ["legacy", request_no.delete("-").slice(-4..)],
        }
      when "new"
        {
          "generation" => "new",
          "template" => "new-tar.zst",
          "body" => "NEW-ARCHIVE-BODY-#{request_no}-v2",
          "tags" => ["new", "v2"],
        }
      else
        raise ArgumentError, "unknown generation #{generation.inspect}"
      end
    end

    def args(generation, request_no)
      [request_no, params(generation, request_no)]
    end

    def args_digest(generation, request_no)
      Digest::SHA256.hexdigest(JSON.generate(args(generation, request_no)))
    end

    def artifact_bytes(generation, request_no)
      _request_no, params = args(generation, request_no)
      <<~ARTIFACT
        T013-ARCHIVE-EXPORT
        request=#{request_no}
        generation=#{generation}
        template=#{params["template"]}
        tags=#{params["tags"].join(",")}
        body_sha256=#{Digest::SHA256.hexdigest(params["body"])}
        body=#{params["body"]}
      ARTIFACT
    end

    def artifact_sha256(generation, request_no)
      Digest::SHA256.hexdigest(artifact_bytes(generation, request_no))
    end
  end

  def percentile(samples, fraction)
    return 0.0 if samples.empty?

    sorted = samples.sort
    index = (fraction * (sorted.length - 1)).ceil
    sorted[[index, sorted.length - 1].min]
  end

  def monotonic
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end

# ActiveRecord model for the scene's artifact ledger table.
class T013ArchiveArtifact < ActiveRecord::Base
  self.table_name = "t013_archive_artifacts"
end

# The business job. Its +perform+ signature is the canonical argument shape
# produced by the ParameterFormat decoders; it never knows about wire versions.
class ArchiveExportJob < ActiveJob::Base
  queue_as :archive

  def perform(request_no, params)
    ArchiveScene.record_artifact(self, request_no, params)
  end
end

# Legacy service generation: the versioned business envelope is nested under
# arguments["archive"] and stamped with archive-params/legacy-v1.
class LegacyArchiveExportJob < ArchiveExportJob
  def serialize
    request_no, canonical_params = arguments
    envelope = super
    envelope["arguments"] = {
      "archive" => {
        "req" => request_no,
        "fmt" => canonical_params["template"],
        "data" => canonical_params["body"],
        "tags" => canonical_params["tags"],
      },
    }
    GoodJob::ParameterFormat.stamp(envelope, ArchiveScene::LEGACY_FORMAT, generation: "legacy")
    envelope
  end
end

# New service generation: the envelope is nested under
# arguments["archive_params"] with renamed fields and stamped new-v2.
class NewArchiveExportJob < ArchiveExportJob
  def serialize
    request_no, canonical_params = arguments
    envelope = super
    envelope["arguments"] = {
      "archive_params" => {
        "requestNumber" => request_no,
        "profile" => canonical_params["template"],
        "bundle" => canonical_params["body"],
        "labels" => canonical_params["tags"],
        "schema" => 2,
      },
    }
    GoodJob::ParameterFormat.stamp(envelope, ArchiveScene::NEW_FORMAT, generation: "new")
    envelope
  end
end

module ArchiveScene
  def self.record_artifact(active_job, request_no, params)
    side = ENV.fetch("SCENE_SIDE")
    generation = params.is_a?(Hash) ? params["generation"].to_s : ""
    unless %w[legacy new].include?(generation)
      raise GoodJob::Job::UnsupportedParameterFormatError,
            "decoded archive parameters missing generation for #{request_no.inspect}: #{params.inspect[0, 200]}"
    end

    bytes = Canonical.artifact_bytes(generation, request_no)
    FileUtils.mkdir_p(File.join(artifacts_root, side))
    artifact_path = File.join(artifacts_root, side, "#{request_no}__#{generation}.bin")
    File.write(artifact_path, bytes)
    sha = Digest::SHA256.hexdigest(bytes)
    args_digest = Digest::SHA256.hexdigest(JSON.generate([request_no, params]))

    good_job = GoodJob::CurrentThread.job
    T013ArchiveArtifact.create!(
      id: SecureRandom.uuid,
      side: side,
      request_no: request_no,
      generation: generation,
      active_job_id: active_job.job_id,
      good_job_id: good_job&.id.to_s,
      args_digest: args_digest,
      artifact_sha256: sha,
      artifact_path: artifact_path,
      worker_peer: ENV["LAB_PEER"].to_i,
      worker_pid: Process.pid
    )
    append_event(type: "artifact", side: side, request_no: request_no, generation: generation, sha256: sha)
    log("artifact #{side} #{request_no}/#{generation} sha=#{sha[0, 12]}")
  end

  # Enqueue a versioned job through the real GoodJob Adapter/Model enqueue path.
  def self.enqueue_versioned(job_class, generation, request_no, queue: nil)
    args = Canonical.args(generation, request_no)
    job = job_class.new(*args)
    job.queue_name = queue if queue
    good_job = GoodJob::Job.enqueue(job)
    append_event(type: "enqueue", side: ENV["SCENE_SIDE"], request_no: request_no, generation: generation,
                job_class: job_class.name, queue: queue || job.queue_name, good_job_id: good_job&.id)
    good_job
  end

  # Consume exactly +queues+ with the same queue-scoped dequeue path the
  # production JobPerformer uses: +GoodJob::Job.queue_string(queues)+ is a
  # Relation, and invoking the class-level perform entry point on it runs the
  # dequeue inside the relation's scope (so the queue WHERE clause is applied).
  # Runs until +deadline_at+; when +idle_timeout+ is set it also stops after
  # that many seconds without claiming a job. Returns counters.
  def self.run_worker!(queues, deadline_at, generations:, lock_id: nil, idle_timeout: nil)
    install_decoders!(generations)
    parsed_queues = GoodJob::Job.queue_parser(queues)
    queue_query = GoodJob::Job.queue_string(queues)
    lock_id ||= "t013-#{ENV["SCENE_SIDE"]}-peer#{ENV["LAB_PEER"]}-#{Process.pid}-#{SecureRandom.hex(3)}"
    processed = 0
    rejected = 0
    error_classes = Hash.new(0)
    last_activity = monotonic
    loop do
      now = monotonic
      break if now >= deadline_at
      break if idle_timeout && (now - last_activity) >= idle_timeout

      result = queue_query.perform_with_lock(
        lock_id: lock_id,
        parsed_queues: parsed_queues,
        lock_strategy: :advisory
      )
      if result.nil?
        sleep 0.02
        next
      end

      last_activity = monotonic
      processed += 1
      error = result.unhandled_error || result.handled_error
      if error
        rejected += 1 if error.is_a?(GoodJob::Job::UnsupportedParameterFormatError)
        error_classes[error.class.to_s] += 1
        append_event(type: "job_error", queue: queues, error_class: error.class.to_s, message: error.message.to_s[0, 400])
        log("worker error #{error.class}: #{error.message.to_s[0, 180]}")
      end
    end
    { processed: processed, format_rejections: rejected, error_classes: error_classes }
  end

  # Continuous producer used by the two side containers.
  def self.run_producer!(generation:, prefix:, stop_at:, rate_hz:)
    samples = []
    produced = 0
    sequence = 1
    job_class = generation == "legacy" ? LegacyArchiveExportJob : NewArchiveExportJob
    while monotonic < stop_at
      request_no = format("%s-%05d", prefix, sequence)
      sequence += 1
      start = monotonic
      enqueue_versioned(job_class, generation, request_no)
      samples << (monotonic - start) * 1000.0
      produced += 1
      sleep(1.0 / rate_hz) if rate_hz&.positive?
    end
    {
      produced: produced,
      enqueue_samples: samples.size,
      p50_ms: percentile(samples, 0.50).round(3),
      p95_ms: percentile(samples, 0.95).round(3),
      max_ms: samples.max&.round(3),
    }
  end

  # Insert a raw serialized_params row to simulate malformed/foreign payloads
  # already sitting in a database (e.g. a format the cached worker version does
  # not know). Returns the GoodJob::Job row.
  def self.seed_raw_payload!(queue, serialized_params, request_tag)
    job_id = SecureRandom.uuid
    now = Time.current
    GoodJob::Job.create!(
      id: job_id,
      active_job_id: job_id,
      job_class: serialized_params["job_class"].to_s,
      queue_name: queue,
      priority: 0,
      serialized_params: serialized_params,
      scheduled_at: now,
      created_at: now,
      updated_at: now
    )
  end

  def self.raw_envelope(job_class:, job_id:, arguments:, format: nil, generation: nil)
    data = {
      "job_class" => job_class,
      "job_id" => job_id,
      "provider_job_id" => nil,
      "queue_name" => "reject",
      "priority" => nil,
      "arguments" => arguments,
      "executions" => 0,
      "exception_executions" => {},
      "locale" => "en",
      "timezone" => "UTC",
      "enqueued_at" => Time.now.utc.iso8601(9),
      "scheduled_at" => nil,
    }
    GoodJob::ParameterFormat.stamp(data, format, generation: generation) if format
    data
  end
end
