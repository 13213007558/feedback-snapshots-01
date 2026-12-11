# frozen_string_literal: true

# T011 cutover reconciliation harness - shared bootstrap.
#
# The lab worker provisions two fresh PostgreSQL containers (old/new) and passes
# their coordinates through LAB_OLD_HOST/LAB_NEW_HOST. Every lab request gets
# brand-new databases, so the whole incident reconstruction runs inside one
# request and persists all evidence under tasks/t011/runs/<LAB_EXPERIMENT>/.

require 'json'
require 'digest'
require 'fileutils'
require 'time'
require 'erb'
require 'open3'
require 'pg'

module T011
  LIB_DIR = __dir__
  TASK_ROOT = File.expand_path('..', LIB_DIR)
  WORKSPACE_ROOT = File.expand_path('../..', TASK_ROOT)

  RUN_ID = ENV['T011_RUN_ID'] || ENV['LAB_EXPERIMENT'] ||
           ('local-' + Time.now.strftime('%Y%m%d%H%M%S'))
  RUN_DIR = File.join(TASK_ROOT, 'runs', RUN_ID)
  ART_DIR = File.join(RUN_DIR, 'artifacts')
  COORD_DIR = File.join(RUN_DIR, 'coord')
  SEG_DIR = File.join(RUN_DIR, 'segments')
  LOG_DIR = File.join(RUN_DIR, 'logs')
  CLIENT_DIR = File.join(RUN_DIR, 'client')

  SIDES = %w[old new].freeze
  BUSINESS_KEYS = %w[BIZ-HANDOFF-LONG BIZ-INFLIGHT-002 BIZ-ABORTED-003].freeze

  module_function

  def dirs
    [RUN_DIR, ART_DIR, COORD_DIR, SEG_DIR, LOG_DIR, CLIENT_DIR,
     File.join(ART_DIR, 'claims'), File.join(ART_DIR, 'heartbeats'),
     File.join(ART_DIR, 'results'), File.join(ART_DIR, 'products')].each do |path|
      FileUtils.mkdir_p(path)
    end
  end

  def side_config(side)
    prefix = side.to_s.upcase
    {
      host: ENV["LAB_#{prefix}_HOST"] || ENV["T011_#{prefix}_HOST"] || '127.0.0.1',
      port: (ENV["LAB_#{prefix}_PORT"] || ENV["T011_#{prefix}_PORT"] || 5432).to_i,
      user: ENV['LAB_USER'] || ENV['T011_DB_USER'] || 'lab',
      password: ENV['LAB_PASSWORD'] || ENV['T011_DB_PASSWORD'] || 'lab',
      database: ENV['LAB_DB'] || ENV['T011_DB_NAME'] || 'lab'
    }
  end

  def ruby_bin
    ENV['T011_RUBY'] || 'ruby'
  end

  def append_jsonl(path, record)
    FileUtils.mkdir_p(File.dirname(path))
    line = JSON.generate(record) + "\n"
    File.open(path, 'a') do |file|
      file.flock(File::LOCK_EX)
      file.write(line)
      file.flush
      file.flock(File::LOCK_UN)
    end
    record
  end

  def event(role, type, **fields)
    record = {
      ts: Time.now.utc.iso8601(3),
      mono: Process.clock_gettime(Process::CLOCK_MONOTONIC).round(3),
      run: RUN_ID,
      role: role,
      type: type
    }.merge(fields)
    append_jsonl(File.join(RUN_DIR, 'events.jsonl'), record)
    detail = fields.map { |key, value| "#{key}=#{value.inspect}" }.join(' ')
    puts "[t011 #{role}] #{type} #{detail}"
    record
  end

  def write_json_atomic(path, object)
    FileUtils.mkdir_p(File.dirname(path))
    temporary = "#{path}.tmp-#{Process.pid}-#{Thread.current.object_id}"
    File.write(temporary, JSON.pretty_generate(object))
    File.rename(temporary, path)
    path
  end

  def read_json(path)
    JSON.parse(File.read(path)) if File.file?(path)
  end

  def sha256_file(path)
    Digest::SHA256.file(path).hexdigest
  end

  def percentile(sorted_values, percent)
    return 0.0 if sorted_values.empty?

    index = ((percent / 100.0) * (sorted_values.length - 1)).ceil
    index = [index, sorted_values.length - 1].min
    sorted_values[index].to_f
  end

  def stats_for(values)
    sorted = values.map(&:to_f).sort
    {
      count: sorted.length,
      min_ms: sorted.first&.round(3),
      p50_ms: percentile(sorted, 50).round(3),
      p95_ms: percentile(sorted, 95).round(3),
      p99_ms: percentile(sorted, 99).round(3),
      max_ms: sorted.last&.round(3),
      mean_ms: sorted.empty? ? 0.0 : (sorted.sum / sorted.length).round(3)
    }
  end

  # Standalone Ruby processes do not boot a Rails application, but GoodJob and
  # Active Job touch Rails.application.executor / config / initialized?.
  # Install a minimal shim that provides exactly those surfaces.
  def install_rails_shim!
    return if defined?(Rails) && Rails.application.respond_to?(:t011_shim?) && Rails.application.t011_shim?

    wrap_shim = Class.new do
      def wrap(*_args, &block)
        yield if block_given?
      end

      def register_hook(*_args); end
    end.new
    executor_shim = wrap_shim
    reloader_shim = wrap_shim

    config_shim = Class.new do
      def good_job
        @good_job ||= {}
      end

      def filter_parameters
        @filter_parameters ||= {}
      end

      def respond_to_missing?(_method, _include_private = false)
        true
      end

      def method_missing(*_args, &_block)
        nil
      end
    end.new

    app_shim = Class.new do
      attr_reader :executor, :reloader, :config

      def initialize(executor, reloader, config)
        @executor = executor
        @reloader = reloader
        @config = config
      end

      def initialized?
        false
      end

      def t011_shim?
        true
      end

      def root
        Pathname.new(TASK_ROOT)
      end
    end.new(executor_shim, reloader_shim, config_shim)

    Rails.application = app_shim
  end

  # In a standalone process the Rails engine's autoloader is absent, so the
  # GoodJob app/models layer (normally Zeitwerk-autoloaded by the engine) is
  # required explicitly. lockable.rb reopens GoodJob::Job with the same
  # BaseRecord superclass, so it is loaded before job.rb; job.rb's
  # `include Job::Lockable` then resolves.
  GOOD_JOB_MODEL_FILES = %w[
    app/models/good_job/active_record_parent_class.rb
    app/models/good_job/base_record.rb
    app/models/concerns/good_job/advisory_lockable.rb
    app/models/concerns/good_job/error_events.rb
    app/models/concerns/good_job/filterable.rb
    app/models/concerns/good_job/filtered_arguments.rb
    app/models/concerns/good_job/reportable.rb
    app/models/good_job/job/lockable.rb
    app/models/good_job/job.rb
    app/models/good_job/execution_result.rb
    app/models/good_job/execution.rb
    app/models/good_job/discrete_execution.rb
    app/models/good_job/process.rb
    app/models/good_job/concurrency_claim.rb
    app/models/good_job/batch_record.rb
    app/models/good_job/batch.rb
    app/models/good_job/setting.rb
    app/models/good_job/cron_entry.rb
    app/models/good_job/i18n_config.rb
  ].freeze

  def require_good_job_models!
    return if @good_job_models_loaded

    GOOD_JOB_MODEL_FILES.each do |relative_path|
      require File.join(WORKSPACE_ROOT, relative_path)
    end
    @good_job_models_loaded = true
  end

  def boot_good_job!(side:, options: {})
    require 'rails'
    require 'active_record'
    require 'active_job'
    require 'good_job'
    require 'pg'
    install_rails_shim!
    require_good_job_models!

    configuration = GoodJob::Configuration.new({
      queues: '*',
      execution_mode: :async,
      threads: 3,
      poll_interval: 1,
      shutdown_timeout: -1,
      enable_listen_notify: false,
      lock_strategy: :skiplocked,
      queue_select_limit: 200
    }.merge(options))
    GoodJob.configuration = configuration

    connection = side_config(side)
    ActiveRecord::Base.establish_connection(
      adapter: 'postgresql',
      host: connection[:host],
      port: connection[:port],
      username: connection[:user],
      password: connection[:password],
      database: connection[:database],
      pool: 8,
      connect_timeout: 10
    )
    ActiveRecord::Base.connection.execute('SELECT 1')
    configuration
  end

  # Apply the exact GoodJob install migration shipped at the pinned source SHA.
  def ensure_good_job_schema!(side)
    template = File.join(
      WORKSPACE_ROOT,
      'lib/generators/good_job/templates/install/migrations/create_good_jobs.rb.erb'
    )
    source = File.read(template)
    binding_object = binding
    binding_object.local_variable_set(:migration_version, '[7.2]')
    rendered = ERB.new(source).result(binding_object)

    migration_dir = File.join(Dir.tmpdir, "t011-migrate-#{RUN_ID}-#{side}")
    FileUtils.rm_rf(migration_dir)
    FileUtils.mkdir_p(migration_dir)
    migration_path = File.join(migration_dir, '20261211000001_create_good_jobs.rb')
    File.write(migration_path, rendered)

    context = ActiveRecord::MigrationContext.new(migration_dir)
    context.up

    ActiveRecord::Base.connection.execute(<<~SQL)
      CREATE TABLE IF NOT EXISTS t011_load_health (
        seq BIGSERIAL PRIMARY KEY,
        ts TIMESTAMPTZ NOT NULL DEFAULT now(),
        latency_ms DOUBLE PRECISION NOT NULL,
        tag TEXT
      )
    SQL
    ActiveRecord::Base.connection.execute(
      'CREATE INDEX IF NOT EXISTS idx_t011_load_health_ts ON t011_load_health(ts)'
    )
    nil
  end

  def pg_connection(side)
    config = side_config(side)
    PG.connect(
      host: config[:host],
      port: config[:port],
      user: config[:user],
      password: config[:password],
      dbname: config[:database],
      connect_timeout: 10
    )
  end

  PG_TABLES = %w[
    good_jobs good_job_executions good_job_processes
    good_job_settings good_job_concurrency_claims t011_load_health
  ].freeze

  def parse_pg_value(value, type)
    return nil if value.nil?

    if %w[json jsonb].include?(type)
      JSON.parse(value)
    elsif type == 'ARRAY' || value.start_with?('{') && value.end_with?('}') && value.include?(',') == false && value =~ /^\{.*\}$/
      value
    else
      value
    end
  rescue JSON::ParserError
    value
  end

  def dump_side(side)
    connection = pg_connection(side)
    dump = { 'side' => side, 'captured_at' => Time.now.utc.iso8601(3), 'tables' => {} }
    begin
      PG_TABLES.each do |table|
        exists = connection.exec_params('SELECT to_regclass($1)', ["public.#{table}"]).first['to_regclass']
        next unless exists

        columns = connection.exec_params(
          'SELECT column_name, data_type, udt_name FROM information_schema.columns WHERE table_name = $1 ORDER BY ordinal_position',
          [table]
        ).map { |row| [row['column_name'], row['data_type']] }
        type_by_column = columns.to_h

        result = connection.exec("SELECT * FROM #{table}")
        rows = result.map do |row|
          row.transform_values.with_index do |value, index|
            column_name = result.fields[index]
            parse_pg_value(value, type_by_column[column_name])
          end
        end
        dump['tables'][table] = rows
      end
    ensure
      connection.close
    end
    dump
  end

  def snapshot!(side, phase)
    dump = dump_side(side)
    path = File.join(SEG_DIR, "#{side}-#{phase}.json")
    write_json_atomic(path, dump)
    counts = dump['tables'].transform_values(&:length)
    event('snapshot', 'captured', side: side, phase: phase, path: path.sub(RUN_DIR + '/', ''), counts: counts)
    path
  end

  def spawn_role!(tag, *arguments, env_extra: {})
    log_path = File.join(LOG_DIR, "#{tag}.log")
    FileUtils.mkdir_p(File.dirname(log_path))
    child_env = ENV.to_h.merge(
      'T011_RUN_ID' => RUN_ID,
      'T011_RUN_DIR' => RUN_DIR,
      'T011_ART_DIR' => ART_DIR
    ).merge(env_extra)
    pid = spawn(
      child_env,
      ruby_bin,
      File.join(TASK_ROOT, 'bin', 'peer.rb'),
      *arguments,
      chdir: WORKSPACE_ROOT,
      out: log_path,
      err: [:child, :out]
    )
    { tag: tag, pid: pid, log: log_path }
  end

  def process_alive?(pid)
    Process.kill(0, pid)
    true
  rescue Errno::ESRCH
    false
  rescue Errno::EPERM
    true
  end

  def wait_for_ready(tag, timeout: 25)
    ready_path = File.join(COORD_DIR, "#{tag}.ready")
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      ready = read_json(ready_path)
      return ready if ready
      sleep 0.25
    end
    nil
  end

  def wait_for_file(relative_path, timeout: 120)
    path = File.join(RUN_DIR, relative_path)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      return path if File.file?(path) && File.size(path).positive?
      sleep 0.3
    end
    nil
  end

  def artifact_manifest
    Dir.glob(File.join(ART_DIR, '**', '*'))
       .select { |path| File.file?(path) }
       .sort
       .map do |path|
         {
           path: path.sub(RUN_DIR + '/', ''),
           bytes: File.size(path),
           sha256: sha256_file(path)
         }
       end
  end
end
