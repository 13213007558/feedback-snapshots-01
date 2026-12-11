# frozen_string_literal: true

require 'pg'
require 'json'
require 'logger'
require 'uri'

module T015
  module Common
    module_function

    def old_dsn
      build_dsn(ENV.fetch('LAB_OLD_HOST'), ENV['LAB_OLD_PORT'] || '5432')
    end

    def new_dsn
      build_dsn(ENV.fetch('LAB_NEW_HOST'), ENV['LAB_NEW_PORT'] || '5432')
    end

    def build_dsn(host, port)
      user = ENV.fetch('LAB_USER', 'lab')
      password = ENV.fetch('LAB_PASSWORD', 'lab')
      db = ENV.fetch('LAB_DB', 'lab')
      "postgres://#{user}:#{password}@#{host}:#{port}/#{db}"
    end

    def pg_connect(dsn)
      conn = PG.connect(dsn)
      conn.exec("SET client_min_messages TO 'warning'")
      conn
    end

    # Point Que's global pool at one persistent PG connection per Ruby thread.
    # Que's own ConnectionPool is reentrant on a thread (migrations run
    # `transaction` -> nested `execute` checkouts), so the factory yields the
    # same backend connection for repeated checkouts on that thread. Role
    # processes also pass connection_url: to Que::Locker; its polling connection
    # is independent of this pool.
    def configure_que_pool(dsn)
      require 'que'
      Que.logger = Logger.new($stdout)
      Que.logger.level = Logger::WARN
      Que.error_notifier = ->(*_args) {}
      Que.connection_proc = lambda do |&block|
        conn = Thread.current[:t015_que_pg_conn] ||= PG.connect(dsn)
        block.call(conn)
      end
      Que
    end

    def run_dir
      File.join(__dir__, 'run')
    end

    def evidence_dir
      File.join(__dir__, 'evidence')
    end

    def log_dir
      File.join(run_dir, 'logs')
    end

    def write_jsonl(path, rows)
      File.open(path, 'w') do |io|
        rows.each { |row| io.puts(JSON.generate(row)) }
      end
    end

    def read_jsonl(path)
      return [] unless File.exist?(path)

      File.readlines(path).filter_map do |line|
        line = line.strip
        next if line.empty?

        JSON.parse(line)
      rescue JSON::ParserError
        nil
      end
    end

    def percentile(values, p)
      return 0.0 if values.empty?

      sorted = values.sort
      index = (p * sorted.length).ceil - 1
      sorted[[index, 0].max]
    end
  end
end
