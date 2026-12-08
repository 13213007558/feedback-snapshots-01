#!/usr/bin/env ruby
# frozen_string_literal: true

# Real Sidekiq worker process for one side of the dual-Redis cutover test.
# Configuration arrives through T15_* environment variables set by pressure.rb.

lib_dir = File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift(lib_dir) unless $LOAD_PATH.include?(lib_dir)

require_relative "scenario"
require "sidekiq/cli"

queue = ENV.fetch("T15_QUEUE")
concurrency = ENV.fetch("T15_CONCURRENCY", "4")
shutdown_timeout = ENV.fetch("T15_SHUTDOWN_TIMEOUT", "5")
scenario_path = File.expand_path("scenario.rb", __dir__)

# -r is required by Sidekiq::CLI#validate! and also makes the worker boot the
# shared scenario (job class + middleware) through the normal CLI path.
ARGV.replace(["-r", scenario_path, "-q", queue, "-c", concurrency, "-t", shutdown_timeout])

Sidekiq.configure_server do |config|
  config.redis = {
    host: ENV.fetch("T15_REDIS_HOST"),
    port: ENV.fetch("T15_REDIS_PORT").to_i,
    timeout: 5,
    reconnect_attempts: 2
  }
  config.logger.level = Logger::WARN
  config.on(:startup) do
    ready_file = ENV["T15_READY_FILE"]
    File.write(ready_file, "ready pid=#{Process.pid} queue=#{queue} backend=#{ENV["T15_BACKEND"]}\n") if ready_file
  end
end

cli = Sidekiq::CLI.instance
cli.parse
cli.run
