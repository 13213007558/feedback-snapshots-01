# frozen_string_literal: true

# Shutdown acceptance tests drive the real Launcher/Manager/Processor against
# an in-memory Redis double, so they do not need a Redis server or ActiveJob.
$TESTING = true

require "bundler/setup"

# test/helper.rb sets these up when the full suite loads; these tests also
# run standalone, so provide the minimum they need.
begin
  require "minitest/autorun"
rescue LoadError
  require "minitest"
  Minitest.autorun
end
require "json"
require "logger"
require "securerandom"
require "sidekiq"
require "sidekiq/launcher"
require "sidekiq/processor"
require "sidekiq/client"
require "sidekiq/api"

require_relative "shutdown_support"
