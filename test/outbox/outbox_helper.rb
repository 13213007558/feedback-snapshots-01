# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)

require "logger"
require "json"
require "securerandom"
require "set"
require "digest"

VENV = File.expand_path("../../.venv/gems", __dir__)
BI_GEMS = "/private/tmp/claude-501/bi_gems"
Gem.paths = {"GEM_PATH" => "#{BI_GEMS}:#{VENV}", "GEM_HOME" => VENV}

require "active_record"
require "sqlite3"
require "sidekiq"
require "sidekiq/outbox"
require_relative "fake_redis"

# A file-backed SQLite database so worker threads (each gets its own AR
# connection) share the same tables; :memory: would create an isolated empty
# schema per connection.
OUTBOX_DB = File.join(ENV.fetch("TMPDIR", "/tmp"), "sidekiq-outbox-test-#{Process.pid}.sqlite3")
File.delete(OUTBOX_DB) if File.exist?(OUTBOX_DB)
ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: OUTBOX_DB, pool: 10)
ActiveRecord::Base.logger = Logger.new(IO::NULL)
ActiveRecord::Migration.verbose = false
Sidekiq::Outbox::Schema.create(ActiveRecord::Base.connection)

Sidekiq.default_configuration.logger = Logger.new(IO::NULL)

require "minitest/autorun"

module OutboxTestSetup
  def setup
    Sidekiq::Outbox::Entry.delete_all
    @old_redis = FakeRedis.new("old")
    @new_redis = FakeRedis.new("new")
    @registry = Sidekiq::Outbox::EndpointRegistry.new
    @registry.register(:old, pool: FakePool.new(@old_redis))
    @registry.register(:new, pool: FakePool.new(@new_redis))
    @registry.switch(:old)
    @pusher = Sidekiq::Outbox::RedisPusher.new
    @relay = Sidekiq::Outbox::Relay.new(registry: @registry, pusher: @pusher,
                                        batch_size: 50, poll_interval: 0.01)
  end

  def payload_for(klass = "HardJob", args = [1], queue = "default")
    {
      "class" => klass,
      "args" => args,
      "queue" => queue,
      "jid" => SecureRandom.hex(12),
      "retry" => true
    }
  end
end
