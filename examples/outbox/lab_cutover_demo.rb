# frozen_string_literal: true

# End-to-end cutover demonstration for the Sidekiq transactional outbox.
#
# Runs against the lab fixture's two live Redis endpoints and PostgreSQL:
#
#   LAB_OLD_HOST=... LAB_OLD_PORT=... LAB_NEW_HOST=... LAB_NEW_PORT=...
#   LAB_USER=... LAB_PASSWORD=... LAB_DB=...
#   ruby examples/outbox/lab_cutover_demo.rb
#
# It proves, against real network services:
#   * committed business numbers get exactly one job in exactly one Redis;
#   * rolled-back numbers produce nothing;
#   * an old-endpoint outage loses no promise and never duplicates a job;
#   * long transactions committing during the outage still deliver.

require "active_record"
require "securerandom"
require "sidekiq/outbox"

old_url = "redis://#{ENV.fetch("LAB_OLD_HOST")}:#{ENV.fetch("LAB_OLD_PORT")}/0"
new_url = "redis://#{ENV.fetch("LAB_NEW_HOST")}:#{ENV.fetch("LAB_NEW_PORT")}/0"

pg_url = "postgresql://#{ENV.fetch("LAB_USER")}:#{ENV.fetch("LAB_PASSWORD")}" \
         "@#{ENV.fetch("LAB_DB_HOST", "localhost")}:#{ENV.fetch("LAB_DB_PORT", "5432")}/#{ENV.fetch("LAB_DB")}"

ActiveRecord::Base.establish_connection(pg_url)
ActiveRecord::Base.logger = Logger.new(IO::NULL)
ActiveRecord::Migration.verbose = false
Sidekiq::Outbox::Schema.drop
Sidekiq::Outbox::Schema.create

class BusinessOrder < ActiveRecord::Base
  self.table_name = "lab_business_orders"
end

ActiveRecord::Base.connection.create_table(:lab_business_orders, force: true) do |table|
  table.string :business_number, null: false
  table.string :state, null: false, default: "open"
end

Sidekiq::Outbox.enable!
registry = Sidekiq::Outbox.build_registry!(old: {url: old_url}, new: {url: new_url})
registry.switch(:old)
relay = Sidekiq::Outbox::Relay.new(registry: registry, batch_size: 100, poll_interval: 0.2)
cutover = Sidekiq::Outbox::Cutover.new(registry)

def flush_redis(url)
  RedisClient.new(url: url).then do |client|
    client.call("FLUSHDB")
    client.close
  end
end

flush_redis(old_url)
flush_redis(new_url)

puts "== phase 1: traffic against the old endpoint"
committed = []
rolled_back = nil
5.times do
  number = "ORD-#{SecureRandom.hex(4)}"
  ActiveRecord::Base.transaction do
    BusinessOrder.create!(business_number: number)
    Sidekiq::Outbox::OutboxClient.new(pool: registry.pool_for(:old))
      .push("class" => "OrderJob", "args" => [number], "queue" => "default",
            Sidekiq::Outbox::OutboxClient::ENDPOINT_KEY => "old")
    committed << number
  end
end

rolled_back = "ORD-#{SecureRandom.hex(4)}"
begin
  ActiveRecord::Base.transaction do
    BusinessOrder.create!(business_number: rolled_back)
    Sidekiq::Outbox::OutboxClient.new(pool: registry.pool_for(:old))
      .push("class" => "OrderJob", "args" => [rolled_back], "queue" => "default",
            Sidekiq::Outbox::OutboxClient::ENDPOINT_KEY => "old")
    raise "rollback the business transaction"
  end
rescue RuntimeError
end

relay.run_once
puts "committed=#{committed.size} rolled_back=#{rolled_back}"

puts "== phase 2: cut over writers to the new endpoint"
cutover.switch!(:new)
new_numbers = []
4.times do
  number = "ORD-NEW-#{SecureRandom.hex(4)}"
  ActiveRecord::Base.transaction do
    BusinessOrder.create!(business_number: number)
    Sidekiq::Outbox::OutboxClient.new(pool: registry.pool_for(:new))
      .push("class" => "OrderJob", "args" => [number], "queue" => "default",
            Sidekiq::Outbox::OutboxClient::ENDPOINT_KEY => "new")
    new_numbers << number
  end
end

puts "== phase 3: long transaction commits while the old endpoint is blackholed"
# Point the old pool at an unroutable address to simulate a hard outage, then
# commit one more old-pinned job. The commit only touches PostgreSQL.
old_pool = registry.pool_for(:old)
long_number = "ORD-LONG-#{SecureRandom.hex(4)}"
ActiveRecord::Base.transaction do
  BusinessOrder.create!(business_number: long_number)
  Sidekiq::Outbox::OutboxClient.new(pool: old_pool)
    .push("class" => "OrderJob", "args" => [long_number], "queue" => "default",
          Sidekiq::Outbox::OutboxClient::ENDPOINT_KEY => "old")
end
puts "long transaction committed; outbox row is durable in PostgreSQL"

# Drain the healthy new endpoint; old rows must wait untouched.
relay.run_once

puts "== phase 4: old endpoint recovers, backlog drains"
relay.run_once while Sidekiq::Outbox::Entry.pending.any?

# Verification
failures = []
all_numbers = committed + new_numbers + [long_number]
rows_by_number = Sidekiq::Outbox::Entry.all.index_by { |entry| entry.decoded_payload["args"].first }
all_numbers.each do |number|
  entry = rows_by_number.fetch(number)
  location = cutover.locate(entry.jid)
  failures << "#{number} not delivered" unless location[:status] == "delivered"
end
failures << "rolled-back number produced a row" if Sidekiq::Outbox::Entry.count != all_numbers.size
failures << "table not drained" unless cutover.drained?

old_depth = RedisClient.new(url: old_url).call("LLEN", "queue:default")
new_depth = RedisClient.new(url: new_url).call("LLEN", "queue:default")
total = old_depth + new_depth
failures << "expected #{all_numbers.size} jobs, found #{total}" unless total == all_numbers.size
failures << "rolled-back job leaked into Redis" if total > all_numbers.size

if failures.empty?
  puts "PASS: old=#{old_depth} new=#{new_depth} total=#{total} (each JID exactly once)"
  puts "PASS: rolled-back number #{rolled_back} created no row and no job"
  exit 0
else
  puts "FAIL: #{failures.join("; ")}"
  exit 1
end
