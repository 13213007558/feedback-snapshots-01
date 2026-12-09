# frozen_string_literal: true

require "json"
require "timeout"
require "thread"

require "redis/keyspace_notifications"

require "redis/device_catalog/commit"
require "redis/device_catalog/index"
require "redis/device_catalog/ledger"
require "redis/device_catalog/source"
require "redis/device_catalog/writer"
require "redis/device_catalog/synchronizer"

# Device-catalog cutover synchronization for redis-rb.
#
# The device catalog lives in Redis and a Ruby application refreshes a local
# query index from keyspace notifications. When the catalog moves to a second,
# independent Redis instance, both notification connections can be healthy at
# once while the transition window still loses events (pub/sub is
# fire-and-forget and subscriptions only deliver events emitted after the
# server acknowledges them) and mirrors the same commit from both instances
# (duplicate delivery).
#
# This layer provides the missing application contract on top of
# {Redis::KeyspaceNotifications::Manager}:
#
# - commit identity + monotonic versions make every effective commit project
#   into the local index exactly once ({DeviceCatalog::LocalIndex});
# - a status ledger keeps lost-notification recovery ({Status::GAP_RECOVERED})
#   and duplicate notifications ({Status::DUPLICATE}) as distinguishable,
#   queryable states;
# - reconciliation scans close the subscribe/load time boundary on attach,
#   reconnect and a safety sweep;
# - {DeviceCatalog::CutoverSynchronizer} drives an explicit old -> new
#   authority handover with a catch-up barrier while both Redis keep accepting
#   independent producers.
#
# The runnable end-to-end drill is examples/device_catalog_cutover.rb and the
# contract/runbook lives in specs/device-catalog-cutover.md.
class Redis
  module DeviceCatalog
    VERSION = "1.0.0"
  end
end
