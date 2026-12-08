# frozen_string_literal: true

require 'digest'

module TicketMigration
  # Canonical Lua sources for the atomic primitives the migration protocol
  # depends on. They are SCRIPT LOADed verbatim onto both real Redis servers and
  # executed directly by the in-process {FakeRedis} stand-in, so the semantics
  # under test are byte-identical to production.
  #
  # The correctness argument rests on three server-enforced rules:
  #
  #   * Absolute PEXPIREAT deadlines, never relative PTTL. The target inherits
  #     the same wall-clock instant instead of restarting a TTL countdown, so a
  #     renewed ticket keeps its promised expiry across a hop even when the two
  #     server clocks skew. Renewal only ever moves the deadline forward (GT).
  #   * Permanent tombstones. The tombstone is a HASH mapping ticket key -> the
  #     authority epoch in which it was withdrawn. Presence (not the epoch value)
  #     vetoes every future write for the whole migration round trip, so a
  #     withdrawn ticket can never be recreated or revived on either side. The
  #     epoch is retained for ordering/telemetry and for taking the max when two
  #     tombstones meet during a merge.
  #   * Merge deletes stale copies. When a merge meets a tombstone it DELs any
  #     live copy on its own side, so a still-alive replica flowing back from the
  #     other server cannot leave a resurrected key behind.
  #
  # Requires Redis 7.0+ (PEXPIREAT/PEXPIRETIME and the GT/LT/NX/XX options).
  module Scripts
    module_function

    # Hash key holding ticket_key -> withdrawal epoch. It outlives the deleted
    # ticket itself, which is what makes revival detectable on every pass.
    def tombstone_key(key)
      "#{key}::tomb"
    end

    # Create-or-renew a ticket with an absolute deadline.
    # Returns [ok(0/1), expire_at(-1 if rejected), created(0/1), receipt].
    # Any tombstone for the key vetoes the write for the entire round trip.
    # KEYS[1]=ticket KEYS[2]=tombstone hash
    # ARGV[1]=value ARGV[2]=absolute deadline(ms) ARGV[3]=receipt ARGV[4]=epoch
    UPSERT_LUA = <<~LUA
      local ticket   = KEYS[1]
      local tomb     = KEYS[2]
      local value    = ARGV[1]
      local deadline = tonumber(ARGV[2])
      local receipt  = ARGV[3]

      if redis.call('HEXISTS', tomb, ticket) == 1 then
        return { 0, -1, 0, receipt }
      end

      if redis.call('EXISTS', ticket) == 1 then
        local current = redis.call('PEXPIRETIME', ticket)
        if current ~= -1 and deadline <= current then
          return { 1, current, 0, receipt }
        end
        redis.call('SET', ticket, value)
        if redis.call('PEXPIREAT', ticket, deadline, 'GT') == 0 then
          redis.call('PEXPIREAT', ticket, deadline)
        end
        return { 1, redis.call('PEXPIRETIME', ticket), 0, receipt }
      end

      redis.call('SET', ticket, value, 'PXAT', deadline)
      return { 1, redis.call('PEXPIRETIME', ticket), 1, receipt }
    LUA

    # Withdraw: delete the ticket and plant (or refresh) its tombstone.
    # Returns [alive(0/1), receipt]; the tombstone is always written.
    # KEYS[1]=ticket KEYS[2]=tomb ; ARGV[1]=receipt ARGV[2]=epoch
    WITHDRAW_LUA = <<~LUA
      local ticket  = KEYS[1]
      local tomb    = KEYS[2]
      local receipt = ARGV[1]
      local epoch   = tonumber(ARGV[2])

      local alive = redis.call('EXISTS', ticket) == 1 and 1 or 0
      redis.call('DEL', ticket)
      local current = tonumber(redis.call('HGET', tomb, ticket) or '0')
      if epoch > current then
        redis.call('HSET', tomb, ticket, tostring(epoch))
      end
      return { alive, receipt }
    LUA

    # Merge one ticket from a source server into this one.
    # Returns [status, expire_at, receipt]:
    #   "tomb"      local tombstone present: drop the incoming live copy, keep tomb;
    #   "tombstone" source tombstone is authoritative here: delete local copy,
    #               adopt the (higher) tombstone epoch;
    #   "skipped"   local live deadline is equal-or-later, keep it;
    #   "merged"    value/deadline copied (deadline only moves forward).
    # KEYS[1]=ticket KEYS[2]=tomb
    # ARGV[1]=value ARGV[2]=source deadline ARGV[3]=source tomb epoch(0=alive)
    # ARGV[4]=receipt ARGV[5]=source epoch
    MERGE_LUA = <<~LUA
      local ticket      = KEYS[1]
      local tomb        = KEYS[2]
      local value       = ARGV[1]
      local deadline    = tonumber(ARGV[2])
      local src_tomb_ep = tonumber(ARGV[3])
      local receipt     = ARGV[4]
      local src_epoch   = tonumber(ARGV[5])

      local local_tomb = tonumber(redis.call('HGET', tomb, ticket) or '0')

      if src_tomb_ep > 0 then
        -- source withdrew this key: any local live copy is stale and must die.
        redis.call('DEL', ticket)
        if src_tomb_ep > local_tomb then
          redis.call('HSET', tomb, ticket, tostring(src_tomb_ep))
        end
        return { 'tombstone', -2, receipt }
      end

      if local_tomb > 0 then
        -- we withdrew this key; an incoming live copy must never revive it.
        redis.call('DEL', ticket)
        return { 'tomb', redis.call('PTTL', ticket), receipt }
      end

      if redis.call('EXISTS', ticket) == 1 then
        local current = redis.call('PEXPIRETIME', ticket)
        if current ~= -1 and current >= deadline then
          return { 'skipped', current, receipt }
        end
        redis.call('SET', ticket, value)
        if redis.call('PEXPIREAT', ticket, deadline, 'GT') == 0 then
          redis.call('PEXPIREAT', ticket, deadline)
        end
        return { 'merged', redis.call('PEXPIRETIME', ticket), receipt }
      end

      redis.call('SET', ticket, value, 'PXAT', deadline)
      return { 'merged', redis.call('PEXPIRETIME', ticket), receipt }
    LUA

    SOURCES = {
      upsert: UPSERT_LUA,
      withdraw: WITHDRAW_LUA,
      merge: MERGE_LUA
    }.freeze

    def sha(name)
      Digest::SHA1.hexdigest(SOURCES.fetch(name))
    end

    def all
      SOURCES
    end
  end
end
