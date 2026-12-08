# frozen_string_literal: true

require 'digest'
require 'thread'

require_relative '../scripts'

module TicketMigration
  # A small, in-process, thread-safe Redis stand-in implementing exactly the
  # command surface the ticket migration engine relies on. It exists so the
  # migration protocol can be exercised deterministically where no real server
  # can be bound (sandboxes, offline unit tests). Against a real Redis the
  # engine uses {Backends::RedisBackend}, issuing identical commands and loading
  # the identical Lua sources from {Scripts}.
  #
  # Time is integer milliseconds since an arbitrary epoch, matching Redis'
  # PEXPIRETIME. Each instance owns an independent clock so inter-server skew can
  # be simulated; the clock only moves via {#advance} (or follows real time),
  # which makes expiry assertions exact rather than racy.
  class FakeRedis
    Entry = Struct.new(:value, :expire_at, keyword_init: true)

    class CommandError < StandardError; end

    NOSCRIPT = 'NOSCRIPT No matching script. Please use EVAL.'

    attr_reader :name

    def initialize(name: :redis, now: nil)
      @name = name
      @mutex = Mutex.new
      @strings = {}
      @hashes = Hash.new { |hash, key| hash[key] = {} }
      @frozen_now = now
      @scripts = {}
      Scripts.all.each_value { |source| script('load', source) }
    end

    # ------------------------------------------------------------------ clock
    def now_ms
      @frozen_now || Process.clock_gettime(Process::CLOCK_REALTIME, :millisecond)
    end

    def freeze_time(ms = now_ms)
      @mutex.synchronize do
        @frozen_now = ms
        now_ms
      end
    end

    # Move the clock to an explicit instant or by a delta, reaping anything that
    # expires in between. Returns the new current time in ms.
    def advance(delta_ms = 0, to: nil)
      @mutex.synchronize do
        @frozen_now = to.nil? ? now_ms + delta_ms : to
        reap_expired_locked
        now_ms
      end
    end

    # --------------------------------------------------------------- strings
    def set(key, value, opts = {})
      @mutex.synchronize do
        existed = alive_locked?(key)
        if (opts[:nx] && existed) || (opts[:xx] && !existed)
          return opts[:get] ? old_value_locked(key) : nil
        end

        old = old_value_locked(key)
        entry = Entry.new(value: value.to_s, expire_at: nil)
        apply_ttl_locked(entry, opts)
        @strings[key] = entry
        opts[:get] ? old : 'OK'
      end
    end

    def get(key)
      @mutex.synchronize { live_entry_locked(key)&.value }
    end

    def del(*keys)
      @mutex.synchronize do
        keys.flatten.sum do |key|
          existed = alive_locked?(key) || @hashes.key?(key)
          @strings.delete(key)
          @hashes.delete(key)
          existed ? 1 : 0
        end
      end
    end

    def exists(*keys)
      @mutex.synchronize do
        reap_expired_locked
        keys.flatten.count { |key| @strings.key?(key) || @hashes.key?(key) }
      end
    end

    def pttl(key)
      @mutex.synchronize do
        return -2 unless alive_locked?(key)

        entry = @strings[key]
        return -1 if entry.expire_at.nil?

        entry.expire_at - now_ms
      end
    end

    # Redis 7.0+: absolute expiry in ms; -1 = no TTL, -2 = missing/expired.
    def pexpiretime(key)
      @mutex.synchronize do
        entry = live_entry_locked(key)
        return -2 if entry.nil?

        entry.expire_at.nil? ? -1 : entry.expire_at
      end
    end

    # Set an absolute expiry with the same GT/LT/NX/XX guards as PEXPIREAT.
    # Returns 1 when the timer changed, 0 otherwise.
    def pexpireat(key, absolute_ms, opts = {})
      @mutex.synchronize do
        entry = live_entry_locked(key)
        return 0 if entry.nil?

        current = entry.expire_at
        if opts[:nx]
          return 0 unless current.nil?
        elsif opts[:xx]
          return 0 if current.nil?
        elsif opts[:gt]
          return 0 unless current.nil? || absolute_ms > current
        elsif opts[:lt]
          return 0 if current.nil? || absolute_ms >= current
        end

        entry.expire_at = absolute_ms
        reap_expired_locked
        1
      end
    end

    def scan_each(match: nil)
      return to_enum(:scan_each, match: match) unless block_given?

      pattern = glob_to_regexp(match)
      @mutex.synchronize do
        reap_expired_locked
        @strings.keys.sort.each do |key|
          yield(key) if pattern.nil? || pattern.match?(key)
        end
      end
      :each
    end

    def scan_keys(pattern)
      scan_each(match: pattern).to_a.reject { |key| key.end_with?('::tomb') }
    end

    # Logical ticket keys protected by a tombstone hash ("<ticket>::tomb" maps
    # ticket key -> max withdrawal epoch). Tombstones outlive the deleted ticket
    # and must remain discoverable by a backfill scan.
    def tombstone_keys(pattern)
      @mutex.synchronize do
        @hashes.keys.select { |hash_key| hash_key.end_with?('::tomb') }.flat_map do |hash_key|
          @hashes[hash_key].keys.select { |ticket_key| glob_match?(pattern, ticket_key) }
        end.sort
      end
    end

    def alive?(key)
      exists(key) == 1
    end

    def tombstoned?(key)
      tomb_epoch(key).positive?
    end

    # Highest withdrawal epoch recorded for +key+, or 0 when never withdrawn.
    def tomb_epoch(key)
      @mutex.synchronize { (@hashes[Scripts.tombstone_key(key)][key] || 0).to_i }
    end

    alias deadline_of pexpiretime

    # ------------------------------------------------------------------ hashes
    def hset(key, field, value)
      @mutex.synchronize do
        @strings.delete(key)
        hash = @hashes[key]
        created = !hash.key?(field.to_s)
        hash[field.to_s] = value.to_s
        created ? 1 : 0
      end
    end

    def hget(key, field)
      @mutex.synchronize { @hashes[key][field.to_s] }
    end

    def hexists(key, field)
      @mutex.synchronize { @hashes[key].key?(field.to_s) ? 1 : 0 }
    end

    def hgetall(key)
      @mutex.synchronize { (@hashes[key] || {}).dup }
    end

    def hkeys(key)
      @mutex.synchronize { @hashes[key].keys.sort }
    end

    # --------------------------------------------------------------- scripting
    def script(subcommand, *args)
      case subcommand.to_s.downcase
      when 'load'
        source = args.first
        sha = Digest::SHA1.hexdigest(source)
        @mutex.synchronize { @scripts[sha] = source }
        sha
      when 'exists'
        args.flatten.map { |sha| @mutex.synchronize { @scripts.key?(sha) ? 1 : 0 } }
      when 'flush'
        @mutex.synchronize { @scripts.clear }
        'OK'
      else
        raise CommandError, "SCRIPT #{subcommand} unsupported by fake"
      end
    end

    def evalsha(sha, keys: [], argv: [])
      source = @mutex.synchronize { @scripts[sha] }
      raise CommandError, NOSCRIPT if source.nil?

      case sha
      when Scripts.sha(:upsert)   then run_upsert(keys, argv)
      when Scripts.sha(:withdraw) then run_withdraw(keys, argv)
      when Scripts.sha(:merge)    then run_merge(keys, argv)
      else raise CommandError, NOSCRIPT
      end
    end

    def eval(source, keys: [], argv: [])
      evalsha(script('load', source), keys: keys, argv: argv)
    end

    # High-level primitives shared with Backends::RedisBackend.
    def upsert_ticket(key, value, absolute_expire_at, receipt, epoch)
      evalsha(Scripts.sha(:upsert),
              keys: [key, Scripts.tombstone_key(key)],
              argv: [value, absolute_expire_at, receipt, epoch])
    end

    def withdraw_ticket(key, receipt, epoch)
      evalsha(Scripts.sha(:withdraw),
              keys: [key, Scripts.tombstone_key(key)],
              argv: [receipt, epoch])
    end

    def merge_ticket(key, value, deadline, source_tomb_epoch, receipt, source_epoch)
      evalsha(Scripts.sha(:merge),
              keys: [key, Scripts.tombstone_key(key)],
              argv: [value, deadline, source_tomb_epoch, receipt, source_epoch])
    end

    # ------------------------------------------------------------- diagnostics
    def dbsize
      @mutex.synchronize do
        reap_expired_locked
        @strings.size + @hashes.count { |key, _| !@strings.key?(key) }
      end
    end

    def flushdb
      @mutex.synchronize do
        @strings.clear
        @hashes.clear
        'OK'
      end
    end

    def ping
      'PONG'
    end

    private

    # Faithful Ruby mirror of Scripts::UPSERT_LUA.
    def run_upsert(keys, argv)
      ticket, tomb = keys
      value, deadline, receipt, = argv[0], Integer(argv[1]), argv[2], argv[3]

      @mutex.synchronize do
        return [0, -1, 0, receipt] if tomb_epoch_locked(tomb, ticket).positive?

        if alive_locked?(ticket)
          current = pexpiretime_locked(ticket)
          return [1, current, 0, receipt] if current != -1 && deadline <= current

          @strings[ticket].value = value
          if pexpireat_locked(ticket, deadline, gt: true).zero?
            pexpireat_locked(ticket, deadline)
          end
          return [1, pexpiretime_locked(ticket), 0, receipt]
        end

        @strings[ticket] = Entry.new(value: value, expire_at: deadline)
        [1, pexpiretime_locked(ticket), 1, receipt]
      end
    end

    # Faithful Ruby mirror of Scripts::WITHDRAW_LUA.
    def run_withdraw(keys, argv)
      ticket, tomb = keys
      receipt, epoch = argv[0], Integer(argv[1])

      @mutex.synchronize do
        alive = alive_locked?(ticket) ? 1 : 0
        del_string_locked(ticket)
        current = tomb_epoch_locked(tomb, ticket)
        @hashes[tomb][ticket] = epoch.to_s if epoch > current
        [alive, receipt]
      end
    end

    # Faithful Ruby mirror of Scripts::MERGE_LUA.
    def run_merge(keys, argv)
      ticket, tomb = keys
      value, deadline = argv[0], Integer(argv[1])
      source_tomb_epoch, receipt, = Integer(argv[2]), argv[3], argv[4]

      @mutex.synchronize do
        local_tomb = tomb_epoch_locked(tomb, ticket)

        if source_tomb_epoch.positive?
          del_string_locked(ticket)
          @hashes[tomb][ticket] = source_tomb_epoch.to_s if source_tomb_epoch > local_tomb
          return ['tombstone', -2, receipt]
        end

        if local_tomb.positive?
          del_string_locked(ticket)
          return ['tomb', pttl_locked(ticket), receipt]
        end

        if alive_locked?(ticket)
          current = pexpiretime_locked(ticket)
          return ['skipped', current, receipt] if current != -1 && current >= deadline

          @strings[ticket].value = value
          if pexpireat_locked(ticket, deadline, gt: true).zero?
            pexpireat_locked(ticket, deadline)
          end
          return ['merged', pexpiretime_locked(ticket), receipt]
        end

        @strings[ticket] = Entry.new(value: value, expire_at: deadline)
        ['merged', pexpiretime_locked(ticket), receipt]
      end
    end

    # ----------------------------------------------------- locked primitives
    def tomb_epoch_locked(hash_key, ticket)
      (@hashes[hash_key][ticket] || 0).to_i
    end

    def del_string_locked(key)
      @strings.delete(key)
    end

    def old_value_locked(key)
      live_entry_locked(key)&.value
    end

    def pttl_locked(key)
      return -2 unless alive_locked?(key)

      entry = @strings[key]
      return -1 if entry.expire_at.nil?

      entry.expire_at - now_ms
    end

    def pexpiretime_locked(key)
      entry = @strings[key]
      return -2 if entry.nil?

      entry.expire_at.nil? ? -1 : entry.expire_at
    end

    def pexpireat_locked(key, absolute_ms, gt: false)
      entry = @strings[key]
      return 0 if entry.nil?

      current = entry.expire_at
      return 0 if gt && !current.nil? && absolute_ms <= current

      entry.expire_at = absolute_ms
      reap_expired_locked
      1
    end

    def apply_ttl_locked(entry, opts)
      entry.expire_at = opts[:pxat].to_i if opts[:pxat]
      entry.expire_at = now_ms + opts[:px].to_i if opts[:px]
    end

    def alive_locked?(key)
      reap_expired_locked
      @strings.key?(key)
    end

    def live_entry_locked(key)
      entry = @strings[key]
      return nil if entry.nil?
      return nil if entry.expire_at && entry.expire_at <= now_ms

      entry
    end

    def reap_expired_locked
      now = now_ms
      @strings.each_key do |key|
        entry = @strings[key]
        @strings.delete(key) if entry.expire_at && entry.expire_at <= now
      end
    end

    def glob_to_regexp(pattern)
      return nil if pattern.nil?

      source = Regexp.escape(pattern).gsub('\\*', '.*').gsub('\\?', '.')
      Regexp.new("\\A#{source}\\z")
    end

    def glob_match?(pattern, key)
      regexp = glob_to_regexp(pattern)
      regexp.nil? || regexp.match?(key)
    end
  end
end
