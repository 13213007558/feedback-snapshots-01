# frozen_string_literal: true

require "base64"
require "redis"

# In-memory Redis double for the TTL migration contract tests.
#
# It is intentionally not a TCP server: the sandbox used to develop this change
# forbids binding local ports, and the contract under test is an orchestration
# layer over the real `Redis` command methods. The double is injected as the
# transport client of a genuine `Redis` instance (`Redis#instance_variable_set
# :@client`), so every command vector is still built by the production command
# methods (`Redis#pttl`, `Redis#exists?`, `Redis#dump`, `Redis#restore`,
# `Redis#copy`) and travels through `Redis#send_command` / the monitor. The
# double implements the same `call_v(command, &block)` seam as `RedisClient` —
# recording the exact vector, dispatching against an in-memory keyspace driven
# by an injectable clock, and applying the reply reshape block.
#
# The store models the TTL semantics the migration contract relies on:
# permanent entries have `expires_at_ms = nil`, finite entries carry an
# absolute deadline on the shared clock timeline, `PTTL` reports the remaining
# milliseconds (`-1` permanent, `-2` missing/expired), `COPY` copies the
# absolute deadline (as real Redis does), `DUMP` returns an opaque payload
# without any expiry information, and `RESTORE` honors relative milliseconds
# (`ttl`, `ttl == 0` means permanent) or `ABSTTL` (absolute millisecond
# deadline) plus `REPLACE`.
module MemoryRedis
  # Controllable millisecond clock shared by the fake keyspace and the
  # contract under test. Start far from zero so absolute deadlines are
  # distinguishable from small remaining durations in command assertions.
  class Clock
    DEFAULT_START_MS = 1_700_000_000_000

    def initialize(start_ms = DEFAULT_START_MS)
      @now_ms = Integer(start_ms)
    end

    attr_reader :now_ms

    # Advance the controlled clock by +milliseconds+; expiry checks happen
    # lazily on the next access, matching Redis's passive expiration.
    def advance!(milliseconds)
      @now_ms += Integer(milliseconds)
      self
    end
  end

  # Stateful in-memory Redis transport double with a command transcript.
  class Client
    Entry = Struct.new(:value, :expires_at_ms, keyword_init: true)

    DUMP_PREFIX = "MEMORY-REDIS-DUMP-V1:".freeze

    attr_reader :clock, :commands

    # Called as `|command_name, argv, reply|` after each dispatched command.
    # Tests use it to move the shared clock inside the read-to-deliver window.
    attr_accessor :after_command

    # Called as `|command_name, argv|` before dispatch (and before error injection).
    attr_accessor :before_command

    def initialize(clock: Clock.new)
      @clock = clock
      @store = {}
      @commands = []
      @errors = {}
      @replies = {}
      @before_command = nil
      @after_command = nil
    end

    # Seed a record directly, as `SET key value PX ttl_ms` would leave it.
    def seed(key, value, ttl_ms: nil)
      expires_at = ttl_ms.nil? ? nil : @clock.now_ms + Integer(ttl_ms)
      @store[key.to_s] = Entry.new(value: value.to_s, expires_at_ms: expires_at)
      self
    end

    # Force the named command to raise the given error (e.g. a simulated
    # `Redis::CommandError` from a TTL sample that cannot be confirmed).
    def error_on(command, error)
      @errors[command.to_s.upcase] = error
      self
    end

    # Force the named command to reply with a fixed value (e.g. an unexpected
    # TTL reply shape).
    def reply_on(command, reply)
      @replies[command.to_s.upcase] = reply
      self
    end

    # The recorded command vectors, oldest first. Each vector is the exact
    # array the redis-rb command method passed to `send_command`.
    def recorded_commands
      @commands.map(&:dup)
    end

    def command_names
      @commands.map { |argv| argv.first.to_s.upcase }
    end

    def commands_for(command)
      @commands.select { |argv| argv.first.to_s.upcase == command.to_s.upcase }
    end

    # Mirror `RedisClient#call_v`: record, dispatch and let the caller's reply
    # block (e.g. `Boolify`) reshape the raw reply.
    def call_v(command, &block)
      argv = command.dup
      name = argv.first.to_s.upcase
      @commands << argv
      @before_command&.call(name, argv)

      if @errors.key?(name)
        raise @errors[name]
      end

      reply =
        if @replies.key?(name)
          @replies[name]
        else
          dispatch(name, argv[1..])
        end

      @after_command&.call(name, argv, reply)
      block ? block.call(reply) : reply
    end

    # The real client exposes these to `Redis#close` / `connected?`.
    def close
      nil
    end

    def connected?
      true
    end

    private

    def dispatch(name, args)
      case name
      when "PING" then "PONG"
      when "GET" then get_value(args[0])
      when "SET" then set_command(args)
      when "PTTL" then pttl_value(args[0])
      when "TTL" then ttl_value(args[0])
      when "EXISTS" then exists_command(args)
      when "COPY" then copy_command(args)
      when "DUMP" then dump_command(args[0])
      when "RESTORE" then restore_command(args)
      else raise Redis::CommandError, "ERR unknown command '#{name}'"
      end
    end

    def get_value(key)
      entry = live_entry(key)
      entry&.value
    end

    def pttl_value(key)
      entry = live_entry(key)
      return -2 unless entry
      return -1 if entry.expires_at_ms.nil?

      entry.expires_at_ms - @clock.now_ms
    end

    def ttl_value(key)
      remaining = pttl_value(key)
      return remaining if remaining.negative?

      remaining / 1000
    end

    def exists_command(keys)
      keys.count { |key| live_entry(key) }
    end

    def set_command(args)
      key = args[0].to_s
      value = args[1].to_s
      tokens = args[2..].map(&:to_s)
      expires_at = nil

      index = 0
      while index < tokens.size
        flag = tokens[index].upcase
        case flag
        when "PX"
          expires_at = @clock.now_ms + Integer(tokens[index + 1])
          index += 2
        when "EX"
          expires_at = @clock.now_ms + Integer(tokens[index + 1]) * 1000
          index += 2
        when "PXAT"
          expires_at = Integer(tokens[index + 1])
          index += 2
        when "EXAT"
          expires_at = Integer(tokens[index + 1]) * 1000
          index += 2
        else
          index += 1
        end
      end

      @store[key] = Entry.new(value: value, expires_at_ms: expires_at)
      "OK"
    end

    def copy_command(args)
      source = args[0].to_s
      destination = args[1].to_s
      flags = args[2..].map { |token| token.to_s.upcase }
      replace = flags.include?("REPLACE")

      source_entry = live_entry(source)
      return 0 unless source_entry

      if @store.key?(destination) && live_entry(destination) && !replace
        return 0
      end

      # Real COPY copies the source's absolute expiry, so the destination is
      # anchored to the same deadline rather than restarting the TTL.
      @store[destination] = Entry.new(
        value: source_entry.value.dup,
        expires_at_ms: source_entry.expires_at_ms
      )
      1
    end

    def dump_command(key)
      entry = live_entry(key)
      return nil unless entry

      # Opaque serialized payload; deliberately contains no expiry information,
      # matching DUMP's wire contract.
      DUMP_PREFIX + Base64.strict_encode64(entry.value)
    end

    def restore_command(args)
      key = args[0].to_s
      ttl = Integer(args[1])
      payload = args[2].to_s
      flags = args[3..].map { |token| token.to_s.upcase }
      replace = flags.include?("REPLACE")
      absolute = flags.include?("ABSTTL")

      if @store.key?(key) && live_entry(key) && !replace
        raise Redis::CommandError, "ERR Target key already exists"
      end

      value = parse_dump_payload(payload)
      expires_at =
        if ttl.zero? && !absolute
          nil
        elsif absolute
          ttl
        else
          @clock.now_ms + ttl
        end

      @store[key] = Entry.new(value: value, expires_at_ms: expires_at)
      "OK"
    end

    def parse_dump_payload(payload)
      unless payload.start_with?(DUMP_PREFIX)
        raise Redis::CommandError, "ERR DUMP payload is not a serialized value"
      end

      Base64.strict_decode64(payload.delete_prefix(DUMP_PREFIX))
    rescue ArgumentError
      raise Redis::CommandError, "ERR DUMP payload is corrupt"
    end

    # Return the live entry for +key+, lazily expiring it against the clock.
    def live_entry(key)
      key = key.to_s
      entry = @store[key]
      return nil unless entry

      if entry.expires_at_ms && entry.expires_at_ms <= @clock.now_ms
        @store.delete(key)
        return nil
      end

      entry
    end
  end

  # Build a real `Redis` facade whose transport client is the in-memory double.
  # The Redis instance is lazy and never opens a socket because `@client` is
  # replaced before any command runs.
  def self.wire(client = Client.new)
    redis = Redis.new
    redis.instance_variable_set(:@client, client)
    [redis, client]
  end
end
