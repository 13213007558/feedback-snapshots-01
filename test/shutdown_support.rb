# frozen_string_literal: true

require_relative "shutdown_helper"
require "sidekiq"
require "sidekiq/launcher"
require "sidekiq/api"
require "sidekiq/processor"
require "sidekiq/client"
require "securerandom"

module ShutdownAcceptance
  class Pool
    def initialize(redis)
      @redis = redis
    end

    def shutdown
    end

    def with
      yield @redis
    end

    def size
      1
    end
  end

  # This is deliberately a tiny Redis, not a full emulator: it implements the
  # commands Sidekiq's launcher, processors and API use during shutdown. Every
  # command is recorded, and a single command can be held until the test
  # releases it. The held command has already been recorded when the gate
  # opens, which models "heartbeat prepared before shutdown, delivered after".
  class MemoryRedis
    attr_reader :log

    def initialize
      @strings = {}
      @hashes = {}
      @sets = {}
      @lists = {}
      @expiry = {}
      @log = []
      @lock = Mutex.new
      @versions = Hash.new(0)
      @gate_lock = Mutex.new
      @gate_entered = nil
      @gate_release = nil
      @gate_match = nil
    end

    def gate(&matcher)
      @gate_lock.synchronize do
        @gate_match = matcher
        @gate_entered = Queue.new
        @gate_release = Queue.new
      end
    end

    def gate_entered
      @gate_entered
    end

    def release_gate
      @gate_release << :go
    end

    def commands(name = nil)
      @log.select { |entry| entry[:command] == name.to_s.downcase }
    end

    def audit_trail
      @log.map { |entry| [entry[:command], entry[:args]] }
    end

    def call(*command, **kwargs, &block)
      name = command.shift.to_s.downcase
      args = command.map { |value| value.is_a?(Array) ? value.map(&:to_s) : value.to_s }
      entry = {command: name, args: args}
      @log << entry
      checkpoint(entry)
      @lock.synchronize do
        result = dispatch(name, args)
        bump(name, args)
        entry[:result] = result
        block ? block.call(result) : result
      end
    end

    def hget(key, field)
      (@hashes[key] || {})[field]
    end

    def hmget(key, *fields)
      fields.flatten.map { |field| hget(key, field) }
    end

    def hset(key, *pairs)
      hash = (@hashes[key] ||= {})
      pairs.flatten.each_slice(2) { |field, value| hash[field.to_s] = value.to_s }
      hash.size
    end

    def exists(key)
      exists?(key) ? 1 : 0
    end

    def exists?(key)
      @strings.key?(key) || @hashes.key?(key) || @sets.key?(key) || @lists.key?(key)
    end

    def sadd(key, *members)
      set = (@sets[key] ||= {})
      members.flatten.each { |member| set[member.to_s] = true }
      1
    end

    def srem(key, *members)
      set = @sets[key] || {}
      members.flatten.count { |member| set.delete(member.to_s) }
    end

    def sismember(key, member)
      (@sets[key] || {}).key?(member.to_s) ? 1 : 0
    end

    def smembers(key)
      (@sets[key] || {}).keys
    end

    def scard(key)
      (@sets[key] || {}).size
    end

    def set(key, value, *options)
      @strings[key] = value.to_s
      "OK"
    end

    def sscan(key, _cursor = 0, _match = nil, _count = nil)
      ["0", smembers(key)]
    end

    # Lazy expiration: the process hash is written with a 60s TTL and the
    # test explicitly expires it to model the shutdown record lives only until
    # the heartbeat record disappears. `exists` (and reads) honor that.
    def exists_value(*keys)
      keys.flatten.count { |key| exists?(key) }
    end

    def unlink(*keys)
      keys.flatten.each do |key|
        @strings.delete(key)
        @hashes.delete(key)
        @lists.delete(key)
      end
      1
    end

    def expire(key, seconds)
      @expiry[key] = seconds.to_i
      exists?(key) ? 1 : 0
    end

    def pttl(key)
      exists?(key) ? 60_000 : -2
    end

    def rpush(key, *values)
      list = (@lists[key] ||= [])
      list.concat(values.flatten)
      list.size
    end

    def lpush(key, *values)
      list = (@lists[key] ||= [])
      list.unshift(*values.flatten)
      list.size
    end

    # The real command returns the list length; tests read the enqueued payload
    # with #list.
    def list(key)
      (@lists[key] || []).dup
    end

    def rpop(key)
      (@lists[key] || []).pop
    end

    def llen(key)
      (@lists[key] || []).size
    end

    def brpop(*args)
      keys = args[0...-1]
      keys.each do |key|
        list = @lists[key]
        next unless list && !list.empty?
        return [key, list.pop]
      end
      nil
    end

    def ping
      "PONG"
    end

    def pipelined(exception: true)
      pipeline = Pipeline.new(self)
      yield pipeline
      pipeline.results
    end

    def multi(watch: nil, &block)
      transaction = Transaction.new(self, watch)
      yield transaction
      transaction.results
    end

    def blocking_call(_timeout, name, *args)
      call(name, *args)
    end

    def hincrby(key, field, amount)
      hash = (@hashes[key] ||= {})
      hash[field.to_s] = (hash[field.to_s].to_i + amount.to_i).to_s
      hash[field.to_s].to_i
    end

    def incrby(key, amount)
      @strings[key] = (@strings[key].to_i + amount.to_i).to_s
      @strings[key].to_i
    end

    def method_missing(name, *args, &block)
      call(name, *args, &block)
    end

    def respond_to_missing?(*)
      true
    end

    private

    def versions
      @versions.dup
    end

    def bump(name, args)
      return if read_only?(name)

      @versions[args.first] = (@versions[args.first] || 0) + 1
    end

    def checkpoint(entry_or_entries)
      entries = entry_or_entries.is_a?(Hash) ? [entry_or_entries] : entry_or_entries
      releaser = nil
      match = nil
      @gate_lock.synchronize do
        matcher = @gate_match
        return unless matcher

        match = entries.find { |entry| matcher.call(entry) }
        return unless match

        @gate_match = nil
        releaser = @gate_release
        @gate_entered << match
      end
      releaser.pop if releaser
    end

    def dispatch(name, args)
      case name
      when "hget" then hget(*args)
      when "hmget" then hmget(*args)
      when "hset" then hset(*args)
      when "exists" then exists_value(*args)
      when "sadd" then sadd(*args)
      when "srem" then srem(*args)
      when "sismember" then sismember(*args)
      when "smembers" then smembers(*args)
      when "scard" then scard(*args)
      when "sscan" then sscan(*args)
      when "unlink", "del" then unlink(*args)
      when "expire" then 1
      when "pttl" then 60_000
      when "rpush" then rpush(*args)
      when "lpush" then lpush(*args)
      when "rpop" then rpop(*args)
      when "brpop" then brpop(*args)
      when "llen" then llen(*args)
      when "ping" then "PONG"
      when "set" then set(*args)
      when "hincrby" then hincrby(*args)
      when "incrby" then incrby(*args)
      when "flushdb" then @strings.clear; @hashes.clear; @sets.clear; @lists.clear; @expiry.clear; "OK"
      else "OK"
      end
    end

    class Pipeline
      attr_reader :results

      def initialize(redis)
        @redis = redis
        @results = []
      end

      def call(name, *args, &block)
        @results << @redis.call(name, *args, &block)
        nil
      end

      def method_missing(name, *args, &block)
        call(name, *args, &block)
      end

      def respond_to_missing?(*)
        true
      end
    end

    # A transaction captures the version of its watched keys. EXEC applies
    # every queued command only if those versions are unchanged.
    class Transaction
      attr_reader :results

      def initialize(redis, watch)
        @redis = redis
        @watched = Array(watch)
        @version = @redis.send(:versions).dup
        @entries = []
      end

      def call(name, *args)
        flat = args.flat_map { |arg| arg.is_a?(Array) ? arg : [arg] }
        @entries << [name.to_s.downcase, flat.map(&:to_s)]
        nil
      end

      def method_missing(name, *args, &block)
        call(name, *args, &block)
      end

      def respond_to_missing?(*)
        true
      end

      # Model EXEC: either every command applies, or none does. A WATCH
      # conflict makes EXEC return nil without applying any queued command.
      # The gate fires before EXEC starts, so a shutdown DEL which lands while
      # EXEC is in flight invalidates the whole transaction.
      def results
        @redis.send(:commit, @entries, @watched, @version)
      end
    end

    # A transaction is one network message: record and gate it as a unit.
    # A shutdown DEL landing while the gate holds the message increments the
    # watched key's version, so EXEC returns nil and nothing is applied. Each
    # queued command's result is kept in the audit log; a discarded EXEC
    # records nil for every result, as the real EXEC returns nil.
    def commit(entries, watched, version)
      log_entries = entries.map { |name, args| {command: name, args: args, result: nil} }
      @log.concat(log_entries)
      checkpoint(log_entries)

      @lock.synchronize do
        if watched.any? { |key| @versions[key] != version[key] }
          log_entries.each { |entry| entry[:result] = nil }
          return nil
        end

        entries.each_with_index.map do |(name, args), index|
          value = dispatch(name, args)
          bump(name, args)
          log_entries[index][:result] = value
          value
        end
      end
    end

    READ_ONLY = /\A(hget|hmget|exists|sismember|smembers|scard|sscan|pttl|ping|llen)\z/

    def read_only?(name)
      READ_ONLY.match?(name)
    end
  end
end
