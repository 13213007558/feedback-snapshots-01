# frozen_string_literal: true

# Minimal in-memory stand-in for redis-client connections. It implements just
# the commands Sidekiq::Outbox uses and mirrors the delivery Lua script in
# Ruby, including the NX/EX dedupe semantics, so tests run without a live
# Redis server (the sandbox here has no Redis network access).
class FakeRedis
  class CommandError < RuntimeError; end

  attr_reader :queues, :lists, :schedules, :dedup, :scripts, :ttls, :command_log

  def initialize(name = "fake")
    @name = name
    @queues = Set.new
    @lists = Hash.new { |hash, key| hash[key] = [] }
    @schedules = {}
    @dedup = {}
    @ttls = {}
    @scripts = {}
    @command_log = []
    @fail_next = 0
    @fail_class = RedisClient::Error
  end

  # Inject N transient failures of the given class, then recover.
  def fail!(times = 1, error_class = RedisClient::Error)
    @fail_next = times
    @fail_class = error_class
  end

  def call(*args)
    command = args.map(&:to_s).map(&:upcase)
    @command_log << args
    maybe_fail!
    case command.first
    when "SET" then set_command(args)
    when "SADD" then sadd(args)
    when "LPUSH" then lpush(args)
    when "ZADD" then zadd(args)
    when "SCRIPT" then script_command(args)
    when "EVALSHA" then evalsha(args)
    when "EXISTS" then @dedup.key?(args[1]) ? 1 : 0
    when "GET" then @dedup[args[1]]
    when "PING" then "PONG"
    when "LRANGE" then @lists.fetch(args[1], []).slice(args[2].to_i, args[3].to_i)
    when "ZCARD" then @schedules.fetch(args[1], {}).size
    when "FLUSHDB" then reset!
    else raise CommandError, "FakeRedis does not implement #{command.first}"
    end
  end

  def pipelined
    Pipeline.new(self).tap { |pipeline| yield(pipeline) }.results
  end

  def close; end

  def reset!
    @queues.clear
    @lists.clear
    @schedules.clear
    @dedup.clear
    @ttls.clear
    @command_log.clear
  end

  def queue_depth(queue)
    @lists.fetch("queue:#{queue}", []).size
  end

  def queued_jids(queue)
    @lists.fetch("queue:#{queue}", []).map { |raw| Sidekiq.load_json(raw)["jid"] }
  end

  private

  def maybe_fail!
    return unless @fail_next.positive?

    @fail_next -= 1
    raise @fail_class, "injected failure on #{@name}"
  end

  def set_command(args)
    # SET key value NX EX ttl
    key, value = args[1], args[2]
    nx = args.map(&:to_s).map(&:upcase).include?("NX")
    ttl_index = args.map(&:to_s).map(&:upcase).index("EX")
    if nx && @dedup.key?(key)
      false
    else
      @dedup[key] = value
      @ttls[key] = args[ttl_index + 1].to_i if ttl_index
      "OK"
    end
  end

  def sadd(args)
    member = args[2]
    return 0 if @queues.include?(member)

    @queues << member
    1
  end

  def lpush(args)
    key = args[1]
    values = args[2..]
    @lists[key].concat(values)
    @lists[key].size
  end

  def zadd(args)
    key = args[1]
    @schedules[key] ||= {}
    args[2..].each_slice(2) { |score, member| @schedules[key][member] = score.to_f }
    1
  end

  def script_command(args)
    case args[1].to_s.upcase
    when "LOAD"
      sha = Digest::SHA1.hexdigest(args[2])
      @scripts[sha] = args[2]
      sha
    when "FLUSH"
      @scripts.clear
      "OK"
    end
  end

  # Mirror Sidekiq::Outbox::RedisPusher::LUA_SCRIPT semantics.
  def evalsha(args)
    _sha, _numkeys, key = args[1], args[2], args[3]
    ttl, kind = args[4], args[5]
    if @dedup.key?(key)
      0
    else
      @dedup[key] = "1"
      @ttls[key] = ttl.to_i
      case kind
      when "schedule"
        score, member = args[6], args[7]
        (@schedules["schedule"] ||= {})[member] = score.to_f
      when "queue"
        queue, payload = args[6], args[7]
        @queues << queue
        @lists["queue:#{queue}"] << payload
      end
      1
    end
  end

  class Pipeline
    attr_reader :results

    def initialize(redis)
      @redis = redis
      @results = []
    end

    def method_missing(name, *args)
      @results << @redis.send(name, *args)
    end

    def respond_to_missing?(*)
      true
    end
  end
end

# ConnectionPool-compatible wrapper around one shared FakeRedis.
class FakePool
  def initialize(redis)
    @redis = redis
  end

  def with
    yield @redis
  end

  def shutdown(&block)
    block&.call(@redis)
  end
end
