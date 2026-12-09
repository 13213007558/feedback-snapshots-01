# frozen_string_literal: true
# Offline validation of JobQueue orchestration using an in-memory Redis stub.
require 'set'
require 'json'
require 'securerandom'
require_relative 'job_queue'

class FakeRedis
  def initialize
    @lists = Hash.new { |h, k| h[k] = [] }
    @hashes = Hash.new { |h, k| h[k] = {} }
    @sets = Hash.new { |h, k| h[k] = Set.new }
    @lock = Monitor.new
  end

  def synchronize
    @lock.synchronize { yield }
  end

  def lpush(key, value)
    synchronize { @lists[key].unshift(value); @lists[key].size }
  end

  def lpop(key)
    synchronize { @lists[key].shift }
  end

  def rpop(key)
    synchronize { @lists[key].pop }
  end

  def llen(key)
    synchronize { @lists[key].size }
  end

  def lrem(key, _count, value)
    synchronize do
      idx = @lists[key].index(value)
      idx ? (@lists[key].delete_at(idx); 1) : 0
    end
  end

  def rpoplpush(src, dst)
    synchronize do
      value = @lists[src].pop
      return nil if value.nil?

      @lists[dst].unshift(value)
      value
    end
  end

  def brpop(key, timeout:)
    synchronize do
      value = @lists[key].pop
      value ? [key, value] : nil
    end
  end

  def hget(key, field)
    synchronize { @hashes[key][field] }
  end

  def hset(key, *attrs)
    synchronize do
      attrs.each_slice(2) { |field, value| @hashes[key][field] = value }
      attrs.size / 2
    end
  end

  def hlen(key)
    synchronize { @hashes[key].size }
  end

  def hkeys(key)
    synchronize { @hashes[key].keys }
  end

  def hdel(key, *fields)
    synchronize { fields.count { |f| !@hashes[key].delete(f).nil? } }
  end

  def hexists(key, field)
    synchronize { @hashes[key].key?(field) }
  end

  def hincrby(key, field, by)
    synchronize { @hashes[key][field] = (@hashes[key][field] || 0).to_i + by }
  end

  def hsetnx(key, field, value)
    synchronize do
      return false if @hashes[key].key?(field)

      @hashes[key][field] = value
      true
    end
  end

  def sismember(key, member)
    synchronize { @sets[key].include?(member) }
  end

  def sadd(key, *members)
    synchronize { members.count { |m| @sets[key].add?(m) } }
  end

  def del(*keys)
    synchronize { keys.each { |k| @lists.delete(k); @hashes.delete(k); @sets.delete(k) } }
  end

  # Re-implement each Lua script's semantics in Ruby for offline testing.
  def eval(script, keys:, argv:)
    synchronize do
      case script
      when JobQueue::CLAIM_SCRIPT
        return false if sismember(keys[1], argv[0])
        return false if hexists(keys[0], argv[0])
        return false if hexists(keys[2], argv[0])

        hincrby(keys[0], argv[0], 1)
      when JobQueue::FINISH_SCRIPT
        current = hget(keys[0], argv[0])&.to_i
        return false if current.nil? || current != argv[2].to_i

        hsetnx(keys[1], argv[0], argv[3])
        hdel(keys[0], argv[0])
        true
      when JobQueue::RELEASE_SCRIPT
        current = hget(keys[0], argv[0])&.to_i
        return false if current.nil? || current != argv[1].to_i

        hdel(keys[0], argv[0])
        true
      when JobQueue::CANCEL_SCRIPT
        return false if hexists(keys[0], argv[0])
        return false if sismember(keys[1], argv[0])

        sadd(keys[1], argv[0])
        true
      else
        raise 'unknown script'
      end
    end
  end
end

old = FakeRedis.new
new = FakeRedis.new
q = JobQueue.new(old_redis: old, new_redis: new, prefix: 'off', poll_timeout: 0.02)
failures = []
check = ->(name, cond) { puts "#{cond ? 'PASS' : 'FAIL'}  #{name}"; failures << name unless cond }

# Exactly-once with duplicate copies of every job on both instances.
ids = 100.times.map { q.submit({ n: 1 }, instance: :new) }
ids.each do |id|
  rec = JSON.generate({ 'id' => id, 'payload' => { n: 1 }, 'origin' => 'new' })
  old.lpush("#{q.prefix}:old:ready", rec)
end

ran = []
ran_mutex = Mutex.new
stops = 6.times.map { JobQueue::ConcurrentStop.new }
threads = stops.map.with_index do |stop, i|
  Thread.new do
    q.run_worker(worker_id: "w#{i}", stop: stop) do |r|
      ran_mutex.synchronize { ran << r['id'] }
      'ok'
    end
  end
end
deadline = Time.now + 15
sleep(0.05) until q.completed_count == 100 || Time.now > deadline
stops.each(&:signal!)
threads.each { |t| t.join(3) }

check.('100 jobs run once despite 200 duplicate payloads',
       ran.size == 100 && ran.uniq.size == 100 && q.completed_count == 100)
check.('ready lists drained',
       old.llen("#{q.prefix}:old:ready").zero? && new.llen("#{q.prefix}:new:ready").zero?)
check.('processing lists drained',
       old.llen("#{q.prefix}:old:processing").zero? &&
       new.llen("#{q.prefix}:new:processing").zero?)

# Application-level drain across the two stores.
q2 = JobQueue.new(old_redis: old, new_redis: new, prefix: 'd2')
3.times { q2.submit({ x: 1 }, instance: :old) }
moved = q2.drain_old_to_new
check.('drain moves 3 old->new',
       moved == 3 && old.llen("#{q2.prefix}:old:ready").zero? &&
       new.llen("#{q2.prefix}:new:ready") == 3)

# Cancellation never delivers the job.
q3 = JobQueue.new(old_redis: old, new_redis: new, prefix: 'c3')
cid = q3.submit({ y: 1 }, instance: :new)
check.('cancel accepted', q3.cancel(cid) == true)
delivered = []
stop3 = JobQueue::ConcurrentStop.new
t3 = Thread.new { q3.run_worker(worker_id: 'cw', stop: stop3) { |r| delivered << r['id'] } }
sleep(0.2)
stop3.signal!
t3.join(2)
check.('cancelled job never delivered', delivered.empty? && q3.cancelled?(cid))

# Crash recovery.
q4 = JobQueue.new(old_redis: old, new_redis: new, prefix: 'r4')
rid = q4.submit({ z: 1 }, instance: :old)
raw = old.rpop("#{q4.prefix}:old:ready")
old.lpush("#{q4.prefix}:old:processing", raw)
q4.requeue_stuck
check.('requeue processing->ready',
       old.llen("#{q4.prefix}:old:processing").zero? &&
       old.llen("#{q4.prefix}:old:ready") == 1)
stop4 = JobQueue::ConcurrentStop.new
done4 = []
t4 = Thread.new { q4.run_worker(worker_id: 'rv', stop: stop4) { |r| done4 << r['id'] } }
sleep(0.2)
stop4.signal!
t4.join(2)
check.('recovered job executes once', done4 == [rid] && q4.completed_count == 1)

puts failures.empty? ? "\nALL OFFLINE CHECKS PASSED" : "\nOFFLINE FAILURES: #{failures.inspect}"
exit(failures.empty? ? 0 : 1)
