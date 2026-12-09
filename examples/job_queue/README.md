# Exactly-once job queue across a Redis migration

A reliable worker queue that keeps every job's execution ownership unique while
its backing store is migrated from one standalone Redis instance (`old`) to a
separate one (`new`), with both instances carrying independent submitters and
workers throughout the cutover.

## The incident

The original worker used the classic single-Redis reliable-queue pattern:

```
BRPOP ready  ->  LPUSH processing  ->  run  ->  remove
```

When Redis was replaced by a *separate* instance, jobs already moved into the
old instance's `processing` list stayed there while migrated copies were
processed on the new instance, so the **same job was shown as executing on both
Redis servers**. A worker blocked in `BRPOP` on the old instance also never
noticed the cutover.

## Design

Two independent queues, one global arbiter.

- **Two queues.** `old` and `new` each keep their own `ready` and `processing`
  lists and keep accepting jobs from their own submitters. A bounce or hand-off
  on one instance never blocks the other's intake.
- **One arbiter.** Ownership of every accepted job is decided atomically by a
  Lua script against a single `owned` hash on the authoritative (`new`)
  instance. Whichever queue a job id is popped from, only the first claimant
  wins (`HEXISTS` guard + `HINCRBY` fencing token). The duplicate that surfaces
  on the other instance during migration is rejected, so each accepted job has
  exactly one real execution owner.
- **Fenced completion.** A result is written only if the caller still holds the
  current fencing token, so a late/stale result loses to the current owner and
  the original task's result is never overwritten. Results are keyed by the
  immutable job id, so a late result still resolves the original task.
- **Bounded, non-blocking polling.** The hot path uses non-blocking `LPOP` on
  both instances; a blocking `BRPOP` is issued only on the authoritative
  instance when both queues are empty, with a short timeout. A cooperative stop
  flag is re-checked every iteration, so an idle worker exits within
  `poll_timeout` (200 ms default, hence well inside the 500 ms cancellation
  budget).
- **Crash recovery.** Popped payloads are mirrored into a per-instance
  `processing` list. `requeue_stuck` moves leftovers back to `ready`; fencing
  means the re-run cannot double-execute a job whose owner is still alive.
- **Migration.** `drain_old_to_new` performs an application-level
  read-then-write across the two servers. A Redis list-move command is
  single-server and cannot target a key on a different instance, so the drain
  pops from `old` and pushes to `new` in Ruby; every moved id still passes the
  arbiter.

## Storage layout

Per instance (`<prefix>:old:*`, `<prefix>:new:*`):

| key | type | purpose |
| --- | --- | --- |
| `ready` | list | JSON payloads waiting to run (FIFO) |
| `processing` | list | payloads popped but not yet finished |

On the authoritative instance only:

| key | type | purpose |
| --- | --- | --- |
| `owned` | hash | `job_id => fencing token` of the current owner |
| `results` | hash | `job_id => JSON result`, written once |
| `cancelled` | set | job ids cancelled while still waiting |

## Usage

```ruby
require_relative 'job_queue'

old = Redis.new(host: old_host, port: old_port)
new = Redis.new(host: new_host, port: new_port)
queue = JobQueue.new(old_redis: old, new_redis: new, prefix: 'demo')

id  = queue.submit({ 'task' => 'send-email' }, instance: :new)
stop = JobQueue::ConcurrentStop.new

Thread.new do
  queue.run_worker(worker_id: 'w1', stop: stop) do |job|
    do_work(job['payload'])
    'ok'                       # becomes the result
  end
end

queue.fetch_result(id)         # => 'ok'
stop.signal!                   # worker stops within poll_timeout
```

## Verification

`verify.rb` maps each acceptance criterion to a PASS/FAIL check and runs against
the two lab Redis instances:

```sh
python3 .feedback/lab.py --seconds 120 -- \
  ruby -I/work/lib /work/examples/job_queue/verify.rb
```

It covers: independent intake on both instances, intake surviving an old-side
bounce, the cross-instance duplicate executing exactly once (both concurrently
and after completion), stale/late result rejection, sub-500 ms idle
cancellation, zero-failure healthy load, short-job P99 under 100 ms, and the
old-to-new drain processing every job once.

### Offline test (no Redis needed)

`offline_test.rb` drives the same orchestration against an in-memory Redis stub
that re-implements the Lua scripts' semantics, so exactly-once ownership,
drain, cancellation and crash recovery can be verified without a server:

```sh
GEM_HOME=.venv/gems GEM_PATH=.venv/gems \
  ruby -Ilib examples/job_queue/offline_test.rb
```
