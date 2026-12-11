# rate_control_group — rate-limited Dramatiq execution group, corrected release

Reference hotfix artifact for feedback record **77800 / R063**
(“限流状态逐线程解除造成双倍启动” — per-thread release of rate-limit state
causes double starts).

The package replays the incident on top of the real Dramatiq `Worker` /
`WorkerThread` / `StubBroker` stack and provides the corrected control
mechanism as library code in `dramatiq.rate_limits` and
`dramatiq.middleware`.

## Incident model

A single Dramatiq execution group (one long-lived worker process, several
`WorkerThread`s) consumes a business queue.  A device throttle forces the
group's effective start limit to paused; after device recovery the on-call
duty lifts the limit.  The observed failure of the naive implementation was:

1. **Burst in the first two seconds after lift** — every worker thread kept
   its own token bucket / window state and accumulated quota while paused;
   releasing the pause state thread-by-thread emitted each thread's cached
   batch at once (the scratch reproduction in
   `tests/test_rate_control.py::test_naive_per_thread_gate_is_discriminated_by_cadence_check`
   shows ~40 starts in the first second for a nominal 10/s group).
2. **A short zero-start gap after the peak** — the cached credits drained
   and stale per-thread deadlines / requeue-and-retry stacking left no
   shared schedule to keep the cadence.
3. **Two pre-pause jobs still in I/O** — permits granted before the throttle
   are execution/concurrency permits held for the job's lifetime; a correct
   pause must only gate *new* starts and must not touch running jobs.
4. The neighbor queue shared the process but must keep flowing, and every
   slow / cancelled / completed item must be queryable by its business id.

The root cause is the mismatch between the **rate criterion** (a group-wide
start budget) and **thread occupancy** (jobs actually running), plus the
split between the **storage/admission permit** and the **active claim** of a
message.  Per-thread rate state and permit/retry stacking turn the operator
transition into a burst-then-starve sequence.

## The correction

* `dramatiq/rate_limits/paced.py` — `PacedRateLimiter(RateLimiter)`:
  * one shared scheduling deadline and sliding-window state for the whole
    group (all `WorkerThread`s share one instance — no per-thread buckets);
  * fixed spacing `window / limit` between admissions **and** a hard
    sliding-window cap of `limit` per `window` seconds, so any one-second
    window contains at most the current effective limit of starts
    (scheduling jitter can only delay admissions);
  * `pause()` blocks new admissions without touching admitted jobs;
  * `resume(limit=None)` re-anchors the schedule to the resume instant and
    discards the old deadline — paused time never accrues burst credit and
    the first post-resume slot is immediate, afterwards slots are evenly
    spaced (no post-peak gap while backlog exists);
  * `set_limit(limit)` changes the effective limit at runtime with no stored
    credits that could stack with old permits;
  * thread-safe, injectable clock for deterministic tests, admission
    listeners (`add_admission_listener`) for full start history, and
    `snapshot()` / `starts_in_window()` observability.
* `dramatiq/middleware/rate_limit.py` — `RateLimitMiddleware`:
  * acquires the shared gate in `before_process_message`, i.e. on the
    `WorkerThread` immediately before the actor starts;
  * **blocks** for a slot instead of raising `RateLimitExceeded`, so a
    message is never rejected / requeued / retried while waiting (no retry
    backlog stacking);
  * `queues` / `actor_names` filters gate one execution group only;
    `on_admit(business_id, ts, message)` correlates starts with business ids.
* `rate_control_group/service.py` — `RateControlService`, the runnable
  topology:
  * `controlled_worker`: a real Dramatiq `Worker` on the controlled queue
    with the shared `PacedRateLimiter` + `RateLimitMiddleware`;
  * `neighbor_worker`: a second `Worker` on an independent neighbor queue
    with its own threads/work queue and no gate, so throttle waits can never
    occupy the neighbor group's threads;
  * `BusinessLedger` (append-only event history keyed by business id),
    `CancellationRegistry` (cooperative cancel signals), `InflightRegistry`
    (permits held for the whole job, including the two pre-pause I/O jobs);
  * operator API: `throttle()`, `restore(rate=None)`, `set_rate(rate)`,
    `cancel(business_id)`, `release_slow_io()`, `submit_controlled(...)`,
    `submit_neighbor(...)`, `query(business_id)`, `worker_thread_idents()`,
    `stop()`.
* `rate_control_group/scenario.py` — `run_narrative(NarrativeConfig)`
  replays the exact timeline and returns a `ScenarioReport` with evaluated
  `Check`s for every acceptance observable.
* `rate_control_group/bench.py` — gate acquire latency and healthy-job P99
  A/B overhead (acceptance budget: +50 ms).

Workers and threads are started once; throttle/restore only mutate shared
coordination state.  The original PID and `WorkerThread` identities are
asserted unchanged across the transition.

## Run it

From the repository root (the project virtualenv already has Dramatiq,
pytest and redis-py):

```bash
# Full incident replay with histogram + acceptance table + P99 probe
.venv/bin/python -m rate_control_group.demo
.venv/bin/python -m rate_control_group.demo --quick

# Discriminating test suite (self-contained, no external services)
.venv/bin/python -m pytest -p no:cacheprovider -o addopts= -q rate_control_group/tests

# Library-level tests for the new primitives
.venv/bin/python -m pytest --noconftest -p no:cacheprovider -o addopts= -q \
    tests/test_paced_rate_limiter.py tests/test_rate_limit_middleware.py
```

The demo exits `0` only when all acceptance checks and the P99 probe pass.
It uses only the in-memory `StubBroker`; `RateControlService(broker=...)`
accepts a Redis/RabbitMQ broker for deployment-shaped runs.

## API sketch

```python
from rate_control_group import RateControlService

with RateControlService(rate=10, controlled_threads=8) as group:
    group.submit_controlled("B-SLOW-1", mode="slow-io", hold=True)  # pre-pause I/O permit
    group.throttle()                  # device limit -> pause new starts
    for i in range(60):
        group.submit_controlled(f"B-N-{i:03d}", duration=0.06)
    group.submit_controlled("B-CANCEL-1")
    group.cancel("B-CANCEL-1")        # by business id
    group.restore(10)                 # duty lifts the limit
    group.release_slow_io()           # old I/O jobs finish on their threads
    group.ledger.wait_for_state("B-N-000", "completed", timeout=20)
    print(group.query("B-SLOW-1"))   # full per-business-id event history
```

For direct library use:

```python
from dramatiq.rate_limits import PacedRateLimiter
from dramatiq.middleware import RateLimitMiddleware

gate = PacedRateLimiter(limit=10)          # 10 starts / second, shared by threads
broker.add_middleware(RateLimitMiddleware(gate=gate, queues={"my-group"}))
gate.pause(); gate.resume(limit=12)        # online throttle / retune
```

## Acceptance mapping

| Prompt acceptance | Evidence |
| --- | --- |
| Original worker and running jobs continue | `Check: original_worker_threads_persist` (same PID and `WorkerThread` idents before/after); two hold jobs complete on their original thread idents |
| Per-second starts match the current effective limit | `per_second_starts_match_effective_limit`, `no_burst_in_first_two_seconds`; exact `[10,10,...]` buckets at `rate=10`; changed-rate test enforces the new limit after `restore(3)` |
| No post-peak zero-start stretch | `no_idle_gap_after_peak` (max post-release gap ~110 ms at 10/s vs 600 ms threshold) |
| Two pre-pause-permit jobs keep doing I/O | `pre_pause_io_job_continues::B-SLOW-1/2` (start before throttle, inflight permits held mid-pause, completed after release) |
| Neighbor queue normal | `neighbor_queue_processes_normally` (independent worker; all neighbors complete, many during pause; P99 ~tens of ms) |
| Slow / cancel / complete queryable by business id | `ledger_queryable_by_business_id` plus `BusinessLedger` API and per-id event streams |
| Health P99 increase <= 50 ms | `bench.health_overhead()`: gate acquire P99 < 0.1 ms; healthy filtered path P99 delta ~0.0–0.1 ms |
