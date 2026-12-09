# Runtime Admission Control and Acceptance Ledger

This document describes the reversible in-process admission change added for
the temporary peak-policy exercise (FB-20261209-SS-R17). It is implemented
in `lib/puma/admission.rb` and wired into `Puma::Server`,
`Puma::ThreadPool`, `Puma::Response` and the control server
(`Puma::App::Status` / `Puma::ControlCLI`).

## The three waiting points

The incident story mixes three queues that do not share a boundary:

1. the kernel listen backlog and the accept loop in `Puma::Server#handle_servers`;
2. clients held by the `Puma::Reactor` while the request is buffered or while a
   keep-alive connection is idle (`Reactor#reactor_size`, reported as
   `socket_wait.reactor_clients`);
3. work items in the thread-pool queues (`ThreadPool#@todo` and the priority
   `@fast_todo`) and the spawned processor threads (`ThreadPool#spawned`,
   reported as `thread_pool.running`).

The HTTP acceptance point — the moment the business returns an acceptance
number ("受理编号") for an asynchronous piece of work — is a fourth boundary
that is not aligned with any of the three queues above. Lowering the raw thread
maximum while purging or resetting backlog would mix already-accepted work
with new entrants and can leave accepted ids without a terminal result.

## Model

`Puma::Admission` owns a sequence of immutable **policy generations**:

* generation `0` is the baseline policy `capacity = max_threads`,
  `fast_reserve = 0`, `enforced = false` ("native" mode). In native mode the
  request hook only records a receipt; it never blocks, so Puma's historical
  scheduling and the existing test suite are unchanged;
* `confirm(capacity:, fast_reserve:, reason:, source:)` validates
  `1 <= capacity <= max_threads` and `0 <= fast_reserve <= capacity`, pushes
  the current policy onto an undo stack and installs a new **enforced**
  generation;
* `revert!` pops the undo stack and installs a restored generation. Restoring
  the baseline values returns the controller to native mode. Every apply and
  revert is kept in `policy_history` in the evidence record.

The configured `max_threads` is the hard thread ceiling and is never raised by
the admission layer; `ThreadPool#max` still bounds spawned processor threads.
When `Server#update_thread_pool_min_max` changes the pool ceiling, the
controller's hard max is updated too.

### Lanes and the capacity gate

Each request is classified as `fast` or `normal` from its fully parsed Rack
environment:

* built-in health prefixes `/health`, `/healthz`, `/ready`, `/readyz`,
  `/ping`, `/up`;
* explicit opt-in `X-Puma-Lane: fast`, `X-Priority: fast`, or
  `?lane=fast` / `?priority=fast`;
* extra patterns can be supplied when constructing `Puma::Admission`.

In enforced mode `Puma::Admission#begin_request` takes a lane slot on the
processor thread immediately before the Rack application is called and
releases it from `Puma::Response#handle_request`'s `ensure`:

* a `fast` request starts while `active_total < capacity` (it may use the
  reserved region);
* a `normal` request starts while `active_normal < capacity - fast_reserve`,
  so `fast_reserve` slots can never be consumed by slow normal-lane traffic.

Waiting threads park on the controller condition variable; a release or a
policy change broadcasts. There is no queue purge and no thread kill: the
capacity change only delays *new starts*. Requests already running and work
already queued continue to completion, which is what guarantees that
accepted work drains to a terminal state.

`ThreadPool` additionally keeps a priority `@fast_todo` queue. Work is routed
by `ThreadPool#fast_lane_classifier` (installed by `Puma::Server`); worker
threads shift fast-lane work first. This keeps short health requests ahead of
slow normal-lane items at the pool scheduler as well as at the gate.

### Acceptance ledger

Every Puma request crossing `handle_request` gets a receipt id
`REQ-000001…`, is tracked `accepted → running → succeeded|failed`, and its
id is exposed to the application as `env['puma.admission_id']`; recent
receipts (a bounded ring including lane/path/state) are exposed in the record.
No response header is added, so existing response-header assertions are
unaffected.

Business acceptance ids are supported through the same ledger:

```ruby
ledger = Puma::Server.current.admission
ticket = ledger.accept_ticket!('T-000001', detail: { ... }) # idempotent
ledger.start_ticket!('T-000001')                            # optional
ledger.finish_ticket!('T-000001', outcome: 'succeeded', status: 200)
```

`finish_ticket!` is exactly-once: a second terminal transition returns the
existing receipt without moving counters. Unknown ids raise
`Puma::Admission::InvalidPolicy`. The ledger keeps at most 2000 tickets and
reports state counters plus the recent list.

### Combined record

`Puma::Server#admission_record` (served at `GET /admission`) returns one
JSON-safe hash with the three sections required by the exercise:

```json
{
  "recorded_at": "2026-12-09T14:00:00.000+00:00",
  "pid": 12345,
  "admission": {
    "enabled": true,
    "mode": "gated",
    "hard_max_threads": 16,
    "policy": { "generation": 1, "capacity": 8, "fast_reserve": 3,
                "source": "control", "enforced": true },
    "policy_history": [ ... ],
    "gates": { "active_total": 5, "active_fast": 2, "active_normal": 3,
               "waiters_fast": 0, "waiters_normal": 1, "closed": false },
    "generation_starts": { "1": { "fast": 120, "normal": 340 } }
  },
  "thread_pool": { "backlog": 2, "fast_backlog": 0, "running": 16,
                   "pool_capacity": 0, "busy_threads": 18, "io_threads": 0,
                   "backlog_max": 9, "max_threads": 16,
                   "requests_count": 4821, "reactor_max": 7 },
  "socket_wait": { "reactor_clients": 4, "reactor_max": 7 },
  "acceptance": {
    "ticket_counts": { "accepted": 0, "running": 0, "succeeded": 160 },
    "tickets": [ { "id": "T-000160", "kind": "business", "lane": "normal",
                   "state": "succeeded", "terminal_at": "..." } ],
    "request_receipts": { "total": 9000, "active": 3, "terminal": 8997,
                          "recent": [ ... ] }
  }
}
```

## Operator surface

* HTTP control server: `GET /admission`, `GET /admission-apply?capacity=N&fast_reserve=R`,
  `GET /admission-revert` (query or urlencoded/JSON POST parameters accepted).
* `pumactl admission`, `pumactl admission-apply N [R]`, `pumactl admission-revert`.
* In-process: `Puma::Server#confirm_admission`, `#revert_admission!`,
  `#admission_record`; plugin facade `Puma::ServerPluginControl`.

The control server runs on its own one-thread `queue_requests: false`
`Puma::Server`, so diagnostic and control calls stay responsive while the
application pool is saturated.

Scope: the runtime gate and ledger are per `Puma::Server`, i.e. one process in
single mode and one server per cluster worker. The control endpoints on a
cluster master report the single-mode server when available and a clear
`available: false` / `501` otherwise; the exercise target is the original
single Puma process.

## Reference scenario and verification

`tools/admission/peak_scenario.rb` is a small Rack business service with
`/health` (fast lane), `/slow?ms=` (normal lane), `POST /tickets` (mints a
business acceptance id, returns `202`, and finishes the ticket in a worker
thread of the same process through the admission ledger), `GET /tickets/:id`
and `GET /scene`.

`tools/admission/peak_policy_check.rb` boots the real `bin/puma` with a
generated config, runs continuous slow/health/ticket producers across baseline,
confirmed-gated and reverted windows, samples `/admission` to JSONL, drives
`pumactl`, and asserts:

* the PID stays constant;
* `thread_pool.running <= max_threads` in every sample;
* gate gauges stay within the confirmed policy;
* gated-window health P99 `< 55 ms` with at least 100 samples;
* the app-level slow concurrency respects `capacity - fast_reserve`;
* every issued ticket reaches a terminal state in both the business store and
  the ledger (counts equal, nothing left open);
* the record always contains the three sections;
* revert and the pumactl cycle restore native mode.

```sh
# Host (requires local bind(2); the benchmark sandbox blocks it, use the lab)
bash .feedback/ruby-env.sh tools/admission/peak_policy_check.rb

# Linux laboratory fixture (worktree mounted at /work, gems in the image)
python3 .feedback/lab.py --seconds 200 -- \
  env PEAK_GATED_SECONDS=22 ruby tools/admission/peak_policy_check.rb
```

The standalone logic tests need only minitest and the bundled gems:

```sh
bash .feedback/ruby-env.sh -Itest test/test_admission.rb
```
