# Reservation service (asyncpg)

A concurrency-safe, idempotent reservation writer built on `asyncpg`. It models
the scenario where several writers reserve a shared set of resource time slots,
the database can be cut over from an old instance to a new one, and a client
request can be retried after a connection failure.

## Guarantees

| Requirement | How it is enforced |
| --- | --- |
| A confirmed reservation occupies a slot **exactly once**, including on retry | `reservations.reservation_id` primary key + idempotent replay that returns `DUPLICATE` instead of inserting a second row |
| An already-occupied slot is **rejected** for a different reservation | Partial unique index on `(resource_id, slot_start) WHERE state IN ('confirmed','recovered_confirmed')`, surfaced as a hard `CONFLICT` |
| Real conflict, retriable failure and in-doubt commit are **distinct states** | Separate `ReservationState` / `ReservationOutcome` values and typed errors; they never collapse into one receipt |
| Two kinds of client feedback do not blend after cutover | One `receipts` row per reservation number, keyed by the reservation id rather than the database connection |
| In-doubt items are queryable after recovery | `RecoveryCoordinator` resolves `pending` rows to `recovered_confirmed` / `recovered_aborted`; `query()` resolves on demand |
| Every number reaches one terminal state across old/new stores | Recovery scans pending rows in both the current and legacy gateways; terminal states are idempotent |
| Non-conflicting writes never fail and stay fast | Same-number writers serialise on an advisory key; different keys never block. P99 budget asserted below 90 ms |

## States

* `pending` — accepted, commit outcome unknown (in-doubt). Non-terminal.
* `confirmed` — slot reserved and committed.
* `rejected` — request definitely did not take the slot; may be resubmitted.
* `recovered_confirmed` / `recovered_aborted` — terminal states assigned by
  recovery after inspecting the real commit outcome.

Receipt outcomes (`confirmed`, `duplicate`, `conflict`, `retryable`,
`in_doubt`, `recovered_confirmed`, `recovered_aborted`) are the stable
categories returned to clients.

## Layout

* `enums.py` — states and receipt outcomes.
* `errors.py` — `AlreadyOccupiedError`, `RetryableReservationError`,
  `InDoubtError`, etc.
* `schema.py` — PostgreSQL schema: primary key, partial unique index, receipts.
* `database.py` — `ReservationDB` (asyncpg) and `InMemoryReservationDB`, which
  implements the same transactional semantics for tests without a server.
* `service.py` — the idempotent `reserve()` use case and failure classification.
* `recovery.py` — in-doubt resolution and cross-database recovery.
* `cutover.py` — routing across the old and new reservation stores.
* `faults.py` — fault injection to exercise retry and in-doubt paths.
* `experiment.py` — runnable acceptance harness.

## Running

```sh
# Unit/concurrency/latency tests (no external services required)
.venv/bin/python -m pytest tests/reservation -q

# End-to-end acceptance walkthrough (in-memory, prints PASS/FAIL + P99)
.venv/bin/python -m reservation.experiment --mode memory

# Against real PostgreSQL through asyncpg (uses RESERVATION_TEST_DSN or LAB_*)
RESERVATION_TEST_DSN=postgresql://user:pass@host:5432/db \
  .venv/bin/python -m pytest tests/reservation/test_asyncpg_integration.py -q
.venv/bin/python -m reservation.experiment --mode pg
```

## Retry vs in-doubt classification

* A connection/timeout/deadlock error raised **before** the commit can take
  effect leaves no occupancy and is returned as `retryable`; resubmitting the
  same reservation id is safe and cannot open a second slot.
* A failure whose **commit status cannot be established** (connection lost at
  commit time) keeps the row `pending` and returns `in_doubt`. The client must
  query or run recovery rather than blindly retry.

## Note on the local test environment

The Linux fixture in `.feedback` is currently unavailable: its container
runtime guest disk reports `no space left on device`, so `lab.py` cannot start
the PostgreSQL/RabbitMQ services. A locally cached PostgreSQL server also
cannot bootstrap inside the macOS sandbox because the `--boot` backend uses a
fixed-key SysV `shmget` that the seatbelt profile denies (the normal
postmaster accepts `shared_memory_type=mmap`, but bootstrap mode does not). The
asyncpg integration tests therefore skip automatically here; they run
unchanged once a reachable DSN is available. All concurrency, idempotency,
recovery, cutover and latency guarantees are covered by the in-memory gateway,
which models the same transactions and the same partial-unique-index rules.
