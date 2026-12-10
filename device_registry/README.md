# DeviceRegistry

SQLite-backed device lifecycle store built on Sequel. It enforces the
operating rules from the exercise and stays correct under concurrent
retire/re-register requests, process crashes mid-WAL, and retries.

## Requirements → design mapping

| Requirement | How it is guaranteed |
| --- | --- |
| One active record per device, retired history retained | `device_records` is append-only: registration inserts, retirement only updates the active row to `RETIRED`. A partial unique index `... WHERE status = 'ACTIVE'` makes two active rows for one device impossible, even across races/crashes. Rows are never deleted. |
| Retired history must not be overwritten | `device_records_retired_immutable` trigger aborts any `UPDATE` on a retired row; `device_records_no_delete` aborts every `DELETE`, at the database level rather than by convention. |
| Concurrent retire + re-register | All writers run `BEGIN IMMEDIATE`, taking the WAL write lock up front, so the two requests serialize instead of deadlocking on a deferred lock. `PRAGMA busy_timeout` plus a bounded in-app retry absorb lock contention. |
| Acknowledged receipt must still point at the row that actually changed after recovery | `request_ledger` (append-only, `WITHOUT ROWID`, primary key = request id) stores the receipt and the concrete `device_record_id`, committed in the **same transaction** as the data change. A retry with the same request id returns that stored receipt; it can never resolve to a different new row. |
| Duplicate registration must not create a second active row or overwrite retired history | A second active registration is recorded as `DUPLICATE_REJECTED` against the existing active row; no new `device_records` row is written and retired rows are untouched. The partial unique index is the hard backstop. |
| Long-running report keeps its own consistent view | `Store#snapshot` opens a deferred read transaction on one connection. SQLite keeps the snapshot stable for the whole block while other connections keep writing (WAL readers do not block writers). |
| Recovery must not scan all history | SQLite WAL commit is atomic; on reopen the WAL is replayed/rolled back automatically. `recover!` only re-arms pragmas, runs a passive checkpoint and does index-served checks. Ledger lookups use the primary key and active-row lookups use the covering partial index — no table-size scan. |
| Healthy small-batch write throughput ≥ 85% | The hot path is three index-served statements per request inside one write transaction, with `RETURNING` removing a follow-up read. `benchmark/throughput.rb` compares against a hand-written correct baseline over the identical request stream; the store runs at roughly 90–105% of that baseline. |

## Schema

- `device_records` — every lifecycle row, `ACTIVE` or `RETIRED`, never deleted.
- `device_records_active_ux` — partial unique index, the single-active-row rule.
- `request_ledger` — idempotency ledger + durable receipts (`WITHOUT ROWID`).
- `registry_meta` — schema version.
- Two triggers enforcing retired-row immutability and history retention.

## Usage

```ruby
require 'device_registry'

store = DeviceRegistry.open('/var/lib/devices/registry.db')

store.register(device_id: 'sensor-7', request_id: 'req-1001')
# => { outcome: 'REGISTERED', device_record_id: 1, status: 'ACTIVE', ... }

store.register(device_id: 'sensor-7', request_id: 'req-1002')
# => { outcome: 'DUPLICATE_REJECTED', device_record_id: 1, ... }

store.retire(device_id: 'sensor-7', request_id: 'req-1003')
store.register(device_id: 'sensor-7', request_id: 'req-1004') # new active row

store.receipt_for('req-1003') # still points at the retired row id 1
store.history('sensor-7')     # [{id 1 RETIRED}, {id 2 ACTIVE}]

store.snapshot do
  # consistent read view even while other connections commit changes
end

# After an unclean exit, on a fresh process:
DeviceRegistry.open(path).recover!
```

Every write takes a caller-supplied `request_id`. Reusing an id returns the
original receipt instead of applying the change twice, which makes client
retries safe.

## Tests and benchmark

```sh
# full suite (lifecycle, concurrency, multiprocess, WAL crash recovery,
# snapshot, query plans, recovery cost)
sh device_registry/run_tests.sh

# throughput vs. a correct baseline; exits non-zero below 85%
sh .feedback/ruby-env.sh device_registry/benchmark/throughput.rb 2000 1 7
```

Crash-recovery tests fork a child, `SIGKILL` it inside or just after a WAL
transaction, then reopen the database to prove atomic recovery and that
retries resolve to the record that actually changed.
