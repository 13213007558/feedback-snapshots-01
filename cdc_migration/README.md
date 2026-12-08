# Exactly-once CDC across an old/new PostgreSQL cutover

A psycopg2 logical-replication receiver that migrates a live workload from an
**old** PostgreSQL cluster to a **new** one without losing or double-applying
committed records, including through a deliberately injected disconnect in the
dangerous window *after a change is read but before its receipt is recorded*.

## The incident it prevents

The original bug: on a reconnect, a consumer advanced a replication slot past
records that were already committed but not yet safely processed. PostgreSQL
then discarded WAL the receiver still needed, so a few committed rows vanished.

The fix is one ordering rule, enforced in code:

```
read change  ->  durably journal the whole transaction  ->  acknowledge slot
```

A slot's feedback LSN is **only** ever the commit LSN of a transaction that is
already fsync'd in the local SQLite journal. We never feed the server's
`wal_end` back as the flush position, because `wal_end` can point past WAL the
receiver has not processed. `ReplicationCursor.send_feedback` only moves the
stored LSN forward, and the journal independently rejects any attempt to record
a slot moving backwards.

## Guarantees

- **No loss.** A disconnect before the journal write leaves the transaction
  retained by the slot; the restarted stream re-delivers it.
- **No duplicate application.** Transactions are keyed by `(source, commit_lsn)`
  and rows by a global gap-free `seq`. Re-delivered changes are detected and
  skipped, never inserted twice.
- **Traceable redelivery.** Every skipped redelivery is written to a
  `redelivery` table with the LSN at which it re-arrived, giving an audit trail
  of at-least-once transport with exactly-once effect.
- **Authoritative boundary.** The journal records a cutover *fence sequence*
  and derives, from durable contents only, the old slot's last confirmed
  transaction and the new slot's first authoritative transaction, asserting the
  sequence boundary is gap-free (`new_min_seq == old_max_seq + 1`).
- **Continuous, zero-failure writes.** A writer per cluster keeps committing
  through the cutover; transient errors are retried and any hard failure is
  counted, so "zero failed writes" is asserted against real counters.
- **Fast backlog recovery.** Slot lag (`pg_wal_lsn_diff(current_lsn,
  confirmed_flush_lsn)`) is sampled after recovery and must return to the
  stable range within two seconds.

## Components

| File | Responsibility |
| --- | --- |
| `lsn.py` | LSN parse/render/compare as 64-bit ints and `hi/lo` text. |
| `decoder.py` | Stateful `test_decoding` line parser -> ordered row changes grouped per transaction. |
| `journal.py` | Durable SQLite store: atomic per-txn apply, idempotency, redelivery audit, slot checkpoints, cutover fence and boundary. |
| `receiver.py` | Crash-safe consume loop over `LogicalReplicationConnection`; read -> journal -> ack, with a bounded fault window. |
| `writer.py` | Continuous write workload with a durable monotonic sequence counter and a thread-safe old/new active-target switch. |
| `topology.py` | Old/new `Server` models from the `LAB_*` env and the `CutoverPlan`. |
| `orchestrator.py` | Runs both slots concurrently, injects the fault, performs the fence cutover, drains backlog and checks consistency. |
| `report.py` | Text/JSON audit report. |
| `run_cutover.py` | CLI entrypoint. |

## Why `data_start` is the safe acknowledgement LSN

For a logical message, `ReplicationMessage.data_start` is the LSN of that
WAL record. After a whole transaction is journaled, its commit record's LSN
sits below every record of the *next* transaction, so acknowledging
`flush_lsn = commit_lsn` releases only WAL the receiver no longer needs.
Acknowledging the message end (or the server `wal_end`) is what allowed the
original slot to jump beyond unprocessed commits.

## The fault window

`LogicalReceiver` uses the non-blocking `read_message()` loop (rather than
`consume_stream`) so the test can deterministically close the replication
socket once, immediately after a new transaction has been read and before any
journal write or feedback. The fault budget is **bounded** (`fault_budget=1`):
after reconnect the same change is re-read, the budget is exhausted, and it is
then processed normally — exercising the redelivery/idempotency path without an
infinite reconnect loop.

## Running against the two real clusters

Inside the batch Linux fixture (which exports `LAB_OLD_HOST/PORT`,
`LAB_NEW_HOST/PORT`, `LAB_USER`, `LAB_PASSWORD`, `LAB_DB`):

```sh
python3 .feedback/lab.py --seconds 200 -- bash scripts/run_cdc_lab.sh
```

or directly with the package once the environment is present:

```sh
python3 -m cdc_migration.run_cutover --state-dir ./run-state --json
```

The process exits non-zero unless all of the following hold: zero failed
writes, exact gap-free old+new coverage, no duplicate application, backlog
stable within two seconds, and at least one traced redelivery.

## Tests

```sh
.venv/bin/python -m pytest tests_cdc/ -q
```

- `test_lsn_and_decoder.py`, `test_journal.py` — pure logic and durability.
- `test_receiver_fake.py` — slot/feedback/redelivery semantics through an
  in-memory transport that models retained WAL, monotonic flush and replay.
- `test_orchestrator_fake.py` — full threaded cutover against two fakes.
- `test_integration_lab.py` — the real two-cluster end-to-end contract;
  auto-skips unless the `LAB_*` fixture coordinates are present.
