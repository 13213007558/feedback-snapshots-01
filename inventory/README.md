# Reliable dual-write inventory

Equipment-inventory batches (a parent `device_batch` plus related
`device_item` rows) are written to two PostgreSQL authorities during a
migration cutover.  This package makes "confirmed" mean *durably committed on
every required authority*, and makes batches rejected by deferred constraints
or rolled back by transport failures invisible.

## Layout

- `schema.py` — identical DDL for both authorities: a `DEFERRABLE INITIALLY
  DEFERRED` foreign key (children may precede the parent inside one
  transaction) plus a `batch_ledger` commit-marker table.
- `batch.py` — validated, immutable `Batch` value object and outcome types.
- `store.py` — pooled single-authority store.  Classifies every failure as
  either a definitive `BatchRejected` (integrity violation, rolled back) or an
  infrastructure `WriterUnavailable` (commit status unknown).
- `dualwrite.py` — `OLD_ONLY` / `DUAL` / `NEW_ONLY` state machine with a
  strict success rule and idempotent reconciliation.
- `reconcile.py` — orphan sweep and incomplete-committed detection.

## Tests

- `tests_inventory/` — full behaviour suite against the two lab PostgreSQL
  servers (uses `LAB_OLD_*`, `LAB_NEW_*`, `LAB_USER`, `LAB_PASSWORD`,
  `LAB_DB`).
- `tests_inventory/offline/` — the same protocol logic against an in-memory
  PostgreSQL stand-in, runnable without a database.

Run the live suite inside the lab:

```sh
python3 .feedback/lab.py --seconds 240 -- \
    python -m pytest tests_inventory -q
```

Run the database-free suite locally:

```sh
PSYCOPG_IMPL=binary python -m pytest tests_inventory/offline -q
```

End-to-end narrative (latency percentiles included):

```sh
python3 .feedback/lab.py --seconds 240 -- python .feedback/work/demo.py
```

See `docs/lab/design.rst` for the protocol and failure semantics.
