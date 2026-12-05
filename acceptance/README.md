# Transaction callback attribution with savepoints

Acceptance reconciliation for the reporting-service transaction-callback
behaviour. It uses only the existing Sequel mock adapter
(`Sequel.mock`, savepoints enabled by default) and reconciles, in one
ordered stream, the **SQL boundaries actually sent** and the **callbacks
that really executed** (with their order). It does not infer correctness
from hook-array lengths.

## Run

```sh
sh acceptance/run.sh
# or directly:
ruby -Ilib acceptance/transaction_hook_attribution.rb
# or with the locked feedback environment:
sh .feedback/ruby-env.sh ruby -Ilib acceptance/transaction_hook_attribution.rb
```

Exits `0` only when every reconciliation check passes. The same contract is
covered by the repository spec `spec/core/transaction_hook_attribution_spec.rb`.

## Scenarios reconciled

1. **Inner failure, outer success** — the inner savepoint rolls back
   (`ROLLBACK TO SAVEPOINT autopoint_1`); its savepoint-scoped rollback
   cleanup runs at that boundary. The outer transaction-level
   `after_commit` keeps waiting and runs only after the real `COMMIT`.
   The inner savepoint's `after_commit` is discarded with the rolled-back
   frame.

   ```
   BEGIN
   SAVEPOINT autopoint_1
   ROLLBACK TO SAVEPOINT autopoint_1
   <inner cleanup hook SQL>
   COMMIT
   <outer commit hook SQL>
   executed hooks: [:inner_savepoint_cleanup, :outer_commit_audit]
   ```

2. **Inner release, outer failure** — the inner savepoint is released
   (`RELEASE SAVEPOINT autopoint_1`); its `after_commit` is **not** run
   early. The outer transaction then rolls back (`ROLLBACK`) and the
   observed hooks are exactly the real rollback path (outer rollback hook
   first; the released savepoint's rollback-scoped hook remains eligible
   for the enclosing rollback via Sequel's scoped migration). The inner
   commit hook and the outer commit hook never execute.

   ```
   BEGIN
   SAVEPOINT autopoint_1
   RELEASE SAVEPOINT autopoint_1
   ROLLBACK
   <outer rollback hook SQL>
   <inner savepoint rollback cleanup SQL>
   executed hooks: [:outer_rollback_audit, :inner_savepoint_rollback_cleanup]
   ```

3. **Next empty transaction on the same connection** — after either
   history, the pooled connection is reused and a following empty
   `db.transaction { }` emits only `BEGIN`/`COMMIT`, runs no leftover
   callbacks, and leaves `Database#instance_variable_get(:@transactions)`
   empty.

A fourth, back-to-back isolation run exercises all macro flows on one
connection and asserts the exact fired order and clean registry state.

## Registration scope preserved

Plain `Database#after_commit` / `Database#after_rollback` (no
`:savepoint` option) remain explicitly **whole-transaction** scoped even
when called inside a savepoint; only `after_commit(..., :savepoint =>
true)` / `after_rollback(..., :savepoint => true)` attach to the current
savepoint frame. The spec locks this distinction.

## Implementation note

`lib/sequel/database/transactions.rb` settles each savepoint/transaction
frame in `Database#remove_transaction`: rollback hooks of a rolled-back
frame run at the rollback boundary; commit/rollback hooks of a released
frame are migrated to the enclosing scope in registration order; the
outermost transaction deletes its connection-keyed registry entry before
running transaction-level callbacks. Consumed hook arrays are cleared as
each scope settles so callback blocks are not retained on finished
transaction state after the connection returns to the pool.
