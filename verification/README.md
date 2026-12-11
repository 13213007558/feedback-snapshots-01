# Retry identity verification

These scripts exercise the change against the lab's two independent PostgreSQL
fixtures (`LAB_OLD_HOST` / `LAB_NEW_HOST`). Run them inside the lab:

```bash
python3 .lab/lab.py -- bash -lc 'cd /work && bash verification/run_all.sh'
```

| Script | Proves |
| --- | --- |
| `repro_dual.rb` | Pre-fix incident: retrying the archived local id starts the other store's job |
| `dual_acceptance.rb` | Retry by reference hits the original, replay is a no-op, new failures retry again, summary traces the item |
| `retry_identity_test.rb` | Identity is the Active Job id, not the local id; bulk retries resolve copies by reference |
| `final_state_tests.rb` | Every accepted intent ends as exactly one of succeeded/failed/discarded |
| `shared_ledger.rb` | With one shared ledger, the same intent submitted through both stores runs once |
| `same_id_two_stores.rb` | Both stores derive the same intent key for the same failed attempt |
| `interrupted_retry_test.rb` | A released retry still records its final result when it runs |
| `pre_migration_test.rb` | An installation without the new migration keeps retrying by local id |
| `p95_check.rb` | Ordinary-job P95 stays within 1.25x of the unseeded baseline |

`Gemfile`/`shim` let the repository's own Minitest files run in the lab image,
which ships runtime gems but not the development bundle.
