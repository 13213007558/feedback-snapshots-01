# T11 verification: cancel the exact revoked PostgreSQL execution

Standalone acceptance probe for `FB-20261209-SS-T11` ("在热切边界准确取消旧
PostgreSQL 操作"). It drives two PostgreSQL servers (`LAB_OLD_*` / `LAB_NEW_*`)
with continuous concurrent health writes while exercising every cancellation
generation boundary from the task:

- `explicit` — `AsyncConnection.cancel_safe()` against the exact victim backend
  (verified with `pg_backend_pid()` / `pg_stat_activity`); the victim outcome is
  cross-checked against the committed row, so a cancel-vs-commit race is
  resolved as committed vs uncommitted instead of being mis-attributed.
- `task` — revocation via `asyncio.Task.cancel()` / `asyncio` timeout; the
  library cancel-and-drain recovery runs, then the same connection is reused
  for a fresh write (no stale cancel result may reach the new holder).
- `pool` — cancellation through an `AsyncConnectionPool` with immediate borrow
  and write after the cancelled execution returned the connection.
- `close` — releasing (`close()`) a connection while its slow write is still
  active; the library now best-effort cancels the in-flight operation before
  tearing down the socket, so the old backend leaves `active` within 1 s.

Invariants asserted per round:

- the cancelled backend is the revoked execution's PID and leaves `active`
  within 1.0 s;
- the retry on a fresh connection (other database / new holder) commits with its
  own business receipt and never receives the old cancellation;
- the old operation's client outcome matches the row state on its database
  (committed payload vs unchanged seed);
- background health writers on both servers have zero errors and P99 < 80 ms;
- no `t11_cutover` statement remains `active` in `pg_stat_activity` at the end.

## Run in the feedback Linux laboratory

From the repository root on the host (the `.feedback/lab.py` mailbox launches a
fresh pair of `postgres:17-alpine` containers and mounts this worktree at
`/work`):

```sh
python3 .feedback/lab.py --seconds 220 -- python t11-verify/scenario.py
# smaller/faster iteration:
python3 .feedback/lab.py --seconds 120 -- env T11_ROUNDS=8 T11_LOAD_SECONDS=20 \
  python t11-verify/scenario.py
# single mode: T11_MODE=explicit|task|pool|close
```

The script prints `T11LOG ...` lines and a final `T11_RESULT {json}` line; it
exits non-zero when an invariant fails. `run-in-lab.sh` retries the invocation
while the shared laboratory runtime is unavailable.

## Run against two local PostgreSQL clusters

```sh
LAB_OLD_HOST=127.0.0.1 LAB_OLD_PORT=55432 LAB_NEW_HOST=127.0.0.1 LAB_NEW_PORT=55433 \
LAB_USER=lab LAB_PASSWORD=lab LAB_DB=lab \
.venv/bin/python t11-verify/scenario.py
```

## Repository regression tests

The cancel-on-close guarantee is covered by:

- `tests/test_concurrency_async.py::test_close_releases_active_query`
- `tests/test_concurrency.py::test_close_releases_active_query`

Run with a test DSN (the suite skips DB tests without `--test-dsn` /
`PSYCOPG_TEST_DSN`):

```sh
PSYCOPG_TEST_DSN='host=127.0.0.1 port=5432 dbname=psycopg_test user=postgres' \
.venv/bin/pytest tests/test_concurrency_async.py::test_close_releases_active_query \
                 tests/test_concurrency.py::test_close_releases_active_query -q
```
