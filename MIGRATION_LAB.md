# Migration Lab — Celery chord across two Redis result backends

Task `SS-261208-T11` (双结果后端跨代完成 chord 的终态与计数).

The complete, self-verifying solution and live drill live in
[`migration_lab/`](migration_lab/README.md).

One-command acceptance run in the batch Linux fixture (two real Redis at
`LAB_OLD_HOST`/`LAB_NEW_HOST` are injected by `.feedback/lab.py`):

```sh
.venv/bin/python .feedback/lab.py --seconds 240 -- \
  python3 /work/migration_lab/run_lab.py --timeout 90
```

On a host with `redis-server` (or `MIGLAB_OLD_REDIS_URL` /
`MIGLAB_NEW_REDIS_URL`):

```sh
python3 -m migration_lab.run
```

The run exits 0 only when every criterion passes (exactly-once complete
summary for the 160-member success group, corresponding error and no success
output for the 96-member failure group, byte-aligned terminal result keys
for all 256 subtasks on both Redis, extra aggregation wait < 500 ms, and
the combined last-completion / lost-reply-retry / failure window).
Evidence: `migration_lab/evidence/latest-report.json` and
`migration_lab/runs/<run-id>/logs/`.

Logic tests (no services needed):

```sh
.venv/bin/python -m pytest migration_lab/tests/test_core.py -q
```
