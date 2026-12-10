# Initial workspace

Upstream commit 1402763668d523ca11404c651f6c7c5b5efb1d9c.

The commands below exercise the upstream library with a small temporary input.

```sh
bash .feedback/install.sh
.venv/bin/python -c 'import runpy; runpy.run_path(".feedback/smoke.py", run_name="__main__")'
```

## W11 consistent backup acceptance probe

The fix for FB-20261209-SS-W11 adds `apsw/consistent_backup.py`, a
crash-safe, point-in-time consistent backup layer (pinned WAL snapshot,
staging + durable state, verification gate, atomic publish + manifest,
candidate scan/recovery/inspection) and tests in
`apsw/tests/consistentbackup.py` (imported by `apsw/tests/__main__.py`).

The end-to-end acceptance probe reproduces the reported scene — a ~32 MiB WAL
database with `checkout_batches` / `report_pages` / `confirmed_transactions`
committed per checkout batch, two continuous writers, a long-lived old
reader, PASSIVE WAL checkpoints, a killed mid-copy backup and an openable but
cross-batch-mismatched leftover — and asserts the 12 MiB extra-RSS and 20%
write-P95 budgets:

```sh
.venv/bin/python .feedback/verify_w11.py            # full 32 MiB run, writes report.json
.venv/bin/python .feedback/verify_w11.py --quick    # fast smoke
.venv/bin/python -m apsw.tests ConsistentBackupTests
```
