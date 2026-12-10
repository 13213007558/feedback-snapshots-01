# Initial workspace

Upstream commit 1079a96cd8e27d6e1333e03239013cb03467b8cf.

The commands below exercise the upstream library with a small temporary input.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```

## FB-20261209-SS-W15: pack-safe resumable transaction-range archive

The fix adds `src/ZODB/FileStorage/archive.py`
(`TransactionArchive`, `ArchiveCheckpoint`, `ArchiveGap`,
`CheckpointStore`), a TID-anchored streaming cursor that keeps working
across FileStorage pack handoffs, crashes and concurrent writes.
`FileStorage.archive_cursor()` returns a cursor for an open storage and
the public names are re-exported from `ZODB.FileStorage`.

Run the focused regression suite (12 tests, including a fresh-subprocess
32 MiB RSS measurement with a 12 MiB extra-RSS bound):

```sh
.venv/bin/python -m pytest -q -p no:cacheprovider \
  src/ZODB/tests/testFileStorageArchive.py
# or: .venv/bin/python -m unittest ZODB.tests.testFileStorageArchive
```

Run the end-to-end acceptance harness (continuous resume, explicit gap
reporting, both reopen scenes around the pack rename, post-handoff TID
identity, concurrent pack/write reconciliation, old-read revision
consistency, and the RSS check):

```sh
.venv/bin/python .feedback/verify_w15.py
```

The cursor is TID-based (never byte offsets): an `exact` resolution
continues strictly after the checkpoint TID, a recycled checkpoint
interval yields a `gap` with real TID bounds and resumes at the first
surviving transaction, and an `ahead` resolution never fabricates
history.

