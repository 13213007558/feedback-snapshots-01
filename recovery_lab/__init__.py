"""Recoverable segment import lab for SS-261208-W23.

A sqlite-utils based collector that reads an append-only source file in
self-describing segments, commits every segment's rows together with a
durable source-range ledger in one SQLite transaction, and resumes from the
last truly persisted segment.

Modules:
    frame      - segment frame codec and tail inspection
    store      - SQLite/WAL schema and durable progress ledger
    importer   - streaming, crash-safe segment importer (CLI + library)
    writer     - independent append-only source writer process (CLI)
    reporter   - concurrent report reader with snapshot integrity checks (CLI)
    fault      - tail truncation / repair fault injectors (CLI)
    naive      - deliberately buggy control collector and WAL demo
    reconcile  - input / progress / database reconciliation
    memory_bench - 64 MiB streaming memory measurement
    run_acceptance - end-to-end two-window drill orchestrator
"""

__version__ = "1.0.0"
