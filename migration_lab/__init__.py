"""Cross-generation Celery result-backend migration lab.

A migration-safe chord aggregation layer for a batch of Celery summary
tasks that straddles a Redis result-backend cutover.  The package is both
the reference implementation (manifest reconciliation, idempotent summary
ledger, key/state alignment) and a reproducible end-to-end drill harness.
"""

__version__ = "1.0.0"
