"""Integration tests against two real PostgreSQL databases.

These are skipped unless both DSNs are supplied, e.g.::

    DUALWRITE_LEGACY_DSN="host=... dbname=legacy" \\
    DUALWRITE_STAGING_DSN="host=... dbname=staging" \\
    pytest tests/test_real_db.py

The companion ``docker-compose.yml`` brings up both databases and the writer
containers; the schemas under ``deploy/sql`` create the precision tiers.
"""

import os
from pathlib import Path

import pytest

pytest.importorskip("psycopg")

from dualwrite.ledger import SegmentLedger  # noqa: E402
from dualwrite.model import Target  # noqa: E402
from dualwrite.real_backend import (  # noqa: E402
    apply_schema,
    build_real_endpoints,
    fetch_sequences,
)
from dualwrite.router import DualWriteRouter, RouterConfig  # noqa: E402
from dualwrite.traffic import TrafficGenerator  # noqa: E402

SQL_DIR = Path(__file__).resolve().parent.parent / "deploy" / "sql"
LEGACY_DSN = os.environ.get("DUALWRITE_LEGACY_DSN")
STAGING_DSN = os.environ.get("DUALWRITE_STAGING_DSN")

requires_real_db = pytest.mark.skipif(
    not (LEGACY_DSN and STAGING_DSN),
    reason="set DUALWRITE_LEGACY_DSN and DUALWRITE_STAGING_DSN to run",
)


def _read_sql(name: str) -> str:
    return (SQL_DIR / name).read_text()


@requires_real_db
def test_two_databases_reconcile_same_batch_and_precision():
    import psycopg

    apply_schema(LEGACY_DSN, [_read_sql("01_legacy.sql")])
    apply_schema(STAGING_DSN, [_read_sql("02_staging.sql")])

    # Clean slate for repeatable runs.
    for dsn, table in ((LEGACY_DSN, "acq_legacy"), (STAGING_DSN, "acq_staging")):
        with psycopg.connect(dsn, autocommit=True) as conn, conn.cursor() as cur:
            cur.execute(f"TRUNCATE TABLE {table}")

    legacy_ep, staging_ep = build_real_endpoints(LEGACY_DSN, STAGING_DSN)
    router = DualWriteRouter(
        legacy_ep,
        staging_ep,
        SegmentLedger(max_inflight=256),
        RouterConfig(),
    )
    gen = TrafficGenerator(batch_size=5)
    segments = [gen.segment() for _ in range(10)]
    for segment in segments:
        router.route(segment)

    legacy_seqs = fetch_sequences(LEGACY_DSN, "acq_legacy")
    staging_seqs = fetch_sequences(STAGING_DSN, "acq_staging")
    assert legacy_seqs == staging_seqs
    assert len(legacy_seqs) == 50

    # Precision tier verification on real columns.
    with psycopg.connect(LEGACY_DSN) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT bool_and(extract(microseconds FROM captured_at)::int % 1000 = 0)"
            " FROM acq_legacy"
        )
        assert cur.fetchone()[0] is True
    with psycopg.connect(STAGING_DSN) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT max(extract(microseconds FROM captured_at)::int % 1000)"
            " FROM acq_staging"
        )
        assert (cur.fetchone()[0] or 0) != 0


@requires_real_db
def test_retry_is_idempotent_and_completes_both_copies():
    import psycopg

    legacy_ep, staging_ep = build_real_endpoints(LEGACY_DSN, STAGING_DSN)
    router = DualWriteRouter(
        legacy_ep,
        staging_ep,
        SegmentLedger(max_inflight=256),
        RouterConfig(),
    )
    segment = TrafficGenerator(batch_size=3, start_seq=900000).segment()

    # First attempt: simulate a staging rejection after legacy succeeds by
    # pointing staging at a non-existent table, then restore and retry.
    router.route(segment)
    with psycopg.connect(STAGING_DSN, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("ALTER TABLE acq_staging RENAME TO acq_staging_held")
    failed = router.route(
        TrafficGenerator(batch_size=3, start_seq=910000).segment()
    )
    assert failed.staging is not None and not failed.staging.ok
    with psycopg.connect(STAGING_DSN, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute("ALTER TABLE acq_staging_held RENAME TO acq_staging")

    # Re-send the failed segment under the same id; no duplicates allowed.
    retry = router.retry_missing_on_staging(failed.segment_id)
    assert retry.staging is not None and retry.staging.ok
    again = router.retry_missing_on_staging(segment.segment_id)
    assert again.note == "already present on staging"

    with psycopg.connect(STAGING_DSN) as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*), count(DISTINCT business_seq) FROM acq_staging")
        total, distinct = cur.fetchone()
        assert total == distinct
    assert router.ledger().has_ack(segment.segment_id, Target.STAGING)
