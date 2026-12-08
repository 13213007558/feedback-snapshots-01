"""On-demand failure and hot-fallback driver for the real databases.

Containerized counterpart of the in-memory failover scenario. Staging writes
are blocked by revoking the table INSERT privilege (connection-independent,
and a COPY FROM fails immediately), the router hot-cuts to legacy-only while
traffic continues, then the privilege is restored and every missing segment is
back-filled under its stable segment id.
"""

from __future__ import annotations

import os

import psycopg

from .ledger import SegmentLedger
from .model import Target
from .real_backend import build_real_endpoints, fetch_sequences
from .router import DualWriteRouter, RouterConfig
from .traffic import TrafficGenerator


def _set_staging_inserts(dsn: str, *, allowed: bool) -> None:
    verb = "GRANT" if allowed else "REVOKE"
    with psycopg.connect(dsn, autocommit=True) as conn, conn.cursor() as cur:
        cur.execute(f"{verb} INSERT ON acq_staging FROM postgres")


def main() -> int:
    legacy_dsn = os.environ["DUALWRITE_LEGACY_DSN"]
    staging_dsn = os.environ["DUALWRITE_STAGING_DSN"]
    legacy_ep, staging_ep = build_real_endpoints(legacy_dsn, staging_dsn)
    router = DualWriteRouter(
        legacy_ep, staging_ep, SegmentLedger(256), RouterConfig()
    )
    gen = TrafficGenerator(batch_size=4, start_seq=5_000_000)

    router.route(gen.segment())
    print("healthy segment dual-written", flush=True)

    _set_staging_inserts(staging_dsn, allowed=False)
    try:
        doomed = gen.segment()
        result = router.route(doomed)
        assert result.fell_back, "expected hot fallback to legacy"
        print("staging rejected; router mode =", router.mode.value, flush=True)
        for _ in range(5):
            routed = router.route(gen.segment())
            assert routed.stored_targets == [Target.LEGACY]
        print("traffic continued on legacy-only during outage", flush=True)
    finally:
        _set_staging_inserts(staging_dsn, allowed=True)

    router.mark_staging_recovered()
    ledger = router.ledger()
    missing = [
        sid for sid in ledger.snapshot()
        if not ledger.has_ack(sid, Target.STAGING)
    ]
    for sid in missing:
        outcome = router.retry_missing_on_staging(sid)
        if not outcome.staging or not outcome.staging.ok:
            raise SystemExit(f"back-fill failed for {sid}")
    print(f"back-filled {len(missing)} segments onto staging", flush=True)

    legacy_seqs = set(fetch_sequences(legacy_dsn, "acq_legacy"))
    staging_seqs = set(fetch_sequences(staging_dsn, "acq_staging"))
    chaos_seqs = {seq for seq in staging_seqs if seq >= 5_000_000}
    assert chaos_seqs <= legacy_seqs
    print("chaos run reconciled successfully", flush=True)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
