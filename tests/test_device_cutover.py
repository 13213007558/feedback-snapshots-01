"""Integration tests for the per-field hash cutover protocol.

These run against two real Redis deployments.  Inside the batch laboratory
``LAB_OLD_HOST/PORT`` and ``LAB_NEW_HOST/PORT`` are provided; on a review
host set ``DEVICE_CUTOVER_OLD_URL`` / ``DEVICE_CUTOVER_NEW_URL`` (or spin up
two local redis-server processes).  Without endpoints the module skips.
"""

from __future__ import annotations

import os
import threading
import time

import pytest

from device_cutover.protocol import Change
from device_cutover.store import CutoverManager, Endpoint, wait_for_redis

pytestmark = pytest.mark.skipif(
    not (os.environ.get("LAB_OLD_HOST") or os.environ.get("DEVICE_CUTOVER_OLD_URL")),
    reason="two Redis endpoints not configured (LAB_OLD_HOST / DEVICE_CUTOVER_OLD_URL)",
)


def _manager(prefix: str) -> CutoverManager:
    if os.environ.get("LAB_OLD_HOST"):
        manager = CutoverManager.from_env(prefix, switch_settle_s=0.1)
    else:
        manager = CutoverManager(
            Endpoint.from_url("old", os.environ["DEVICE_CUTOVER_OLD_URL"]),
            Endpoint.from_url(
                "new",
                os.environ.get(
                    "DEVICE_CUTOVER_NEW_URL", os.environ["DEVICE_CUTOVER_OLD_URL"]
                ),
            ),
            prefix,
            switch_settle_s=0.1,
        )
    wait_for_redis(manager.eps.values(), timeout_s=20)
    for side in ("old", "new"):
        ep = manager.eps[side]
        ep.delete_keys(
            manager.keys.data,
            manager.keys.meta,
            manager.keys.control,
            manager.keys.fence,
        )
    manager.bootstrap("old")
    return manager


def test_versioned_write_and_field_deadline_roundtrip():
    manager = _manager("dc-test-roundtrip")
    try:
        change = Change.set_field("dev-1", b"payload", ttl_ms=5000)
        receipt = manager.submit(change)
        assert receipt.version == 1
        assert manager.wait_converged(["dev-1"], timeout_s=5)
        row = manager.reconciliation_table(["dev-1"])[0]
        assert row["old"]["exists"] and row["new"]["exists"]
        assert row["old"]["pxat_ms"] == change.pxat_ms == row["new"]["pxat_ms"]
        assert row["old"]["meta_version"] == 1 == row["new"]["meta_version"]
    finally:
        manager.close()


def test_expired_field_is_tombstoned_and_stale_copy_does_not_resurrect():
    manager = _manager("dc-test-ghost")
    try:
        change = Change.set_field("ghost", "v1", ttl_ms=300, change_id="ghost-v1")
        receipt = manager.submit(change)
        deadline = change.pxat_ms
        deadline_monotonic = (
            time.monotonic() + max(0, (deadline - int(time.time() * 1000)) / 1000) + 0.6
        )
        while time.monotonic() < deadline_monotonic:
            row = manager.eps["old"].field_row(manager.keys, "ghost")
            if not row["exists"]:
                break
            time.sleep(0.02)
        assert not manager.eps["old"].field_row(manager.keys, "ghost")["exists"]
        stale = Change(
            field="ghost",
            action="set",
            value="v1",
            pxat_ms=deadline,
            change_id="stale-copy",
        )
        code, _ = manager.eps["new"].apply_replica(manager.keys, stale, receipt.version)
        assert code in (1, 2)
        manager.reconcile_both()
        assert not manager.eps["old"].field_row(manager.keys, "ghost")["exists"]
        assert not manager.eps["new"].field_row(manager.keys, "ghost")["exists"]
        assert (
            manager.eps["old"].meta_versions(manager.keys)["ghost"] == receipt.version
        )
    finally:
        manager.close()


def test_cutover_and_rollback_keep_last_accepted_state():
    manager = _manager("dc-test-switch")
    try:
        manager.submit(Change.set_field("keep", "before", ttl_ms=600_000))
        switch = manager.cutover_to_new()
        assert manager.active == "new"
        assert not switch["second_drain"]["errors"]
        receipt = manager.submit(Change.set_field("keep", "on-new", ttl_ms=600_000))
        assert receipt.side == "new"
        assert manager.wait_converged(["keep"], timeout_s=5)

        rollback = manager.rollback_to_old()
        assert manager.active == "old"
        assert not rollback["second_drain"]["errors"]
        assert manager.wait_converged(["keep"], timeout_s=5)
        row = manager.reconciliation_table(["keep"])[0]
        assert row["old"]["value"] == "on-new" and row["new"]["value"] == "on-new"
        assert row["old"]["meta_version"] == row["new"]["meta_version"]
        manager.submit(Change.set_field("keep", "after-rollback", ttl_ms=600_000))
        assert manager.wait_converged(["keep"], timeout_s=5)
        row = manager.reconciliation_table(["keep"])[0]
        assert row["old"]["value"] == "after-rollback"
    finally:
        manager.close()


def test_concurrent_writers_zero_failures_and_versions_converge():
    manager = _manager("dc-test-concurrent")
    errors: list[BaseException] = []

    def worker(worker_id: int) -> None:
        try:
            for i in range(60):
                field = f"c{worker_id}-f{i % 12}"
                if i % 4 == 0:
                    change = Change.delete(field)
                elif i % 4 == 1:
                    change = Change.extend(field, ttl_ms=10_000)
                else:
                    change = Change.set_field(field, f"w{worker_id}-{i}", ttl_ms=30_000)
                manager.submit(change)
        except BaseException as exc:  # pragma: no cover - propagated via list
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not errors, errors
    manager.reconcile_both()
    old_meta = manager.eps["old"].meta_versions(manager.keys)
    new_meta = manager.eps["new"].meta_versions(manager.keys)
    for field, version in old_meta.items():
        assert new_meta.get(field) == version
    assert manager.stats.failures == 0
    assert manager.stats.percentile(sorted(manager.stats.samples_ms), 0.99) < 40
    manager.close()
