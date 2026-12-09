"""Authority-level reconciliation and orphan sweep.

A confirmed batch must be complete on every authoritative exit; a batch that a
deferred constraint rejected or a transaction rolled back must be invisible.
These helpers turn those two invariants into runnable checks.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from .store import InventoryStore

logger = logging.getLogger("inventory.reconcile")


@dataclass
class ReconcileReport:
    authority: str
    orphan_batches: list[dict[str, Any]]
    orphan_rows_deleted: int
    incomplete_committed: list[dict[str, Any]]

    @property
    def healthy(self) -> bool:
        # Orphans are removed by the sweep itself, so they are evidence of a
        # repaired problem, not an open one.  A committed batch that is still
        # incomplete cannot be repaired automatically and keeps us unhealthy.
        return not self.incomplete_committed


def find_orphans(store: InventoryStore) -> list[dict[str, Any]]:
    """Child rows with no parent registration on this authority."""
    return store.find_orphans()


def sweep(store: InventoryStore) -> ReconcileReport:
    """Delete provisional leftovers and report any broken committed batch.

    Deleting an orphan is always safe: without a committed parent the batch
    was never confirmed, so the child rows are not part of any authoritative
    view.  Incomplete *committed* batches are never deleted automatically;
    they signal lost data and are returned for operator-driven replay.
    """
    orphans_before = store.find_orphans()
    deleted = store.delete_orphans() if orphans_before else 0
    incomplete = store.find_incomplete_committed()
    if orphans_before:
        logger.warning(
            "authority %s: removed %s orphan rows across %s batch(es)",
            store.authority,
            deleted,
            len(orphans_before),
        )
    if incomplete:
        logger.error(
            "authority %s: %s committed batch(es) incomplete: %s",
            store.authority,
            len(incomplete),
            incomplete,
        )
    return ReconcileReport(
        authority=store.authority,
        orphan_batches=orphans_before,
        orphan_rows_deleted=deleted,
        incomplete_committed=incomplete,
    )


def reconcile_authority(store: InventoryStore) -> ReconcileReport:
    """Run a full sweep; alias kept for the package-level API."""
    return sweep(store)
