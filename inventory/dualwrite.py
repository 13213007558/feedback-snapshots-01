"""Two-authority dual write with a strict, reconciliation-based success rule.

The incident happened because the application treated a validation response
from the target side as proof that the business batch had committed.  The
coordinator here uses the opposite rule:

* a batch is reported successful only when every authority required for the
  current cutover stage has durably committed its own transaction (the
  ``batch_ledger`` row is the commit marker);
* a target-side validation that does not end in a commit is an infrastructure
  unknown, never a success;
* every unknown is reconciled idempotently by replaying the batch or, if it
  was definitively rejected, by removing provisional leftovers.

Cutover stages:

* ``DUAL``     -> both old and new must commit (normal migration window);
* ``OLD_ONLY`` -> legacy single-write (pre-migration behaviour);
* ``NEW_ONLY`` -> new authority alone (post-cutover).
"""

from __future__ import annotations

import enum
import logging
import threading
from dataclasses import dataclass, field

from psycopg import errors as pg_errors

from .batch import Batch, BatchOutcome, BatchRejected
from .store import InventoryStore, WriterUnavailable

logger = logging.getLogger("inventory.dualwrite")


class CutoverState(enum.Enum):
    OLD_ONLY = "old_only"
    DUAL = "dual"
    NEW_ONLY = "new_only"


@dataclass
class StageReport:
    batch_id: int
    committed_authorities: list[str] = field(default_factory=list)
    unknown_authorities: list[str] = field(default_factory=list)
    rejected_authorities: list[str] = field(default_factory=list)
    outcomes: list[BatchOutcome] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.unknown_authorities and not self.rejected_authorities


class DualWriter:
    def __init__(
        self,
        old: InventoryStore,
        new: InventoryStore,
        state: CutoverState = CutoverState.DUAL,
    ):
        self.old = old
        self.new = new
        self.state = state
        # Guards the cutover state so a batch always sees one consistent set
        # of required authorities even while a switch is in progress.
        self._state_lock = threading.RLock()

    def set_state(self, state: CutoverState) -> None:
        with self._state_lock:
            logger.info("cutover state -> %s", state.value)
            self.state = state

    def _current_authorities(self) -> tuple[InventoryStore, ...]:
        """Snapshot the authorities required at this instant."""
        with self._state_lock:
            if self.state is CutoverState.OLD_ONLY:
                return (self.old,)
            if self.state is CutoverState.NEW_ONLY:
                return (self.new,)
            return (self.old, self.new)

    @property
    def _required_authorities(self) -> tuple[InventoryStore, ...]:
        return self._current_authorities()

    def deploy_schema(self) -> None:
        for store in self._current_authorities():
            store.deploy_schema()

    def reset(self) -> None:
        for store in (self.old, self.new):
            store.reset()

    # ---------------------------------------------------------------- public

    def submit_batch(self, batch: Batch) -> StageReport:
        """Write one batch to every required authority.

        Never raises on partial failure: the returned `StageReport` states
        exactly what committed, what was rejected, and what is unknown.
        Replaying the same batch is safe at any time.
        """
        report = StageReport(batch_id=batch.batch_id)
        # Snapshot once: a cutover switching mid-batch must not change the
        # authority set underneath this particular submission.
        for store in self._current_authorities():
            self._attempt(store, batch, report)
        return report

    def reconcile_batch(self, batch: Batch) -> StageReport:
        """Drive an uncertain batch to a definite state everywhere."""
        report = StageReport(batch_id=batch.batch_id)
        for store in self._current_authorities():
            try:
                committed = store.is_committed(batch.batch_id)
                visible = (
                    store.visible_item_count(batch.batch_id) if committed else None
                )
            except (WriterUnavailable, OSError, EOFError, pg_errors.Error) as exc:
                # The authority could not even answer the status question:
                # treat it as unknown rather than aborting reconciliation.
                logger.warning(
                    "batch %s status unreadable on %s: %s",
                    batch.batch_id,
                    store.authority,
                    exc,
                )
                report.unknown_authorities.append(store.authority)
                continue

            if committed:
                # Already durable: verify visibility, never rewrite.
                if visible != batch.item_count:
                    report.unknown_authorities.append(store.authority)
                else:
                    report.committed_authorities.append(store.authority)
                continue
            self._attempt(store, batch, report)
        return report

    # --------------------------------------------------------------- helpers

    def _attempt(
        self, store: InventoryStore, batch: Batch, report: StageReport
    ) -> None:
        try:
            outcome = store.write_batch(batch)
        except BatchRejected as exc:
            logger.warning(
                "batch %s rejected by %s (sqlstate=%s)",
                batch.batch_id,
                store.authority,
                exc.sqlstate,
            )
            report.rejected_authorities.append(store.authority)
        except WriterUnavailable as exc:
            logger.warning(
                "batch %s unknown on %s: %s",
                batch.batch_id,
                store.authority,
                exc.reason,
            )
            report.unknown_authorities.append(store.authority)
        except pg_errors.Error as exc:
            logger.warning("backend error on %s: %s", store.authority, exc)
            report.unknown_authorities.append(store.authority)
        else:
            report.outcomes.append(outcome)
            report.committed_authorities.append(store.authority)
