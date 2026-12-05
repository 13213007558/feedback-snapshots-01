import logging
import typing
from dataclasses import dataclass, replace


logger = logging.getLogger("databases.audit")


@dataclass(frozen=True)
class TransactionAudit:
    """An immutable snapshot of a transaction's observable identity and result.

    Only routing metadata is recorded here.  Query text, bound parameters and
    application values are intentionally absent, so the ledger is safe to share
    between test and production code paths.
    """

    sequence: int
    name: typing.Optional[str]
    credential: typing.Optional[str]
    database_url: str
    connection_id: int
    driver_connection_id: typing.Optional[int]
    raw_connection_id: typing.Optional[int]
    connection_kind: str
    transaction_id: int
    transaction_kind: str
    force_rollback: bool
    started_in_force_rollback: bool
    parent_transaction_id: typing.Optional[int] = None
    outcome: typing.Optional[str] = None
    final_outcome: typing.Optional[str] = None
    outer_rollback: bool = False
    outer_rollback_sequence: typing.Optional[int] = None
    finished_sequence: typing.Optional[int] = None

    @property
    def is_root(self) -> bool:
        return self.transaction_kind == "root"

    @property
    def used_test_connection(self) -> bool:
        return self.connection_kind == "force_rollback"

    @property
    def was_rolled_back_by_outer(self) -> bool:
        return self.outer_rollback

    def as_log_extra(self) -> typing.Dict[str, typing.Any]:
        return {
            "sequence": self.sequence,
            "transaction_name": self.name,
            "credential": self.credential,
            "database_url": self.database_url,
            "connection_id": self.connection_id,
            "driver_connection_id": self.driver_connection_id,
            "raw_connection_id": self.raw_connection_id,
            "connection_kind": self.connection_kind,
            "transaction_id": self.transaction_id,
            "transaction_kind": self.transaction_kind,
            "force_rollback": self.force_rollback,
            "started_in_force_rollback": self.started_in_force_rollback,
            "parent_transaction_id": self.parent_transaction_id,
            "outcome": self.outcome,
            "final_outcome": self.final_outcome,
            "outer_rollback": self.outer_rollback,
            "outer_rollback_sequence": self.outer_rollback_sequence,
            "finished_sequence": self.finished_sequence,
        }


class AuditLog:
    """An opt-in ledger of transaction metadata shared by one or more databases.

    Pass an ``AuditLog`` instance to several ``Database`` objects to get a
    single, globally ordered view of which credential and physical connection
    each transaction actually used.  A disabled log records and emits nothing.
    """

    def __init__(self, enabled: bool = True) -> None:
        self._enabled = enabled
        self._entries: typing.List[TransactionAudit] = []
        self._sequence = 0
        self._transaction_ids = 0

    def _next_sequence(self) -> int:
        sequence = self._sequence
        self._sequence += 1
        return sequence

    def _next_transaction_id(self) -> int:
        transaction_id = self._transaction_ids
        self._transaction_ids += 1
        return transaction_id

    def _emit(self, message: str, event: TransactionAudit) -> None:
        if not self._enabled:
            return
        logger.info(message, extra=event.as_log_extra())

    def _describe(self, event: TransactionAudit) -> str:
        return (
            f"name={event.name!r} credential={event.credential!r} "
            f"connection={event.connection_kind} "
            f"transaction={event.transaction_kind} "
            f"connection_id={event.connection_id} "
            f"transaction_id={event.transaction_id}"
        )

    def start(
        self,
        *,
        name: typing.Optional[str],
        credential: typing.Optional[str],
        database_url: str,
        connection_id: int,
        driver_connection_id: typing.Optional[int],
        raw_connection_id: typing.Optional[int],
        connection_kind: str,
        transaction_kind: str,
        force_rollback: bool,
        started_in_force_rollback: bool,
        parent_transaction_id: typing.Optional[int],
    ) -> TransactionAudit:
        event = TransactionAudit(
            sequence=self._next_sequence(),
            name=name,
            credential=credential,
            database_url=database_url,
            connection_id=connection_id,
            driver_connection_id=driver_connection_id,
            raw_connection_id=raw_connection_id,
            connection_kind=connection_kind,
            transaction_id=self._next_transaction_id(),
            transaction_kind=transaction_kind,
            force_rollback=force_rollback,
            started_in_force_rollback=started_in_force_rollback,
            parent_transaction_id=parent_transaction_id,
        )
        if self._enabled:
            self._entries.append(event)
            self._emit(f"Transaction started: {self._describe(event)}", event)
        return event

    def finish(
        self, event: TransactionAudit, *, outcome: str, final_outcome: str
    ) -> TransactionAudit:
        finished = replace(
            event,
            outcome=outcome,
            final_outcome=final_outcome,
            finished_sequence=self._next_sequence(),
        )
        self._replace(event, finished)
        if self._enabled:
            self._emit(
                f"Transaction {outcome} (final={final_outcome}): "
                f"{self._describe(finished)}",
                finished,
            )
        return finished

    def rollback_by_outer(self, root: TransactionAudit) -> None:
        """Finalize descendants whose commits the outer rollback undid."""
        if root.outcome != "rolled_back":
            return
        parents = {
            entry.transaction_id: entry.parent_transaction_id
            for entry in self._entries
        }
        for existing in list(self._entries):
            if (
                self._descends_from(existing, root.transaction_id, parents)
                and existing.final_outcome
                in ("committed", "committed_pending_outer_rollback")
            ):
                rolled_back = replace(
                    existing,
                    final_outcome="rolled_back",
                    outer_rollback=True,
                    outer_rollback_sequence=self._next_sequence(),
                )
                self._replace(existing, rolled_back)
                if self._enabled:
                    self._emit(
                        "Transaction committed then rolled back by outer "
                        f"force-rollback: {self._describe(rolled_back)}",
                        rolled_back,
                    )

    def _descends_from(
        self,
        entry: TransactionAudit,
        root_transaction_id: int,
        parents: typing.Dict[int, typing.Optional[int]],
    ) -> bool:
        parent_id = entry.parent_transaction_id
        seen = set()
        while parent_id is not None and parent_id not in seen:
            if parent_id == root_transaction_id:
                return True
            seen.add(parent_id)
            parent_id = parents.get(parent_id)
        return False

    def _replace(
        self, existing: TransactionAudit, updated: TransactionAudit
    ) -> None:
        for index, entry in enumerate(self._entries):
            if entry is existing:
                self._entries[index] = updated
                return

    @property
    def entries(self) -> typing.List[TransactionAudit]:
        return list(self._entries)

    def clear(self) -> None:
        self._entries.clear()
