"""Thread-safe acceptance and delivery ledgers plus reconciliation.

The acceptance ledger is written when a request is accepted and its routing
snapshot is fixed.  The delivery ledger is updated by each destination sink
when a record has actually been written by the Loguru writer thread.  Queries
and reconciliation read these in-memory structures only, so a slow or blocked
output can never stall a query.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .rules import DESTINATION_ORDER, RuleSnapshot


@dataclass(frozen=True)
class AcceptanceRecord:
    request_id: str
    global_seq: int
    group: str
    group_seq: int
    rule_version: int
    planned: Tuple[str, ...]
    accepted_wall: float
    accepted_mono: float
    pid: int


@dataclass(frozen=True)
class DeliveryEntry:
    destination: str
    request_id: str
    global_seq: int
    group: str
    group_seq: int
    rule_version: int
    delivered_wall: float
    writer_thread_id: int
    write_ordinal: int
    raw: str


@dataclass
class DestinationReport:
    destination: str
    expected: int = 0
    delivered: int = 0
    missing: List[str] = field(default_factory=list)
    extra: List[str] = field(default_factory=list)
    duplicates: List[str] = field(default_factory=list)
    cross_group: List[str] = field(default_factory=list)
    rule_mismatch: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (
            self.missing
            or self.extra
            or self.duplicates
            or self.cross_group
            or self.rule_mismatch
        )

    def to_dict(self) -> dict:
        return {
            "destination": self.destination,
            "expected": self.expected,
            "delivered": self.delivered,
            "missing": list(self.missing),
            "extra": list(self.extra),
            "duplicates": list(self.duplicates),
            "cross_group": list(self.cross_group),
            "rule_mismatch": list(self.rule_mismatch),
            "ok": self.ok,
        }


@dataclass
class ReconciliationReport:
    accepted_total: int
    pid: int
    destinations: Dict[str, DestinationReport]
    group_sequences: Dict[str, Dict[str, object]]
    ok: bool
    generated_wall: float

    def to_dict(self) -> dict:
        return {
            "accepted_total": self.accepted_total,
            "pid": self.pid,
            "ok": self.ok,
            "generated_wall": self.generated_wall,
            "destinations": {
                name: report.to_dict() for name, report in self.destinations.items()
            },
            "group_sequences": self.group_sequences,
        }


@dataclass
class QueryResult:
    destination: Optional[str]
    group: Optional[str]
    request_id: Optional[str]
    count: int
    entries: List[DeliveryEntry]

    def to_dicts(self) -> List[dict]:
        return [
            {
                "destination": e.destination,
                "request_id": e.request_id,
                "global_seq": e.global_seq,
                "group": e.group,
                "group_seq": e.group_seq,
                "rule_version": e.rule_version,
                "delivered_wall": e.delivered_wall,
                "writer_thread_id": e.writer_thread_id,
            }
            for e in self.entries
        ]


class AcceptanceLedger:
    """Allocates contiguous numbers and stores the frozen routing plan."""

    def __init__(self, *, pid: Optional[int] = None):
        self._lock = threading.RLock()
        self._global_seq = 0
        self._group_seq: Dict[str, int] = {}
        self._accepted: Dict[str, AcceptanceRecord] = {}
        self._pid = pid if pid is not None else __import__("os").getpid()

    def register(
        self,
        group: str,
        snapshot: RuleSnapshot,
        *,
        request_id: Optional[str] = None,
    ) -> AcceptanceRecord:
        with self._lock:
            self._global_seq += 1
            global_seq = self._global_seq
            group_seq = self._group_seq.get(group, 0) + 1
            self._group_seq[group] = group_seq
            if request_id is None:
                request_id = "REQ-%06d" % global_seq
            if request_id in self._accepted:
                raise ValueError("duplicate request_id: %r" % request_id)
            record = AcceptanceRecord(
                request_id=request_id,
                global_seq=global_seq,
                group=group,
                group_seq=group_seq,
                rule_version=snapshot.version,
                planned=snapshot.plan_for(group),
                accepted_wall=time.time(),
                accepted_mono=time.monotonic(),
                pid=self._pid,
            )
            self._accepted[request_id] = record
            return record

    def get(self, request_id: str) -> Optional[AcceptanceRecord]:
        with self._lock:
            return self._accepted.get(request_id)

    def accepted(self) -> List[AcceptanceRecord]:
        with self._lock:
            return list(self._accepted.values())

    def group_sequence(self, group: str) -> int:
        with self._lock:
            return self._group_seq.get(group, 0)

    @property
    def total(self) -> int:
        with self._lock:
            return len(self._accepted)


class DeliveryLedger:
    """Records every actual sink write and supports fast queries."""

    def __init__(self):
        self._lock = threading.RLock()
        # key (destination, request_id) -> all deliveries (normally exactly one)
        self._by_key: Dict[Tuple[str, str], List[DeliveryEntry]] = {}
        self._order: List[DeliveryEntry] = []
        self._by_dest_group: Dict[Tuple[str, str], List[DeliveryEntry]] = {}

    def record(self, entry: DeliveryEntry) -> None:
        with self._lock:
            key = (entry.destination, entry.request_id)
            self._by_key.setdefault(key, []).append(entry)
            self._order.append(entry)
            bucket = self._by_dest_group.setdefault(
                (entry.destination, entry.group), []
            )
            bucket.append(entry)

    def query(
        self,
        *,
        destination: Optional[str] = None,
        group: Optional[str] = None,
        request_id: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> QueryResult:
        with self._lock:
            if request_id is not None and destination is not None:
                entries = list(self._by_key.get((destination, request_id), []))
            elif request_id is not None:
                entries = [
                    e
                    for key, deliveries in self._by_key.items()
                    if key[1] == request_id
                    for e in deliveries
                ]
            elif destination is not None and group is not None:
                entries = list(self._by_dest_group.get((destination, group), []))
            elif destination is not None:
                entries = [e for e in self._order if e.destination == destination]
            elif group is not None:
                entries = [e for e in self._order if e.group == group]
            else:
                entries = list(self._order)
            if limit is not None:
                entries = entries[-limit:]
            return QueryResult(destination, group, request_id, len(entries), entries)

    def numbers(self, destination: str, group: Optional[str] = None) -> List[Tuple[int, str]]:
        """Return sorted ``(group_seq, request_id)`` pairs for a destination."""
        result = self.query(destination=destination, group=group)
        return sorted((e.group_seq, e.request_id) for e in result.entries)

    def deliveries_for(self, destination: str, request_id: str) -> List[DeliveryEntry]:
        with self._lock:
            return list(self._by_key.get((destination, request_id), []))

    def all_entries(self) -> List[DeliveryEntry]:
        with self._lock:
            return list(self._order)

    def reconcile(
        self, accepted: Sequence[AcceptanceRecord], *, pid: int
    ) -> ReconciliationReport:
        reports = {
            name: DestinationReport(destination=name) for name in DESTINATION_ORDER
        }

        # Expected copies derived from the acceptance-time snapshots.
        expected: Dict[Tuple[str, str], AcceptanceRecord] = {}
        expected_by_dest_group: Dict[Tuple[str, str], List[int]] = {}
        accepted_group_seqs: Dict[str, List[int]] = {}
        for record in accepted:
            accepted_group_seqs.setdefault(record.group, []).append(record.group_seq)
            for destination in record.planned:
                reports[destination].expected += 1
                expected[(destination, record.request_id)] = record
                expected_by_dest_group.setdefault(
                    (destination, record.group), []
                ).append(record.group_seq)

        with self._lock:
            keys = set(self._by_key.keys())
            # Missing copies: planned at acceptance but never written.
            for key, record in expected.items():
                destination, request_id = key
                deliveries = self._by_key.get(key, [])
                if not deliveries:
                    reports[destination].missing.append(request_id)
                    continue
                if len(deliveries) > 1:
                    reports[destination].duplicates.append(request_id)
                for entry in deliveries:
                    # Every delivered line must carry the same frozen rule
                    # version and group decision as the acceptance snapshot.
                    if entry.rule_version != record.rule_version:
                        reports[destination].rule_mismatch.append(request_id)
                    if entry.group != record.group:
                        reports[destination].cross_group.append(request_id)
                    if destination == DESTINATION_ORDER[2] and "temp" not in record.planned:
                        # A temp copy can only exist for a request whose
                        # acceptance plan included the temp destination.
                        reports[destination].extra.append(request_id)

            # Extra / unplanned copies and duplicates at key level.
            for key, deliveries in self._by_key.items():
                destination, request_id = key
                report = reports.setdefault(destination, DestinationReport(destination))
                report.delivered += len(deliveries)
                if key not in expected:
                    report.extra.append(request_id)
                if len(deliveries) > 1 and request_id not in report.duplicates:
                    report.duplicates.append(request_id)

        # Sequence continuity per group on every destination.
        group_sequences: Dict[str, Dict[str, object]] = {}
        for group, seqs in accepted_group_seqs.items():
            ordered = sorted(seqs)
            group_sequences[group] = {
                "accepted": ordered,
                "contiguous": ordered == list(range(1, len(ordered) + 1)),
            }
            for destination in DESTINATION_ORDER:
                delivered_seqs = sorted(
                    e.group_seq
                    for e in self.query(destination=destination, group=group).entries
                )
                wanted = sorted(expected_by_dest_group.get((destination, group), []))
                group_sequences[group].setdefault(destination, {})[  # type: ignore[index]
                    "delivered"
                ] = delivered_seqs
                group_sequences[group][destination]["complete"] = (  # type: ignore[index]
                    delivered_seqs == wanted
                )

        ok = all(report.ok for report in reports.values()) and all(
            info.get("contiguous") for info in group_sequences.values()
        )
        return ReconciliationReport(
            accepted_total=len(accepted),
            pid=pid,
            destinations=reports,
            group_sequences=group_sequences,
            ok=ok,
            generated_wall=time.time(),
        )
