# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Verified zone-transfer mirror with reviewable commit receipts.

This module is an optional layer on top of :mod:`dns.xfr`.  It does not
replace the original transfer entry point: callers can still drive
:class:`dns.xfr.Inbound` directly.  What it adds is a *commit credential*
(:class:`CommitReceipt`) that keeps three events that the transfer state
machine exposes separate:

1. the zone serials *seen* in the transfer messages
   (``seen_serials`` / ``observed_sequence``);
2. the end of the transfer stream and the answer shape
   (``answer_kind``: a real IXFR diff, a plain AXFR, or an AXFR-style
   full answer to an IXFR request);
3. the zone transaction *commit* and the authoritative result a fresh
   reader sees after the transfer (``committed`` / ``published_serial``
   / ``zone_after``).

A serial carried by an early message (for example the new SOA at the
head of a multi-segment IXFR) is only a *seen* serial.  It is not the
published version until the whole transfer has been processed and the
writer transaction has committed.  If the stream is interrupted before
the final segment, the transaction is rolled back by
:class:`dns.xfr.Inbound`'s context handling and existing readers keep
seeing the previously committed zone.

The :class:`RecordingTransactionManager` /
:class:`RecordingTransaction` pair is a transaction double that records
every commit action (rdataset puts/deletes, commit and rollback) while
delegating the real work to the transaction of the local
:class:`dns.zone.Zone`.  The receipt therefore carries transaction-side
evidence, while :func:`zone_evidence` independently re-reads the
committed zone through a fresh reader and fingerprints it.

Typical use with a live transfer generator::

    import dns.query
    import dns.zone
    import dns.zonemirror

    zone = dns.zone.Zone("example.")
    query, serial = dns.xfr.make_query(zone, serial=0)
    messages = dns.query.xfr("10.0.0.1", "example.",
                             rdtype=query.question[0].rdtype, serial=serial)
    receipt = dns.zonemirror.mirror_transfer(zone, messages,
                                              rdtype=query.question[0].rdtype,
                                              serial=serial)
    with open("commit-receipt.json", "w", encoding="utf-8") as f:
        f.write(receipt.to_json())
    assert receipt.verify()

The same entry point accepts an iterable of already decoded
:class:`dns.message.Message` objects, which is what the offline
demonstration and tests use.
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import hmac
import json
import uuid
from collections.abc import Callable, Iterable, Iterator
from typing import Any, cast

import dns.exception
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.SOA
import dns.transaction
import dns.xfr

RECEIPT_FORMAT = "dnspython.zone-mirror.commit-receipt/v1"

#: The transfer reached its final SOA and the writer transaction committed.
OUTCOME_COMMITTED = "committed"
#: The transfer completed but changed nothing (IXFR already at the serial).
OUTCOME_NO_CHANGE = "no_change"
#: The message stream/transport stopped before the transfer completed.
OUTCOME_INTERRUPTED = "interrupted"
#: The transfer failed with a DNS/protocol error and was rolled back.
OUTCOME_FAILED = "failed"

#: The answer was a genuine incremental (IXFR diff) transfer.
ANSWER_IXFR = "ixfr"
#: The answer was a full AXFR transfer requested as AXFR.
ANSWER_AXFR = "axfr"
#: An IXFR request was answered with AXFR-style full zone data.
ANSWER_AXFR_FALLBACK = "axfr_fallback"


class ZoneMirrorError(dns.exception.DNSException):
    """Base class for zone-mirror receipt errors."""


class TransferInterrupted(ZoneMirrorError):
    """The transfer message feed or transport stopped before completion.

    Demonstration feeds raise this to simulate a connection drop or a
    deliberate fault injected before the final incremental segment.
    """


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(payload: Any) -> bytes:
    """Return the canonical JSON encoding used for receipt digests."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def utc_now_iso() -> str:
    """Return a timezone-aware UTC timestamp in ISO-8601 form."""
    return datetime.datetime.now(datetime.UTC).isoformat()


def _soa_serial(rrset: Any) -> int | None:
    if rrset is None or rrset.rdtype != dns.rdatatype.SOA or len(rrset) == 0:
        return None
    soa = cast(dns.rdtypes.ANY.SOA.SOA, rrset[0])
    return int(soa.serial)


def _is_origin_name(name: dns.name.Name, origin: dns.name.Name | None) -> bool:
    if origin is None:
        return True
    if name == origin:
        return True
    try:
        return name.derelativize(origin) == origin
    except dns.exception.DNSException:
        return False


def scan_message_serials(
    message: dns.message.Message, origin: dns.name.Name | str | None
) -> list[int]:
    """Return the origin SOA serials carried by *message* in answer order.

    Only SOA RRsets at the zone origin are considered; their order is the
    wire/presentation order the inbound state machine observes.
    """
    if isinstance(origin, str):
        origin_name: dns.name.Name | None = dns.name.from_text(origin)
    else:
        origin_name = origin
    serials: list[int] = []
    for rrset in message.answer:
        if rrset.rdtype != dns.rdatatype.SOA:
            continue
        if not _is_origin_name(rrset.name, origin_name):
            continue
        serial = _soa_serial(rrset)
        if serial is not None:
            serials.append(serial)
    return serials


@dataclasses.dataclass(frozen=True)
class IxfrSegment:
    """One incremental segment: changes from *base_serial* to *target_serial*."""

    base_serial: int
    target_serial: int

    def to_dict(self) -> dict[str, int]:
        return {"base_serial": self.base_serial, "target_serial": self.target_serial}


def parse_ixfr_serial_sequence(
    serials: Iterable[int],
    requested_serial: int | None = None,
) -> dict[str, Any]:
    """Interpret the ordered origin SOA serials of an IXFR answer.

    A well-formed multi-segment IXFR answers with::

        SOA newest                         (opening copy)
        SOA base_1 ; deletions
        SOA target_1 (= base_2) ; additions
        SOA base_2 ; deletions
        SOA target_2 (= base_3) ; additions
        ...
        SOA newest                         (closing copy)

    so the serial sequence has the shape
    ``[newest, base_1, target_1, ..., base_k, target_k, newest]``.

    :returns: A dictionary with ``structure`` (one of ``"empty"``,
        ``"up_to_date"``, ``"ixfr_diff"``, ``"full_answer"`` or
        ``"partial"``), ``newest_serial``, ``segments`` (a list of
        ``{"base_serial": int, "target_serial": int}`` dictionaries),
        ``complete`` and ``expected_base_serial``.
    """
    values = list(serials)
    result: dict[str, Any] = {
        "structure": "empty",
        "newest_serial": values[0] if values else None,
        "segments": [],
        "complete": False,
        "expected_base_serial": requested_serial,
    }
    if not values:
        return result
    newest = values[0]
    result["newest_serial"] = newest

    if len(values) == 1:
        if requested_serial is not None and values[0] == requested_serial:
            result["structure"] = "up_to_date"
            result["complete"] = True
        else:
            result["structure"] = "partial"
        return result

    if values[-1] != newest:
        # The closing SOA (equal to the opening newest SOA) has not been
        # seen yet: the transfer was interrupted or the stream is incomplete.
        result["structure"] = "partial"
        result["segments"] = _pair_segments(values[1:])
        return result

    inner = values[1:-1]
    if len(inner) % 2 != 0:
        result["structure"] = "partial"
        result["segments"] = _pair_segments(inner)
        return result

    pairs = _pair_segments(inner)
    if not pairs:
        # Opening and closing SOA only: an AXFR-style full answer.
        result["structure"] = "full_answer"
        result["complete"] = True
        return result

    chain_ok = True
    for index, segment in enumerate(pairs):
        if index > 0 and segment["base_serial"] != pairs[index - 1]["target_serial"]:
            chain_ok = False
        if index == 0 and requested_serial is not None:
            if segment["base_serial"] != requested_serial:
                chain_ok = False
    if pairs[-1]["target_serial"] != newest:
        chain_ok = False
    result["segments"] = pairs
    if chain_ok:
        result["structure"] = "ixfr_diff"
        result["complete"] = True
    else:
        result["structure"] = "partial"
    return result


def _pair_segments(values: list[int]) -> list[dict[str, int]]:
    return [
        {"base_serial": values[index], "target_serial": values[index + 1]}
        for index in range(0, len(values) - 1, 2)
    ]


def zone_evidence(
    manager: dns.transaction.TransactionManager,
) -> dict[str, Any]:
    """Re-read the manager's committed zone through a fresh reader.

    The returned dictionary is independent evidence of what the zone
    currently serves: the origin SOA serial, RRset/record counts, a
    SHA-256 fingerprint over canonical presentation lines, and the full
    record map (owner name -> RR type -> rdata presentation texts).
    """
    absolute_origin, _, _ = manager.origin_information()
    rdclass = manager.get_class()
    records: dict[str, dict[str, list[str]]] = {}
    canonical_lines: list[str] = []
    rrset_count = 0
    record_count = 0
    serial: int | None = None

    with manager.reader() as txn:
        for name, rdataset in txn.iterate_rdatasets():
            rrset_count += 1
            if absolute_origin is not None:
                absolute_name = name.derelativize(absolute_origin)
            else:
                absolute_name = name
            owner_text = absolute_name.to_text()
            rdtype_text = dns.rdatatype.to_text(rdataset.rdtype)
            type_bucket = records.setdefault(owner_text, {})
            rdata_texts = type_bucket.setdefault(rdtype_text, [])
            for rdata in rdataset:
                record_count += 1
                rdata_text = rdata.to_text()
                rdata_texts.append(rdata_text)
                canonical_lines.append(
                    f"{owner_text} {rdataset.ttl} IN {rdtype_text} {rdata_text}"
                )
        if absolute_origin is not None:
            soa_rdataset = txn.get(absolute_origin, dns.rdatatype.SOA)
            if soa_rdataset is not None and len(soa_rdataset) > 0:
                serial = _soa_serial(soa_rdataset)

    fingerprint = _sha256_hex("\n".join(sorted(canonical_lines)).encode("utf-8"))
    return {
        "origin": absolute_origin.to_text() if absolute_origin is not None else None,
        "rdclass": dns.rdataclass.to_text(rdclass),
        "serial": serial,
        "rrset_count": rrset_count,
        "record_count": record_count,
        "fingerprint_sha256": fingerprint,
        "records": records,
    }


class RecordingLog:
    """Ordered record of transaction actions performed by a mirror run."""

    def __init__(self) -> None:
        self.actions: list[dict[str, Any]] = []
        self._sequence = 0

    def record(self, operation: str, **fields: Any) -> dict[str, Any]:
        self._sequence += 1
        entry: dict[str, Any] = {"seq": self._sequence, "op": operation}
        entry.update(fields)
        self.actions.append(entry)
        return entry

    def has_commit(self) -> bool:
        return any(action["op"] == "commit" for action in self.actions)

    def terminal(self) -> str | None:
        terminals = [
            action["op"]
            for action in self.actions
            if action["op"] in ("commit", "rollback")
        ]
        return terminals[-1] if terminals else None


def _display_name(name: dns.name.Name, origin: dns.name.Name | None) -> str:
    if origin is not None and not name.is_absolute():
        try:
            return name.derelativize(origin).to_text()
        except dns.exception.DNSException:
            pass
    return name.to_text()


def _summarize_call(
    args: tuple[Any, ...], origin: dns.name.Name | None = None
) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "name": None,
        "rdtype": None,
        "rdata_count": None,
        "serial": None,
    }
    for arg in args:
        if isinstance(arg, dns.name.Name):
            summary["name"] = _display_name(arg, origin)
        elif isinstance(arg, str) and summary["name"] is None:
            summary["name"] = arg
        elif isinstance(arg, dns.rdatatype.RdataType):
            summary["rdtype"] = dns.rdatatype.to_text(arg)
        elif isinstance(arg, dns.rdataset.Rdataset | dns.rrset.RRset):
            summary["rdtype"] = dns.rdatatype.to_text(arg.rdtype)
            summary["rdata_count"] = len(arg)
            summary["serial"] = _soa_serial(arg)
            if summary["name"] is None and hasattr(arg, "name"):
                summary["name"] = _display_name(arg.name, origin)
    return summary


class RecordingTransaction(dns.transaction.Transaction):
    """A transaction double that records actions and delegates to the real txn.

    The double is a nominal :class:`dns.transaction.Transaction` so it can be
    handed to :class:`dns.xfr.Inbound`; every mutating call and the terminal
    commit/rollback are appended to the shared :class:`RecordingLog` before
    being forwarded to the genuine zone transaction.  This gives
    transaction-side evidence without changing transaction semantics.
    """

    def __init__(
        self,
        real: dns.transaction.Transaction,
        log: RecordingLog,
        txn_id: int,
        replacement: bool,
    ) -> None:
        super().__init__(real.manager, replacement=replacement)
        self._real = real
        self._log = log
        self.txn_id = txn_id
        self._origin = real.manager.origin_information()[0]

    def add(self, *args: Any) -> None:
        self._log.record(
            "add", txn_id=self.txn_id, **_summarize_call(args, self._origin)
        )
        self._real.add(*args)

    def replace(self, *args: Any) -> None:
        self._log.record(
            "replace", txn_id=self.txn_id, **_summarize_call(args, self._origin)
        )
        self._real.replace(*args)

    def delete_exact(self, *args: Any) -> None:
        self._log.record(
            "delete_exact",
            txn_id=self.txn_id,
            **_summarize_call(args, self._origin),
        )
        self._real.delete_exact(*args)

    def commit(self) -> None:
        self._log.record("commit", txn_id=self.txn_id, replacement=self.replacement)
        self._real.commit()

    def rollback(self) -> None:
        self._log.record("rollback", txn_id=self.txn_id, replacement=self.replacement)
        self._real.rollback()

    # Transparent read-only surface, so the double is usable outside Inbound.
    def get(
        self,
        name: dns.name.Name | str | None,
        rdtype: dns.rdatatype.RdataType | str,
        covers: dns.rdatatype.RdataType | str = dns.rdatatype.NONE,
    ) -> dns.rdataset.Rdataset | None:
        return self._real.get(name, rdtype, covers)

    def get_node(self, name: dns.name.Name) -> dns.node.Node | None:
        return self._real.get_node(name)

    def changed(self) -> bool:
        return self._real.changed()

    def name_exists(self, name: dns.name.Name | str) -> bool:
        return self._real.name_exists(name)

    def iterate_rdatasets(
        self,
    ) -> Iterator[tuple[dns.name.Name, dns.rdataset.Rdataset]]:
        return self._real.iterate_rdatasets()

    def iterate_names(self) -> Iterator[dns.name.Name]:
        return self._real.iterate_names()


class RecordingTransactionManager(dns.transaction.TransactionManager):
    """Transaction manager double wrapping a real zone transaction manager.

    Writer transactions are :class:`RecordingTransaction` doubles; reader
    transactions and origin/class information are delegated directly to the
    wrapped manager so re-reads observe only committed zone state.
    """

    def __init__(self, target: dns.transaction.TransactionManager) -> None:
        self.target = target
        self.log = RecordingLog()
        self._next_txn_id = 0

    def reader(self) -> dns.transaction.Transaction:
        return self.target.reader()

    def writer(self, replacement: bool = False) -> dns.transaction.Transaction:
        self._next_txn_id += 1
        txn_id = self._next_txn_id
        real = self.target.writer(replacement)
        self.log.record(
            "writer_open",
            txn_id=txn_id,
            replacement=replacement,
            manager=type(self.target).__name__,
        )
        return RecordingTransaction(real, self.log, txn_id, replacement)

    def origin_information(
        self,
    ) -> tuple[dns.name.Name | None, bool, dns.name.Name | None]:
        return self.target.origin_information()

    def get_class(self) -> dns.rdataclass.RdataClass:
        return self.target.get_class()


@dataclasses.dataclass
class CommitReceipt:
    """A reviewable commit credential for one zone transfer result.

    The receipt is JSON-serializable (:meth:`to_json`) and carries a
    SHA-256 ``evidence_digest`` over all other fields; :meth:`verify`
    recomputes it so a saved credential can be checked after the fact.
    """

    receipt_format: str
    receipt_id: str
    issued_at: str
    origin: str
    rdclass: str
    requested_rdtype: str
    requested_serial: int | None
    outcome: str
    answer_kind: str | None
    committed: bool
    updated: bool
    increment_applied: bool
    seen_serials: list[int]
    distinct_seen_serials: list[int]
    observed_sequence: dict[str, Any]
    segments: list[dict[str, int]]
    published_serial: int | None
    change_counts: dict[str, int]
    transaction_actions: list[dict[str, Any]]
    transaction_terminal: str | None
    error: dict[str, Any] | None
    zone_before: dict[str, Any]
    zone_after: dict[str, Any]
    evidence_digest: str

    def to_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], dataclasses.asdict(self))

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(
            self.to_dict(), ensure_ascii=False, indent=indent, sort_keys=False
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CommitReceipt:
        field_names = {field.name for field in dataclasses.fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in field_names}
        return cls(**kwargs)

    def digest_payload(self) -> dict[str, Any]:
        payload = self.to_dict()
        payload.pop("evidence_digest", None)
        return payload

    def compute_digest(self) -> str:
        return _sha256_hex(canonical_json(self.digest_payload()))

    def verify(self) -> bool:
        """Return ``True`` if the stored digest matches the receipt content."""
        return hmac.compare_digest(self.evidence_digest, self.compute_digest())

    def summary(self) -> str:
        """Return a compact one-line-ish human readable summary."""
        flags = []
        flags.append(f"outcome={self.outcome}")
        if self.answer_kind is not None:
            flags.append(f"answer={self.answer_kind}")
        flags.append(f"seen={self.seen_serials}")
        flags.append(f"published={self.published_serial}")
        flags.append(f"committed={self.committed}")
        flags.append(f"updated={self.updated}")
        flags.append(f"ixfr_applied={self.increment_applied}")
        flags.append(f"txn_terminal={self.transaction_terminal}")
        return " ".join(flags)


def _count_changes(actions: list[dict[str, Any]]) -> dict[str, int]:
    counts = {
        "add_rdatasets": 0,
        "replace_rdatasets": 0,
        "delete_exact_rdatasets": 0,
        "rdata_records_touched": 0,
        "writer_transactions": 0,
        "commits": 0,
        "rollbacks": 0,
    }
    for action in actions:
        op = action["op"]
        if op == "add":
            counts["add_rdatasets"] += 1
        elif op == "replace":
            counts["replace_rdatasets"] += 1
        elif op == "delete_exact":
            counts["delete_exact_rdatasets"] += 1
        elif op == "writer_open":
            counts["writer_transactions"] += 1
        elif op == "commit":
            counts["commits"] += 1
        elif op == "rollback":
            counts["rollbacks"] += 1
        rdata_count = action.get("rdata_count")
        if op in ("add", "replace", "delete_exact") and isinstance(rdata_count, int):
            counts["rdata_records_touched"] += rdata_count
    return counts


def run_transfer(
    recording_manager: RecordingTransactionManager,
    messages: Iterable[dns.message.Message],
    *,
    rdtype: dns.rdatatype.RdataType = dns.rdatatype.IXFR,
    serial: int | None = None,
    receipt_id: str | None = None,
    issued_at: str | None = None,
    transaction_setup: Callable[[dns.transaction.Transaction], None] | None = None,
) -> CommitReceipt:
    """Run a transfer through the original :class:`dns.xfr.Inbound` and build
    a :class:`CommitReceipt`.

    *recording_manager* must be a
    :class:`RecordingTransactionManager` wrapping the local zone's
    transaction manager (typically the :class:`dns.zone.Zone` itself).

    *messages* is the ordered iterable of transfer messages (for example the
    generator returned by :func:`dns.query.xfr`, or pre-parsed messages in
    an offline scenario).  A feed may raise
    :class:`TransferInterrupted` (or any :class:`OSError`) to simulate a
    broken transport; the resulting receipt records the interruption and
    the serials seen so far while the inbound context rolls the pending
    transaction back.

    The function never raises for transfer/protocol failures; those are
    captured in the receipt's ``error`` field with ``outcome`` set to
    ``"interrupted"`` or ``"failed"``.  Programming errors are not caught.
    """
    origin = recording_manager.origin_information()[0]
    zone_before = zone_evidence(recording_manager)
    requested_rdtype = dns.rdatatype.to_text(rdtype)

    seen_serials: list[int] = []
    error_info: dict[str, Any] | None = None
    outcome: str = OUTCOME_FAILED
    answer_kind: str | None = None

    inbound = dns.xfr.Inbound(
        recording_manager,
        rdtype=rdtype,
        serial=serial,
        transaction_setup=transaction_setup,
    )
    try:
        with inbound:
            for message in messages:
                seen_serials.extend(scan_message_serials(message, inbound.origin))
                done = inbound.process_message(message)
                if done:
                    break
        if inbound.done:
            if recording_manager.log.has_commit():
                outcome = OUTCOME_COMMITTED
            else:
                # The IXFR "already at this serial" short circuit finishes
                # without a commit; the context manager rolls the empty writer
                # transaction back.
                outcome = OUTCOME_NO_CHANGE
        else:
            outcome = OUTCOME_INTERRUPTED
            error_info = {
                "type": "TransferIncomplete",
                "message": "message stream ended before the transfer completed",
                "transport": True,
            }
    except TransferInterrupted as exc:
        outcome = OUTCOME_INTERRUPTED
        error_info = {
            "type": type(exc).__name__,
            "message": str(exc),
            "transport": True,
        }
    except OSError as exc:
        outcome = OUTCOME_INTERRUPTED
        error_info = {
            "type": type(exc).__name__,
            "message": str(exc),
            "transport": True,
        }
    except dns.exception.DNSException as exc:
        outcome = OUTCOME_FAILED
        error_info = {
            "type": type(exc).__name__,
            "message": str(exc),
        }

    if rdtype == dns.rdatatype.AXFR:
        answer_kind = ANSWER_AXFR
    elif inbound.incremental:
        answer_kind = ANSWER_IXFR
    else:
        # Inbound flipped itself to full-transfer mode after seeing a
        # non-SOA RRset where another IXFR SOA was expected.
        answer_kind = ANSWER_AXFR_FALLBACK

    zone_after = zone_evidence(recording_manager)
    observed_sequence = parse_ixfr_serial_sequence(seen_serials, serial)
    committed = outcome == OUTCOME_COMMITTED
    updated = zone_before["fingerprint_sha256"] != zone_after["fingerprint_sha256"]
    increment_applied = committed and answer_kind == ANSWER_IXFR
    segments = observed_sequence["segments"] if increment_applied else []
    distinct_seen = list(dict.fromkeys(seen_serials))

    receipt = CommitReceipt(
        receipt_format=RECEIPT_FORMAT,
        receipt_id=receipt_id or uuid.uuid4().hex,
        issued_at=issued_at or utc_now_iso(),
        origin=zone_after["origin"] or (origin.to_text() if origin is not None else ""),
        rdclass=zone_after["rdclass"],
        requested_rdtype=requested_rdtype,
        requested_serial=serial,
        outcome=outcome,
        answer_kind=answer_kind,
        committed=committed,
        updated=updated,
        increment_applied=increment_applied,
        seen_serials=seen_serials,
        distinct_seen_serials=distinct_seen,
        observed_sequence=observed_sequence,
        segments=segments,
        published_serial=zone_after["serial"],
        change_counts=_count_changes(recording_manager.log.actions),
        transaction_actions=list(recording_manager.log.actions),
        transaction_terminal=recording_manager.log.terminal(),
        error=error_info,
        zone_before=zone_before,
        zone_after=zone_after,
        evidence_digest="",
    )
    receipt.evidence_digest = receipt.compute_digest()
    return receipt


def mirror_transfer(
    manager: dns.transaction.TransactionManager,
    messages: Iterable[dns.message.Message],
    *,
    rdtype: dns.rdatatype.RdataType = dns.rdatatype.IXFR,
    serial: int | None = None,
    receipt_id: str | None = None,
    issued_at: str | None = None,
    transaction_setup: Callable[[dns.transaction.Transaction], None] | None = None,
) -> CommitReceipt:
    """Wrap *manager* with a recording transaction double and run a transfer.

    This is the one-call convenience entry point for callers that only need
    the :class:`CommitReceipt`.  Scenarios that want to inspect the
    recorded transaction actions directly can construct
    :class:`RecordingTransactionManager` themselves and call
    :func:`run_transfer`.
    """
    recording_manager = RecordingTransactionManager(manager)
    return run_transfer(
        recording_manager,
        messages,
        rdtype=rdtype,
        serial=serial,
        receipt_id=receipt_id,
        issued_at=issued_at,
        transaction_setup=transaction_setup,
    )


def render_receipt_report(receipt: CommitReceipt, title: str | None = None) -> str:
    """Render a human-readable evidence report for *receipt*."""
    lines: list[str] = []
    if title:
        lines.append(title)
        lines.append("=" * len(title))
    lines.append(receipt.summary())
    lines.append(
        f"request: {receipt.requested_rdtype} "
        f"base_serial={receipt.requested_serial} origin={receipt.origin} "
        f"class={receipt.rdclass}"
    )
    lines.append(f"seen serials (message order): {receipt.seen_serials}")
    lines.append(
        "observed IXFR sequence: "
        f"structure={receipt.observed_sequence.get('structure')} "
        f"complete={receipt.observed_sequence.get('complete')} "
        f"segments={receipt.observed_sequence.get('segments')}"
    )
    lines.append(
        f"published serial (fresh zone re-read): {receipt.published_serial} "
        f"fingerprint={receipt.zone_after['fingerprint_sha256'][:16]}..."
    )
    lines.append(
        f"zone re-read: rrset_count={receipt.zone_after['rrset_count']} "
        f"record_count={receipt.zone_after['record_count']}"
    )
    lines.append(f"change counts: {json.dumps(receipt.change_counts, sort_keys=True)}")
    lines.append("transaction action log (commit actions evidence):")
    for action in receipt.transaction_actions:
        detail = {
            key: value
            for key, value in action.items()
            if key not in ("seq", "op") and value is not None
        }
        lines.append(
            f"  #{action['seq']:>2} {action['op']:<15} {json.dumps(detail, ensure_ascii=False)}"
        )
    if receipt.error is not None:
        lines.append(f"error: {json.dumps(receipt.error, ensure_ascii=False)}")
    lines.append(f"receipt digest: {receipt.evidence_digest}")
    lines.append(f"receipt verifies: {receipt.verify()}")
    return "\n".join(lines)
