"""Business event identity and journal/verdict data model.

The business event id is the only cross-broker identity.  JetStream sequence
numbers are local to a stream (and therefore to a domain's authoritative
stream) and must never be used to dedupe or to join timelines across domains.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, Optional

EVENT_ID_HEADER = "X-Event-Id"
WRITER_ID_HEADER = "X-Writer-Id"
BIZ_SEQ_HEADER = "X-Business-Seq"
SCHEMA_VERSION = 1

AUTHORITY_OLD = "old"
AUTHORITY_NEW = "new"
AUTHORITIES = (AUTHORITY_OLD, AUTHORITY_NEW)

OUTCOME_ACKED = "acked"
OUTCOME_UNKNOWN = "unknown"
OUTCOME_FAILED = "failed"


def now_ms() -> int:
    return int(time.time() * 1000)


def normalize_headers(headers: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """Return headers with case-insensitive keys folded to lower case."""
    folded: Dict[str, str] = {}
    for key, value in (headers or {}).items():
        if value is None:
            continue
        folded[key.lower()] = str(value)
    return folded


def event_id_from_message(headers: Optional[Dict[str, Any]], data: Optional[bytes]) -> Optional[str]:
    """Extract the business event id from headers first, then the JSON body."""
    folded = normalize_headers(headers)
    header_value = folded.get(EVENT_ID_HEADER.lower())
    if header_value:
        return header_value
    if data:
        try:
            body = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if isinstance(body, dict):
            value = body.get("event_id")
            if isinstance(value, str) and value:
                return value
    return None


@dataclass(slots=True)
class BusinessEvent:
    """One real-time report event with a globally unique business number."""

    event_id: str
    writer_id: str
    seq: int
    created_ms: int = field(default_factory=now_ms)
    kind: str = "report"
    payload: Dict[str, Any] = field(default_factory=dict)

    def body(self) -> bytes:
        document = {
            "schema": SCHEMA_VERSION,
            "event_id": self.event_id,
            "writer_id": self.writer_id,
            "business_seq": self.seq,
            "kind": self.kind,
            "created_ms": self.created_ms,
            **self.payload,
        }
        return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")

    def headers(self, msg_id_dedup: bool = True) -> Dict[str, str]:
        headers = {
            EVENT_ID_HEADER: self.event_id,
            WRITER_ID_HEADER: self.writer_id,
            BIZ_SEQ_HEADER: str(self.seq),
        }
        if msg_id_dedup:
            # Server-side dedupe inside one stream's duplicate window; the
            # business reconciliation remains the cross-stream guarantee.
            headers["Nats-Msg-Id"] = self.event_id
        return headers

    @classmethod
    def new(cls, experiment: str, writer_id: str, seq: int, **payload: Any) -> "BusinessEvent":
        return cls(
            event_id=f"{experiment}-{writer_id}-{seq:06d}",
            writer_id=writer_id,
            seq=seq,
            payload=payload,
        )


@dataclass(slots=True)
class AttemptRecord:
    """One publish attempt and its observed outcome (appended to a journal)."""

    event_id: str
    writer_id: str
    attempt: int
    target_side: str
    stream: str
    subject: str
    outcome: str
    ts_ms: int = field(default_factory=now_ms)
    seq: Optional[int] = None
    ack_domain: Optional[str] = None
    duplicate: Optional[bool] = None
    error: Optional[str] = None
    receipt_dropped: bool = False

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, sort_keys=True)


def append_jsonl(path: Path, record: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = record.to_json() if hasattr(record, "to_json") else json.dumps(record, ensure_ascii=False, sort_keys=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
        handle.flush()


def read_jsonl(path: Path) -> list[Dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def atomic_write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def read_json(path: Path, default: Any = None) -> Any:
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def acknowledged_event_ids(journal_paths: Iterable[Path]) -> Dict[str, Dict[str, Any]]:
    """Union of business ids that ever received a real JetStream acknowledgement.

    A receipt means the broker stored the message and returned a PubAck; the
    journal keeps per-attempt rows so a lost-receipt retry is visible as more
    than one attempt for the same event id.
    """
    truth: Dict[str, Dict[str, Any]] = {}
    for journal in journal_paths:
        for row in read_jsonl(journal):
            event_id = row.get("event_id")
            if not event_id:
                continue
            if row.get("outcome") == OUTCOME_ACKED:
                previous = truth.get(event_id)
                if previous is None or row.get("ts_ms", 0) >= previous.get("ts_ms", 0):
                    truth[event_id] = row
    return truth


def iter_ack_journals(run_dir: Path) -> Iterator[Path]:
    acks = run_dir / "acks"
    if not acks.is_dir():
        return
    yield from sorted(acks.glob("*.jsonl"))
