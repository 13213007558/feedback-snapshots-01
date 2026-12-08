"""Business-event reconciliation across the two real JetStream brokers.

Sequence numbers are deliberately NOT used as identity.  Each stream is
scanned by sequence only to build a local ``seq -> business event id`` map;
the reconciliation joins timelines on ``X-Event-Id`` / body ``event_id``.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .broker import Broker
from .config import RunConfig, RunPaths
from .model import (
    EVENT_ID_HEADER,
    OUTCOME_ACKED,
    OUTCOME_FAILED,
    acknowledged_event_ids,
    append_jsonl,
    event_id_from_message,
    iter_ack_journals,
    now_ms,
)
from .util import get_logger

log = get_logger("reconcile")


@dataclass(slots=True)
class IndexedEvent:
    event_id: str
    seq: int
    subject: str
    data: bytes
    headers: Dict[str, str]
    time_ms: Optional[int] = None


@dataclass
class StreamIndex:
    logical_name: str
    side: str
    stream: str
    events: Dict[str, List[IndexedEvent]] = field(default_factory=dict)
    seq_to_event: Dict[int, str] = field(default_factory=dict)
    scan_errors: List[str] = field(default_factory=list)

    @property
    def event_ids(self) -> set[str]:
        return set(self.events.keys())

    def occurrences(self, event_id: str) -> int:
        return len(self.events.get(event_id, []))

    def first_event(self, event_id: str) -> Optional[IndexedEvent]:
        items = self.events.get(event_id)
        return items[0] if items else None


async def scan_stream(
    js,
    logical_name: str,
    side: str,
    stream: str,
    concurrency: int = 16,
) -> StreamIndex:
    """Scan every message of one stream via STREAM.MSG.GET (no consumers)."""
    index = StreamIndex(logical_name=logical_name, side=side, stream=stream)
    info = await js.stream_info(stream)
    first_seq = info.state.first_seq or 1
    last_seq = info.state.last_seq or 0
    if last_seq < first_seq:
        return index

    semaphore = asyncio.Semaphore(concurrency)

    async def fetch(seq: int) -> None:
        async with semaphore:
            try:
                raw = await js.get_msg(stream, seq=seq)
            except Exception as exc:  # deleted/unavailable message must not abort the scan
                index.scan_errors.append(f"seq={seq}: {type(exc).__name__}: {exc}")
                return
        event_id = event_id_from_message(raw.headers, raw.data)
        if not event_id:
            index.scan_errors.append(f"seq={seq}: missing business event id")
            return
        time_ms = None
        if getattr(raw, "time", None) is not None:
            value = raw.time
            if value.tzinfo is None:
                from datetime import timezone

                value = value.replace(tzinfo=timezone.utc)
            time_ms = int(value.timestamp() * 1000)
        item = IndexedEvent(
            event_id=event_id,
            seq=raw.seq or seq,
            subject=raw.subject or "",
            data=raw.data or b"",
            headers={str(k).lower(): str(v) for k, v in (raw.headers or {}).items()},
            time_ms=time_ms,
        )
        index.events.setdefault(event_id, []).append(item)
        index.seq_to_event[item.seq] = event_id

    await asyncio.gather(*(fetch(seq) for seq in range(first_seq, last_seq + 1)))
    log.info(
        "scanned %s/%s: %s messages, %s distinct event ids, %s scan errors",
        side,
        stream,
        last_seq - first_seq + 1,
        len(index.events),
        len(index.scan_errors),
    )
    return index


async def scan_all(cfg: RunConfig, old_broker: Broker, new_broker: Broker) -> Dict[str, StreamIndex]:
    return {
        "old": await scan_stream(old_broker.js(), "old", cfg.old.side, cfg.old_stream, cfg.scan_concurrency),
        "mirror": await scan_stream(new_broker.js(), "mirror", cfg.new.side, cfg.mirror_stream, cfg.scan_concurrency),
        "new": await scan_stream(new_broker.js(), "new", cfg.new.side, cfg.new_stream, cfg.scan_concurrency),
    }


def load_truth(paths: RunPaths) -> Dict[str, Dict[str, Any]]:
    return acknowledged_event_ids(list(iter_ack_journals(paths.root)))


def find_source_event(indexes: Dict[str, StreamIndex], event_id: str, target_logical: str) -> Optional[IndexedEvent]:
    for logical, index in indexes.items():
        if logical == target_logical:
            continue
        event = index.first_event(event_id)
        if event is not None:
            return event
    target = indexes.get(target_logical)
    if target is not None:
        return target.first_event(event_id)
    return None


async def repair_authority(
    cfg: RunConfig,
    paths: RunPaths,
    authority: str,
    indexes: Dict[str, StreamIndex],
    truth_ids: set[str],
    broker: Broker,
) -> Dict[str, Any]:
    """Copy every acknowledged event missing from the authority stream.

    Repair publishes reuse the original business id and ``Nats-Msg-Id``; the
    target is rescanned afterwards so the report reflects real broker state.
    """
    target_logical = authority
    target_index = indexes[target_logical]
    missing_before = sorted(truth_ids - target_index.event_ids)
    repaired: List[Dict[str, Any]] = []
    subject = cfg.subject_for(authority)
    js = broker.js()
    semaphore = asyncio.Semaphore(min(16, max(1, cfg.scan_concurrency)))

    async def repair_one(event_id: str) -> Dict[str, Any]:
        source = find_source_event(indexes, event_id, target_logical)
        if source is None or not source.data:
            return {"event_id": event_id, "status": "no_source_payload"}
        headers = {EVENT_ID_HEADER: event_id, "Nats-Msg-Id": event_id}
        writer = source.headers.get("x-writer-id")
        if writer:
            headers["X-Writer-Id"] = writer
        async with semaphore:
            try:
                ack = await js.publish(subject, source.data, timeout=cfg.publish_timeout_s, headers=headers)
            except Exception as exc:
                return {"event_id": event_id, "status": "failed", "error": f"{type(exc).__name__}: {exc}"[:300]}
        record = {
            "ts_ms": now_ms(),
            "event_id": event_id,
            "authority": authority,
            "stream": cfg.stream_for(authority),
            "subject": subject,
            "seq": ack.seq,
            "domain": getattr(ack, "domain", None),
            "duplicate": ack.duplicate,
            "status": "repaired",
        }
        append_jsonl(paths.repairs_journal, record)
        return record

    if missing_before:
        repaired = await asyncio.gather(*(repair_one(event_id) for event_id in missing_before))

    # Rescan the authority stream to observe the converged broker state.
    refreshed = await scan_stream(js, target_logical, broker.side, cfg.stream_for(authority), cfg.scan_concurrency)
    indexes[target_logical] = refreshed
    missing_after = sorted(truth_ids - refreshed.event_ids)
    duplicate_ids = sorted(eid for eid, occurrences in refreshed.events.items() if len(occurrences) > 1)
    return {
        "authority": authority,
        "stream": cfg.stream_for(authority),
        "subject": subject,
        "truth_count": len(truth_ids),
        "present_before": len(truth_ids & target_index.event_ids),
        "missing_before_count": len(missing_before),
        "repaired_count": sum(1 for item in repaired if item.get("status") == "repaired"),
        "repair_failures": [item for item in repaired if item.get("status") in {"failed", "no_source_payload"}],
        "missing_after_count": len(missing_after),
        "missing_after": missing_after,
        "duplicate_event_ids_in_authority": duplicate_ids,
        "authority_distinct_events": len(refreshed.events),
        "authority_messages": sum(len(items) for items in refreshed.events.values()),
        "scan_errors": refreshed.scan_errors[:20],
        "ok": not missing_after
        and not duplicate_ids
        and not [item for item in repaired if item.get("status") in {"failed", "no_source_payload"}],
    }


def sequence_collision_report(mirror: StreamIndex, new_authority: StreamIndex, min_required: int) -> Dict[str, Any]:
    common = sorted(set(mirror.seq_to_event) & set(new_authority.seq_to_event))
    collisions: List[Dict[str, Any]] = []
    same_seq_same_event = 0
    for seq in common:
        mirror_id = mirror.seq_to_event[seq]
        new_id = new_authority.seq_to_event[seq]
        if mirror_id == new_id:
            same_seq_same_event += 1
        else:
            collisions.append(
                {
                    "seq": seq,
                    "mirror_event_id": mirror_id,
                    "new_domain_event_id": new_id,
                    "same_event": False,
                    "mirror_event_present": mirror.event_ids.__contains__(mirror_id),
                    "new_event_present": new_authority.event_ids.__contains__(new_id),
                }
            )
    return {
        "mirror_stream": mirror.stream,
        "new_authority_stream": new_authority.stream,
        "common_sequence_numbers": len(common),
        "same_seq_same_event_count": same_seq_same_event,
        "sequence_collision_count": len(collisions),
        "collisions": collisions[:50],
        "required_min_collisions": min_required,
        "ok": len(collisions) >= min_required
        and all(item["mirror_event_present"] and item["new_event_present"] for item in collisions),
    }


def presence_matrix(truth_ids: set[str], indexes: Dict[str, StreamIndex]) -> Dict[str, Dict[str, bool]]:
    matrix: Dict[str, Dict[str, bool]] = {}
    for event_id in sorted(truth_ids):
        matrix[event_id] = {name: event_id in index.event_ids for name, index in indexes.items()}
    return matrix


def summarize_writer_journals(paths: RunPaths) -> Dict[str, Any]:
    from collections import defaultdict

    from .model import read_jsonl

    per_writer: Dict[str, Dict[str, Any]] = {}
    for journal in sorted((paths.root / "acks").glob("w*.jsonl")) if (paths.root / "acks").is_dir() else []:
        rows = read_jsonl(journal)
        writer = journal.stem
        acked_ids = {row["event_id"] for row in rows if row.get("outcome") == OUTCOME_ACKED}
        failed_ids = {row["event_id"] for row in rows if row.get("outcome") == OUTCOME_FAILED}
        dropped = sum(1 for row in rows if row.get("receipt_dropped"))
        sides_by_event: Dict[str, set[str]] = defaultdict(set)
        for row in rows:
            sides_by_event[row.get("event_id", "")].add(row.get("target_side", ""))
        cross_side = sum(1 for sides in sides_by_event.values() if len(sides - {""}) > 1)
        per_writer[writer] = {
            "attempt_rows": len(rows),
            "distinct_acked_events": len(acked_ids),
            "failed_events": sorted(failed_ids),
            "injected_receipt_drops": dropped,
            "cross_side_retried_events": cross_side,
        }
    done_stats = []
    done_dir = paths.root / "done"
    if done_dir.is_dir():
        for done_file in sorted(done_dir.glob("w*.json")):
            done_stats.append(json.loads(done_file.read_text(encoding="utf-8")))
    return {"per_writer": per_writer, "done": done_stats}
