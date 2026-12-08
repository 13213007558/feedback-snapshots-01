"""Human and machine readable reporting for a migration run."""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from typing import Any

from .lsn import lsn_int, lsn_str


def _default(obj: Any):
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, (set, tuple)):
        return list(obj)
    if isinstance(obj, bytes):
        return obj.decode("utf-8", "replace")
    raise TypeError(f"not serialisable: {type(obj)!r}")


def render_json(result) -> str:
    payload = {
        "boundary": result.boundary,
        "cutover_plan": result.plan.describe() if result.plan else None,
        "writes": result.write_report,
        "consistency": result.consistency,
        "redeliveries": result.redeliveries,
        "backlog": {
            "drain_seconds": result.drain_seconds,
            "settle_seconds": result.consistency.get(
                "backlog_settle_seconds"),
            "trace": result.backlog_trace,
        },
        "receivers": {
            source: {
                "read_transactions": stats.read_transactions,
                "applied_transactions": stats.applied_transactions,
                "redelivered_transactions": stats.redelivered_transactions,
                "applied_rows": stats.applied_rows,
                "faults": stats.faults,
                "reconnects": stats.reconnects,
                "last_confirmed_flush": lsn_str(stats.last_confirmed_flush),
                "last_commit_lsn": lsn_str(stats.last_commit_lsn),
                "last_xid": stats.last_xid,
                "last_seq": stats.last_seq,
            }
            for source, stats in result.receiver_stats.items()
        },
    }
    return json.dumps(payload, indent=2, default=_default, sort_keys=True)


def render_text(result) -> str:
    lines = []
    plan = result.plan.describe() if result.plan else {}
    lines.append("=== CDC cutover report ===")
    lines.append(
        f"old slot last confirmed commit LSN : "
        f"{plan.get('old_last_confirmed_commit_lsn')} "
        f"(xid {plan.get('old_last_confirmed_xid')})")
    lines.append(
        f"new slot first authoritative txn    : "
        f"{plan.get('new_first_authoritative_commit_lsn')} "
        f"(xid {plan.get('new_first_authoritative_xid')}, "
        f"first seq {plan.get('first_authoritative_new_seq')})")
    lines.append(f"fence sequence                      : "
                 f"{plan.get('fence_seq')}")
    c = result.consistency
    lines.append(
        f"writes committed/applied            : "
        f"{c.get('written_count')}/{c.get('applied_count')} "
        f"(distinct {c.get('distinct_applied')})")
    lines.append(f"missing records                     : {c.get('missing')}")
    lines.append(f"duplicate application               : "
                 f"{c.get('duplicate_application')}")
    lines.append(f"exact old+new coverage              : "
                 f"{c.get('exact_match')}")
    lines.append(f"redeliveries traced (not re-applied): "
                 f"{len(result.redeliveries)}")
    w = result.write_report
    lines.append(f"write failures                      : "
                 f"{w['failed_writes']} (zero_failed={w['zero_failed']})")
    lines.append(
        f"backlog settled within 2s           : "
        f"{c.get('backlog_settled_within_2s')} "
        f"(settled at {c.get('backlog_settle_seconds')}s, "
        f"drain {round(result.drain_seconds or 0, 3)}s)")
    for source, stats in result.receiver_stats.items():
        lines.append(
            f"  [{source}] reads={stats.read_transactions} "
            f"applied={stats.applied_transactions} "
            f"redelivered={stats.redelivered_transactions} "
            f"faults={stats.faults} reconnects={stats.reconnects} "
            f"flush={lsn_str(stats.last_confirmed_flush)}")
    return "\n".join(lines)
