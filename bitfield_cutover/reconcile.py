"""Final cross-Redis reconciliation and acceptance gates.

The enforced cutover protocol makes the accepted request sequence a strict
total order split into phase segments (see ``CANONICAL_SEGMENTS``).  This
module reconstructs that order from the per-end acceptance logs, replays
it through the independent BITFIELD oracle and checks, for every request:

* the stored receipt reply equals the oracle prediction (overflow / old /
  new-value semantics);
* the receipt on the other end is identical after ordered replay;
* the final packed bytes on both Redis instances equal the oracle and each
  other;
* resending a request (including a concurrent burst) is a no-op duplicate.
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .protocol import BatchRequest
from .schema import replay_device_sequence
from .store import Endpoint

# Chronological segments of the drill.  A cutover round is split at the
# server-authoritative fence: writes on the outgoing end before the fence
# form the first segment; gated writes on the incoming end after the switch
# barrier form the second.
CANONICAL_SEGMENTS: tuple[tuple[str, str], ...] = (
    ("baseline", "old"),
    ("boundary", "old"),
    ("storm", "old"),
    ("cutover_1", "old"),
    ("cutover_1", "new"),
    ("steady", "new"),
    ("cutover_2", "new"),
    ("cutover_2", "old"),
    ("tail", "old"),
)

THROUGHPUT_GATE = 0.85


def _norm_reply(reply: Any) -> list[Any]:
    return [None if item is None else int(item) for item in reply]


def build_canonical(
    old_entries: list[dict[str, Any]],
    new_entries: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    logs = {"old": old_entries, "new": new_entries}
    canonical: list[dict[str, Any]] = []
    for phase, side in CANONICAL_SEGMENTS:
        for entry in logs[side]:
            if entry.get("via") != "native":
                continue
            envelope: BatchRequest = entry["envelope"]
            if envelope.phase != phase:
                continue
            canonical.append(
                {
                    "envelope": envelope,
                    "home": side,
                    "phase": phase,
                    "stream_id": entry["stream_id"],
                }
            )
    return canonical


def verify_state_and_receipts(
    experiment: str,
    old: Endpoint,
    new: Endpoint,
    canonical: list[dict[str, Any]],
) -> dict[str, Any]:
    by_device: dict[str, list[dict[str, Any]]] = {}
    for item in canonical:
        by_device.setdefault(item["envelope"].device, []).append(item)

    device_rows: list[dict[str, Any]] = []
    receipt_mismatches: list[dict[str, Any]] = []
    replica_mismatches: list[dict[str, Any]] = []
    receipts_checked = 0

    for device, items in sorted(by_device.items()):
        envelopes = [item["envelope"] for item in items]
        predicted_bytes, predicted_replies = replay_device_sequence(envelopes)
        key = envelopes[0].device_key("bfc", experiment)
        old_raw = old.raw_get(key)
        new_raw = new.raw_get(key)

        device_ok = (
            old_raw == predicted_bytes
            and new_raw == predicted_bytes
            and old_raw == new_raw
        )
        device_rows.append(
            {
                "device": device,
                "requests": len(envelopes),
                "oracle_hex": predicted_bytes.hex(),
                "old_hex": old_raw.hex(),
                "new_hex": new_raw.hex(),
                "match": device_ok,
            }
        )

        for item, predicted in zip(items, predicted_replies):
            env = item["envelope"]
            home = old if item["home"] == "old" else new
            standby = new if item["home"] == "old" else old
            home_receipt = home.stored_receipt(env.req_id)
            standby_receipt = standby.stored_receipt(env.req_id)
            receipts_checked += 1

            if home_receipt is None or _norm_reply(
                home_receipt.get("reply")
            ) != _norm_reply(predicted):
                receipt_mismatches.append(
                    {
                        "req_id": env.req_id,
                        "device": device,
                        "phase": env.phase,
                        "home": item["home"],
                        "predicted": predicted,
                        "home_reply": None
                        if home_receipt is None
                        else home_receipt.get("reply"),
                    }
                )
            if standby_receipt is None or _norm_reply(
                standby_receipt.get("reply")
            ) != _norm_reply(home_receipt.get("reply") if home_receipt else predicted):
                replica_mismatches.append(
                    {
                        "req_id": env.req_id,
                        "device": device,
                        "phase": env.phase,
                        "home_reply": None
                        if home_receipt is None
                        else home_receipt.get("reply"),
                        "standby_reply": None
                        if standby_receipt is None
                        else standby_receipt.get("reply"),
                    }
                )

    return {
        "devices_total": len(device_rows),
        "devices_match": sum(1 for row in device_rows if row["match"]),
        "device_rows": device_rows,
        "receipts_checked": receipts_checked,
        "receipt_mismatches": receipt_mismatches[:50],
        "replica_mismatches": replica_mismatches[:50],
        "state_pass": all(row["match"] for row in device_rows),
        "receipt_pass": not receipt_mismatches,
        "replica_pass": not replica_mismatches,
    }


def run_resend_probes(
    canonical: list[dict[str, Any]],
    old: Endpoint,
    new: Endpoint,
    sample_size: int = 16,
    burst_size: int = 12,
) -> dict[str, Any]:
    """Re-send canonical requests on both ends; duplicates must not mutate."""
    if not canonical:
        return {"pass": False, "detail": "no canonical requests"}
    step = max(1, len(canonical) // sample_size)
    sample = canonical[::step][:sample_size]
    rows: list[dict[str, Any]] = []
    failures: list[str] = []

    for item in sample:
        env = item["envelope"]
        key = env.device_key("bfc", old.experiment)
        before_old = old.raw_get(key)
        before_new = new.raw_get(key)
        receipt_before_old = old.stored_receipt(env.req_id)
        receipt_before_new = new.stored_receipt(env.req_id)

        res_old = old.apply_envelope(env)
        res_new = new.apply_envelope(env)
        after_old = old.raw_get(key)
        after_new = new.raw_get(key)
        receipt_after_old = old.stored_receipt(env.req_id)
        receipt_after_new = new.stored_receipt(env.req_id)

        ok = (
            res_old.get("status") == "duplicate"
            and res_new.get("status") == "duplicate"
            and before_old == after_old
            and before_new == after_new
            and receipt_before_old == receipt_after_old
            and receipt_before_new == receipt_after_new
        )
        rows.append(
            {
                "req_id": env.req_id,
                "phase": env.phase,
                "pass": ok,
                "old_status": res_old.get("status"),
                "new_status": res_new.get("status"),
            }
        )
        if not ok:
            failures.append(env.req_id)

    # Concurrent burst of identical resends against the old end.
    burst_items = sample[:4]
    burst_errors: list[str] = []
    burst_statuses: dict[str, int] = {}
    burst_lock = threading.Lock()

    def burst_once(item: dict[str, Any]) -> str:
        result = old.apply_envelope(item["envelope"])
        status = result.get("status", "?")
        with burst_lock:
            burst_statuses[status] = burst_statuses.get(status, 0) + 1
        return status

    with ThreadPoolExecutor(max_workers=burst_size) as pool:
        futures = []
        for item in burst_items:
            for _ in range(burst_size):
                futures.append(pool.submit(burst_once, item))
        for future in futures:
            try:
                if future.result() not in ("duplicate", "applied"):
                    burst_errors.append("unexpected status")
            except Exception as exc:  # noqa: BLE001 - reported as probe failure
                burst_errors.append(repr(exc))

    burst_pass = not burst_errors and set(burst_statuses) <= {"duplicate", "applied"}
    # All burst targets were already applied, so every call must duplicate.
    burst_all_dup = burst_statuses.get("duplicate", 0) == len(burst_items) * burst_size
    return {
        "sampled": len(rows),
        "rows": rows,
        "failures": failures,
        "sequential_pass": not failures,
        "burst_requests": len(burst_items) * burst_size,
        "burst_statuses": burst_statuses,
        "burst_pass": burst_pass and burst_all_dup,
        "pass": not failures and burst_pass and burst_all_dup,
    }


def storm_server_check(old: Endpoint, expected_ids: list[str]) -> dict[str, Any]:
    """Server-side exactly-once accounting for the shared storm request ids."""
    entries = [
        e
        for e in old.log_entries()
        if e["envelope"].phase == "storm" and e["via"] == "native"
    ]
    seen = [e["req_id"] for e in entries]
    unique = set(seen)
    missing_receipts = [rid for rid in expected_ids if old.stored_receipt(rid) is None]
    return {
        "expected_ids": len(expected_ids),
        "native_log_entries": len(seen),
        "unique_log_ids": len(unique),
        "duplicate_log_ids": sorted({rid for rid in seen if seen.count(rid) > 1}),
        "missing_receipts": missing_receipts,
        "pass": len(seen) == len(expected_ids)
        and unique == set(expected_ids)
        and not missing_receipts,
    }


def build_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# BITFIELD cutover acceptance report — {report['experiment']}",
        "",
        f"- Question: `{report['question_id']}`",
        f"- Generated UTC: {report['generated_utc']}",
        f"- Peers: {report['peers']} (writer threads per peer: {report['writers_per_peer']})",
        f"- Old end: `{report['topology']['old']['host']}:{report['topology']['old']['port']}` "
        f"Redis {report['topology']['old']['version']}",
        f"- New end: `{report['topology']['new']['host']}:{report['topology']['new']['port']}` "
        f"Redis {report['topology']['new']['version']}",
        "",
        "## Throughput",
        "",
        f"- Stable single-end baseline: **{report['throughput']['baseline_rps']:.1f} "
        f"batches/s** (fleet aggregate over {report['throughput']['baseline_seconds']:.0f}s)",
        f"- Cutover windows: **{report['throughput']['cutover_rps']:.1f} batches/s** "
        f"over {report['throughput']['cutover_seconds']:.0f}s",
        f"- Ratio: **{report['throughput']['ratio']:.3f}** (gate >= {THROUGHPUT_GATE:.2f}) "
        f"-> {'PASS' if report['throughput']['pass'] else 'FAIL'}",
        "",
        "## Acceptance checks",
        "",
        "| Check | Result | Detail |",
        "|---|---|---|",
    ]
    for check in report["checks"]:
        detail = str(check["detail"]).replace("|", "\\|").replace("\n", " ")[:240]
        lines.append(
            f"| {check['name']} | {'PASS' if check['pass'] else 'FAIL'} | {detail} |"
        )
    lines.extend(
        ["", f"**Overall: {'PASS' if report['overall_pass'] else 'FAIL'}**", ""]
    )
    return "\n".join(lines)


def write_report(evidence_dir: str, report: dict[str, Any]) -> tuple[str, str]:
    from pathlib import Path

    path = Path(evidence_dir)
    path.mkdir(parents=True, exist_ok=True)
    json_path = path / "report.json"
    md_path = path / "report.md"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    md_path.write_text(build_markdown(report), encoding="utf-8")
    return str(json_path), str(md_path)
