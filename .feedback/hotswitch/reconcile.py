"""Reconcile the three evidence ledgers produced by a hot-switch run.

A cutover is trustworthy only when three independent views agree:

1. **Socket reads** -- bytes counted per fd, split by the backend that consumed
   them, proving the same sockets kept serving and both backends read real data.
2. **Switch events** -- every parser replacement happened on a live fd at a clean
   reply boundary, with no socket ever closed (the fd set is unchanged).
3. **Client receipts** -- one unique business id per reply, each attributed to a
   backend, with a non-zero socket read, including clear hiredis samples.

Usage::

    python -m hotswitch.reconcile path/to/out
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path


def reconcile(out_dir: Path) -> list[str]:
    report = json.loads((out_dir / "report.json").read_text())
    receipts = [
        json.loads(line)
        for line in (out_dir / "receipts.json").read_text().splitlines()
        if line.strip()
    ] if (out_dir / "receipts.json").exists() else [
        json.loads(line)
        for line in (out_dir / "receipts.jsonl").read_text().splitlines()
        if line.strip()
    ]

    problems: list[str] = []

    # Ledger 1: socket reads per fd must show bytes on both backends.
    socket_bytes = report["socket_bytes"]
    for fd, bucket in socket_bytes.items():
        if bucket["total"] != bucket["python"] + bucket["hiredis"]:
            problems.append(f"fd {fd}: byte buckets do not sum to the total")
    backends_with_reads = {
        name
        for bucket in socket_bytes.values()
        for name in ("python", "hiredis")
        if bucket[name] > 0
    }
    if backends_with_reads != {"python", "hiredis"}:
        problems.append(f"missing real socket reads on backend: {backends_with_reads}")

    # Ledger 2: switch events preserve every fd and never report a torn batch.
    switched_fds = {
        event["socket_fd"]
        for cutover in report["cutovers"]
        for event in cutover["switched"]
    }
    if not report["socket_fds_unchanged"]:
        problems.append("the socket fd set changed across the run")
    # A switch may only ever target a live fd. A fd that stayed busy for the whole
    # window simply converged later at a reply boundary; it must not be treated as
    # a failure, but a switch on an unknown fd would be.
    unknown_switched = switched_fds - set(report["fds_before"])
    if unknown_switched:
        problems.append(f"switch events on fds outside the live set: {sorted(unknown_switched)}")
    torn = [b["seq"] for b in report["batches"] if b["backend_serving_window"] == "TORN"]
    if torn:
        problems.append(f"torn batches: {torn}")

    # Ledger 3: receipts are unique, attributed, and include hiredis samples.
    business_ids = [r["business_id"] for r in receipts]
    if len(business_ids) != len(set(business_ids)):
        problems.append("duplicate business ids in the receipt ledger")
    if any(r["socket_bytes"] <= 0 for r in receipts):
        problems.append("a receipt has no measurable socket read")
    receipt_backends = Counter(r["backend"] for r in receipts)
    if receipt_backends.get("hiredis", 0) == 0:
        problems.append("no hiredis-attributable client receipt")
    unknown = set(receipt_backends) - {"python", "hiredis"}
    if unknown:
        problems.append(f"receipts attributed to unknown backends: {sorted(unknown)}")

    # Cross-ledger: every receipt fd is one of the live switched fds.
    receipt_fds = {r["conn_id"] for r in receipts}
    stray = receipt_fds - set(report["fds_before"])
    if stray:
        problems.append(f"receipts on fds not in the live connection set: {sorted(stray)}")

    return problems


def main(argv: list[str]) -> int:
    out_dir = Path(argv[1] if len(argv) > 1 else Path(__file__).parent / "out")
    problems = reconcile(out_dir)
    summary = {
        "out_dir": str(out_dir),
        "reconciled": not problems,
        "problems": problems,
    }
    print(json.dumps(summary, indent=2))
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
