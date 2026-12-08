"""Run the full old/new CDC cutover against the lab PostgreSQL clusters.

Reads connection details from the LAB_* environment exported by the fixture,
runs continuous writes on both clusters, performs the cutover with the
injected read-before-ack disconnect, and prints a full audit report.

Usage (inside the lab)::

    python3 -m cdc_migration.run_cutover --state-dir ./run-state
"""

from __future__ import annotations

import argparse
import logging
import os
import sys

from .journal import ReceiverJournal
from .orchestrator import MigrationOrchestrator
from .report import render_json, render_text
from .topology import Topology


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default="./run-state")
    parser.add_argument("--rate", type=float, default=25.0)
    parser.add_argument("--pre-writes", type=int, default=40)
    parser.add_argument("--post-writes", type=int, default=40)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    os.makedirs(args.state_dir, exist_ok=True)
    try:
        topo = Topology.from_env()
    except KeyError as exc:
        print(
            f"missing required lab variable {exc!s}; run inside the batch "
            "Linux fixture which exports LAB_OLD_*, LAB_NEW_*, LAB_USER, "
            "LAB_PASSWORD and LAB_DB",
            file=sys.stderr,
        )
        return 3
    journal = ReceiverJournal(os.path.join(args.state_dir, "receiver.db"))
    try:
        orch = MigrationOrchestrator(
            topology=topo,
            journal=journal,
            state_dir=args.state_dir,
            rate_per_sec=args.rate,
        )
        result = orch.execute(
            pre_cutover_writes=args.pre_writes,
            post_cutover_writes=args.post_writes,
        )
    finally:
        journal.close()

    print(render_json(result) if args.json else render_text(result))
    consistency = result.consistency
    ok = (
        result.write_report["zero_failed"]
        and consistency["exact_match"]
        and not consistency["duplicate_application"]
        and consistency["backlog_settled_within_2s"]
        and len(result.redeliveries) >= 1
    )
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
