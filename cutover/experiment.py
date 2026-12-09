"""Entrypoint for the T07 dual-broker cutover experiment.

Run inside the batch Linux lab::

    python3 .feedback/lab.py --peers 2 --seconds 220 -- python -m cutover.experiment
"""
from __future__ import annotations

import argparse
import os

from .runtime import RunPaths


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="T07 topology cutover experiment")
    p.add_argument("--role", default="auto",
                   choices=("auto", "cutover", "pressure", "selftest"))
    p.add_argument("--settle", type=float, default=None)
    p.add_argument("--rollback-after", type=float, default=None)
    p.add_argument("--duration", type=float, default=None)
    p.add_argument("--rate", type=float, default=None)
    p.add_argument("--max-messages", type=int, default=None)
    p.add_argument("--run-id", default=None)
    return p


def resolve_role(role: str) -> str:
    if role != "auto":
        return role
    return "pressure" if os.environ.get("LAB_PEER") == "1" else "cutover"


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.run_id:
        os.environ["CUTOVER_RUN_ID"] = args.run_id
    paths = RunPaths()
    role = resolve_role(args.role)
    print(
        f"[cutover] role={role} run={paths.run_id} "
        f"peer={os.environ.get('LAB_PEER')!r}",
        flush=True,
    )
    if role == "selftest":
        from .selftest import run_selftest

        return run_selftest()
    if role == "pressure":
        from .pressure import run_pressure

        return run_pressure(paths, args)
    from .service import run_cutover

    return run_cutover(paths, args)


if __name__ == "__main__":
    raise SystemExit(main())
