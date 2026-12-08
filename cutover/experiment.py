"""Entrypoint for the T09 cutover experiment inside the batch Linux lab.

The same command runs in every lab peer container; the role is chosen from
``LAB_PEER`` (0 = cutover service + observer, 1 = independent pressure vessel).

Reproduction::

    python3 .feedback/lab.py --peers 2 --seconds 240 -- python cutover/experiment.py
    python3 .feedback/lab.py --peers 2 --seconds 180 -- python cutover/experiment.py --quick
"""
from __future__ import annotations

import argparse
import os
import sys

from .runtime import RunPaths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='T09 broker handover experiment')
    parser.add_argument('--role', choices=('auto', 'cutover', 'pressure', 'selftest'),
                        default='auto', help='override the LAB_PEER-based role selection')
    parser.add_argument('--quick', action='store_true', help='short validation run')
    parser.add_argument('--rate', type=float, default=None, help='producer rate msg/s')
    parser.add_argument('--duration', type=float, default=None, help='pressure seconds')
    parser.add_argument('--settle', type=float, default=None, help='steady-load seconds before cutover')
    parser.add_argument('--run-id', default=None, help='override LAB_EXPERIMENT run id')
    return parser


def resolve_role(role_arg: str) -> str:
    if role_arg != 'auto':
        return role_arg
    peer = os.environ.get('LAB_PEER')
    if peer == '1':
        return 'pressure'
    if peer == '0':
        return 'cutover'
    return 'cutover'


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.run_id:
        os.environ['CUTOVER_RUN_ID'] = args.run_id

    role = resolve_role(args.role)
    paths = RunPaths()
    print(f'[experiment] role={role} run_id={paths.run_id} workdir={os.getcwd()} '
          f'lab_peer={os.environ.get("LAB_PEER")!r}', flush=True)

    if role == 'selftest':
        from .selftest import run_selftest
        return run_selftest()
    if role == 'pressure':
        from .pressure import run_pressure
        return run_pressure(paths, args)
    if role == 'cutover':
        from .service import run_cutover
        return run_cutover(paths, args)
    print(f'[experiment] unknown role {role}', file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
