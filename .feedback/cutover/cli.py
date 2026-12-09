"""Command line entry for the T21 cutover drill."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Optional

from engine import CutoverEngine, DrillConfig
from ledger import CompletionLedger
from sim import SimTransport

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_RUN_DIR = PACKAGE_DIR / 'run'


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description='FB-20261209-SS-T21 session-scoped cutover drill')
    parser.add_argument('--transport', choices=('live', 'sim'), default='sim',
                        help='live uses LAB_OLD_HOST/LAB_NEW_HOST RabbitMQ; sim is an offline model')
    parser.add_argument('--experiment', default=None,
                        help='experiment id used in queue names (default: LAB_EXPERIMENT or t21-local)')
    parser.add_argument('--workdir', default=str(DEFAULT_RUN_DIR),
                        help='directory for the SQLite evidence ledger')
    parser.add_argument('--report', default=str(DEFAULT_RUN_DIR / 'drill-report.json'),
                        help='path of the JSON acceptance report')
    parser.add_argument('--fast', action='store_true',
                        help='short timings for offline self-tests')
    parser.add_argument('--baseline-count', type=int, default=8)
    parser.add_argument('--idle-gate-seconds', type=float, default=1.0)
    parser.add_argument('--drain-timeout', type=float, default=45.0)
    return parser


def _experiment_name(explicit: Optional[str]) -> str:
    import os
    return explicit or os.environ.get('LAB_EXPERIMENT') or 't21-local'


def print_summary(report: dict[str, Any]) -> None:
    verification = report['verification']
    facts = report['facts']
    idle = report['idle']
    plan = report['plan']
    print('=' * 72)
    print(f"T21 cutover drill transport={report['transport']} "
          f"experiment={report['experiment']}")
    print(f"workload: {plan['batches']} batches x {plan['per_batch']} seq/side, "
          f"injected old failure batch={plan['fail_batch']} "
          f"keys={plan['injected_fail_keys']}")
    print('-' * 72)
    for check in verification['checks']:
        mark = 'PASS' if check['passed'] else 'FAIL'
        print(f"[{mark}] {check['name']}")
        print(f"       {check['detail']}")
    print('-' * 72)
    print(f"old retried keys: {facts['old_retry_keys']}")
    print(f"new nacked keys: {facts['new_nacked_keys']} "
          f"new retried keys: {facts['new_retry_keys']}")
    print(f"completions old={facts['old_completion_count']} "
          f"new={facts['new_completion_count']}")
    print(f"idle recovery={idle['recovery_seconds']}s "
          f"(gate {idle['gate_seconds']}s), old close={idle['old_close_seconds']}s, "
          f"baseline idle={idle['baseline_idle_consumer']}, "
          f"post idle={idle['post_recovery_idle_consumer']}")
    print('=' * 72)
    print('DRILL RESULT:', 'PASS' if verification['passed'] else 'FAIL')


def write_event_log(ledger: CompletionLedger, path: Path) -> None:
    lines = []
    for row in ledger.event_rows():
        lines.append(json.dumps({'at': row['at'], 'kind': row['kind'],
                                 'detail': json.loads(row['detail'])},
                                ensure_ascii=False, sort_keys=True))
    path.write_text('\n'.join(lines) + ('\n' if lines else ''), encoding='utf-8')


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    experiment = _experiment_name(args.experiment)
    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    config = DrillConfig(
        experiment=experiment, transport=args.transport, workdir=str(workdir),
        baseline_count=args.baseline_count, fast=args.fast,
        idle_gate_seconds=args.idle_gate_seconds, drain_timeout=args.drain_timeout)

    if args.transport == 'live':
        from live import LiveTransport
        transport = LiveTransport()
    else:
        transport = SimTransport()

    ledger = CompletionLedger(workdir / 'ledger.db')
    engine = CutoverEngine(config, transport, ledger)
    report: Optional[dict[str, Any]] = None
    exit_code = 1
    try:
        report = asyncio.run(engine.run())
        exit_code = 0 if report['verification']['passed'] else 1
    except Exception as exc:
        print(f'drill aborted before gates: {type(exc).__name__}: {exc}',
              file=sys.stderr)
        exit_code = 2
    finally:
        write_event_log(ledger, workdir / 'events.jsonl')
        ledger.close()

    if report is not None:
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2,
                                          sort_keys=True), encoding='utf-8')
        print_summary(report)
        print(f'report written: {report_path}')
    return exit_code


if __name__ == '__main__':
    sys.exit(main())
