"""Narrative end-to-end demo of the in-place rule-generation switch.

Running ``python -m rule_generation.demo`` starts the real Falcon ASGI
service on a loopback port, drives the exact incident sequence with real
WebSocket clients, prints the attribution trace to the terminal and finishes
with an ``ACCEPTANCE_OK`` / ``ACCEPTANCE_FAILED`` verdict.

The same scenario is available as :func:`rule_generation.acceptance.run_acceptance`
for the test suite and independent verification probes.
"""

from __future__ import annotations

import asyncio
import sys

from .acceptance import main as acceptance_main
from .acceptance import render_summary
from .acceptance import run_acceptance


def main(argv: list[str] | None = None) -> int:
    """Run the demo with terminal trace output enabled."""
    if argv is not None:
        # The acceptance CLI already covers argument parsing; keep demo a
        # simple zero-argument entry point as documented in the README.
        return acceptance_main(argv)

    print(
        'Rule-generation switch demo: two Falcon ASGI WebSocket entries '
        '(/ws/producer, /ws/console), trial rule withdrawal in place.',
        flush=True,
    )
    report = asyncio.run(run_acceptance(echo_trace=True))
    print(render_summary(report), flush=True)
    if not report['ok']:
        for check in report['checks']:
            if not check['ok']:
                print(
                    f"failed check: {check['name']} :: {check['detail']}",
                    file=sys.stderr,
                )
        return 1
    print(
        'Demo passed: old trial console ended under trial-v1, new consoles use '
        'standard-v2, all producers are complete, trace attribution is consistent, '
        'and the 32-session backlog stayed below 12 MiB.',
        flush=True,
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
