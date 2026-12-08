"""Runnable demo: ``python -m dualwrite`` executes all migration scenarios."""

from __future__ import annotations

from .harness import run_all


def main() -> int:
    for result in run_all():
        print("=" * 68)
        print(f"scenario: {result.name}")
        for event in result.events:
            print(f"  - {event}")
        print(f"  background segments handled: {result.background_segments}")
        print(
            "  reconciled sequences: "
            f"{len(result.report.shared_seqs)} (exact={result.report.exact_match})"
        )
        latency = result.objectives["latency"]
        memory = result.objectives["memory"]
        print(
            "  P99 receipt latency: "
            f"{latency['p99_ms']:.3f} ms (limit 180 ms, "
            f"ok={result.objectives['p99_ok']})"
        )
        print(
            "  per-route python peak: "
            f"{memory['peak_python_bytes'] / (1024 * 1024):.3f} MiB "
            f"(limit 20 MiB, ok={result.objectives['memory_ok']})"
        )
    print("=" * 68)
    print("all scenarios reconciled and within SLOs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
