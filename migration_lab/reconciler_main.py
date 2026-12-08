"""Standalone migration reconciler process (polling safety net + aligner)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from migration_lab.coordinator import Reconciler
from migration_lab.endpoints import load_run_env


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Migration reconciler")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--interval", type=float, default=0.02)
    parser.add_argument("--align-interval", type=float, default=0.20)
    parser.add_argument("--max-seconds", type=float, default=220.0)
    args = parser.parse_args(argv)

    env = load_run_env(run_id=args.run_id)
    reconciler = Reconciler(env, logger_obj=lambda message: print(
        f"[reconciler] {message}", flush=True))
    print(f"[reconciler] start run={env.run_id} coord={env.coord.url} "
          f"old={env.old.describe()} new={env.new.describe()}", flush=True)
    reconciler.run_loop(interval=args.interval,
                        align_interval=args.align_interval,
                        max_seconds=args.max_seconds)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
