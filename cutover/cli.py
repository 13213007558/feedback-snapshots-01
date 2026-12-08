"""Command line interface for the JetStream domain cutover application.

Examples (inside the Linux lab container, cwd=/work):

    python -m cutover.cli scenario
    python -m cutover.cli setup
    python -m cutover.cli writer --peer 0
    python -m cutover.cli controller
    python -m cutover.cli reconcile --repair --authority old
    python -m cutover.cli lag
    python -m cutover.cli lab-entry
"""

from __future__ import annotations

import argparse
import asyncio
import inspect
import json
import sys
from pathlib import Path
from typing import Optional

from .config import RunConfig, RunPaths
from .coordinator import CutoverController
from .model import AUTHORITY_NEW, AUTHORITY_OLD, atomic_write_json
from .publisher import WriterWorker
from .reconcile import load_truth, repair_authority, scan_all, sequence_collision_report
from .scenario import run_scenario
from .topology import measure_lag, provision_topology
from .util import get_logger

log = get_logger("cli")


def _cfg(args: argparse.Namespace) -> RunConfig:
    overrides = {}
    if getattr(args, "run_dir", None):
        overrides["run_dir"] = Path(args.run_dir)
    return RunConfig.from_env(**overrides)


async def _cmd_scenario(args: argparse.Namespace) -> int:
    cfg = _cfg(args)
    if args.warmup_s is not None:
        cfg.warmup_s = args.warmup_s
    if args.new_primary_s is not None:
        cfg.new_primary_s = args.new_primary_s
    if args.rollback_primary_s is not None:
        cfg.rollback_primary_s = args.rollback_primary_s
    if args.no_chaos:
        cfg.chaos_enabled = False
    verdict = await run_scenario(cfg)
    print(json.dumps({"ok": verdict["ok"], "verdict": verdict["run_dir"] + "/controller/verdict.json"}, indent=2))
    return 0 if verdict["ok"] else 2


async def _cmd_setup(args: argparse.Namespace) -> int:
    from .broker import Broker
    from .model import now_ms
    from .router import write_authority

    cfg = _cfg(args)
    paths = RunPaths(cfg.run_dir).ensure()
    old = await Broker(cfg.old, role="setup").connect()
    new = await Broker(cfg.new, role="setup").connect()
    try:
        await provision_topology(cfg, paths, old, new)
        write_authority(paths.authority_state, AUTHORITY_OLD, "warmup-old-authority", generation=1)
        paths.topology_ready.write_text(json.dumps({"ready_ms": now_ms()}), encoding="utf-8")
        print(json.dumps({"setup": "ok", "run_dir": str(paths.root), "topology": str(paths.topology_json)}, indent=2))
    finally:
        await old.close()
        await new.close()
    return 0


async def _cmd_writer(args: argparse.Namespace) -> int:
    cfg = _cfg(args)
    paths = RunPaths(cfg.run_dir).ensure()
    worker = WriterWorker(cfg, paths, peer=args.peer, max_lifetime_s=args.lifetime)
    stats = await worker.run()
    print(json.dumps(stats.to_dict(), indent=2))
    return 0 if stats.failed == 0 and stats.planned > 0 else 2


async def _cmd_controller(args: argparse.Namespace) -> int:
    cfg = _cfg(args)
    paths = RunPaths(cfg.run_dir).ensure()
    verdict = await CutoverController(cfg, paths).run_timeline()
    return 0 if verdict.get("ok") else 2


async def _cmd_lag(args: argparse.Namespace) -> int:
    from .broker import Broker

    cfg = _cfg(args)
    old = await Broker(cfg.old, role="lag").connect()
    new = await Broker(cfg.new, role="lag").connect()
    try:
        if args.watch:
            while True:
                sample = await measure_lag(old, new, cfg)
                print(json.dumps(sample.to_dict()), flush=True)
                await asyncio.sleep(args.interval)
        sample = await measure_lag(old, new, cfg)
        print(json.dumps(sample.to_dict(), indent=2))
        return 0 if sample.lag_ms <= cfg.lag_limit_ms else 2
    finally:
        await old.close()
        await new.close()


async def _cmd_reconcile(args: argparse.Namespace) -> int:
    from .broker import Broker

    cfg = _cfg(args)
    paths = RunPaths(cfg.run_dir).ensure()
    old = await Broker(cfg.old, role="reconcile").connect()
    new = await Broker(cfg.new, role="reconcile").connect()
    try:
        truth = load_truth(paths)
        indexes = await scan_all(cfg, old, new)
        report: dict = {
            "truth_count": len(truth),
            "index_sizes": {name: len(index.events) for name, index in indexes.items()},
        }
        if args.collisions:
            report["sequence_collisions"] = sequence_collision_report(
                indexes["mirror"], indexes["new"], cfg.collision_min
            )
        if args.repair:
            authority = args.authority or AUTHORITY_OLD
            broker = old if authority == AUTHORITY_OLD else new
            report["authority_repair"] = await repair_authority(cfg, paths, authority, indexes, set(truth), broker)
        else:
            report["missing_by_authority"] = {
                authority: sorted(set(truth) - indexes[authority].event_ids)
                for authority in (AUTHORITY_OLD, AUTHORITY_NEW)
            }
        output = json.dumps(report, indent=2, default=str)
        if args.report_out:
            atomic_write_json(Path(args.report_out), report)
            print(f"reconcile report written to {args.report_out}")
        print(output)
        if args.repair:
            return 0 if report["authority_repair"]["ok"] else 2
        missing = sum(len(v) for v in report["missing_by_authority"].values())
        return 0 if missing == 0 else 2
    finally:
        await old.close()
        await new.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m cutover.cli", description="JetStream two-domain cutover/reconcile app"
    )
    parser.add_argument("--run-dir", default=None, help="run directory (default: .cutover-run/<LAB_EXPERIMENT>)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scenario = sub.add_parser("scenario", help="run the full online cutover + rollback acceptance")
    p_scenario.add_argument("--warmup-s", type=float, default=None)
    p_scenario.add_argument("--new-primary-s", type=float, default=None)
    p_scenario.add_argument("--rollback-primary-s", type=float, default=None)
    p_scenario.add_argument("--no-chaos", action="store_true")
    p_scenario.set_defaults(func=_cmd_scenario)

    p_setup = sub.add_parser("setup", help="create streams/mirror and seed history")
    p_setup.set_defaults(func=_cmd_setup)

    p_writer = sub.add_parser("writer", help="run one writer worker (peer index)")
    p_writer.add_argument("--peer", type=int, required=True)
    p_writer.add_argument("--lifetime", type=float, default=150.0)
    p_writer.set_defaults(func=_cmd_writer)

    p_controller = sub.add_parser("controller", help="run the cutover/rollback controller timeline")
    p_controller.set_defaults(func=_cmd_controller)

    p_lag = sub.add_parser("lag", help="measure mirror time lag")
    p_lag.add_argument("--watch", action="store_true")
    p_lag.add_argument("--interval", type=float, default=0.5)
    p_lag.set_defaults(func=_cmd_lag)

    p_rec = sub.add_parser("reconcile", help="scan both brokers and reconcile business event ids")
    p_rec.add_argument("--repair", action="store_true", help="copy missing acknowledged events into the authority")
    p_rec.add_argument("--authority", choices=[AUTHORITY_OLD, AUTHORITY_NEW], default=None)
    p_rec.add_argument("--collisions", action="store_true", help="include sequence collision analysis")
    p_rec.add_argument("--report-out", default=None)
    p_rec.set_defaults(func=_cmd_reconcile)

    p_entry = sub.add_parser("lab-entry", help="multi-peer lab role dispatch")
    p_entry.set_defaults(func=lambda args: _lab_entry())

    return parser


def _lab_entry() -> int:
    from .lab_entry import main as lab_main

    return lab_main()


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = args.func(args)
        if inspect.isawaitable(result):
            return asyncio.run(result)
        return int(result)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - top-level CLI boundary
        log.exception("command failed: %s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
