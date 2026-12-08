"""One-shot worker entry points used by the acceptance orchestration.

Subcommands:
  bootstrap        create schemas on both databases and seed OLD
  writer-cutover   run the full write/cutover workload (writer role)
  keeper           hold a pinned snapshot view open (view authority)
  export           stream one view (fresh or resumed from a token) as JSONL
  negative         run the invalid-token classification matrix
  memprobe         measure per-stream memory over a large table
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine

from .config import LabConfig, load_config
from .memory import StreamMemoryMeter
from .negative import run_negative_suite
from .schema import ITEMS_TABLE, ensure_schema, seed_memory_probe
from .stream import CursorRegistry, stream_row_batches
from .tokens import Continuation, TokenError, encode_token
from .views import binding_from_record, load_view_record, wait_for_file
from .workload import run_writer_cutover


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    os.replace(tmp, path)


def cmd_bootstrap(cfg: LabConfig, args: argparse.Namespace) -> int:
    old = create_engine(cfg.url("old"), future=True)
    new = create_engine(cfg.url("new"), future=True)
    ensure_schema(old)
    ensure_schema(new)
    count = seed_items(old, cfg.seed_rows, cfg.sort_modulus) if args.seed else None
    old.dispose()
    new.dispose()
    payload = {"seed_rows": count, "ts": time.time()}
    _atomic_write_json(cfg.flag("boot.json"), payload)
    cfg.flag("boot.flag").write_text(json.dumps(payload), encoding="utf-8")
    print("BOOTSTRAP_DONE " + json.dumps(payload))
    return 0


def cmd_writer(cfg: LabConfig, args: argparse.Namespace) -> int:
    report = run_writer_cutover(cfg, log=print)
    return 0 if report.get("ok") else 1


def cmd_keeper(cfg: LabConfig, args: argparse.Namespace) -> int:
    from .views import ViewKeeper

    if args.wait_flag:
        ready = wait_for_file(Path(args.wait_flag), timeout=args.wait_timeout)
        print(f"KEEPER wait-flag {args.wait_flag} ready={ready}", flush=True)
    keepers = []
    try:
        for index, view_id in enumerate(v for v in args.views.split(",") if v):
            if index > 0 and args.stagger:
                time.sleep(args.stagger)
            keeper = ViewKeeper(cfg, args.dsn, view_id=view_id)
            binding = keeper.create()
            keepers.append(keeper)
            print(
                "KEEPER_VIEW "
                + json.dumps(
                    {
                        "view_id": binding.view_id,
                        "generation": binding.generation,
                        "snapshot_id": binding.snapshot_id,
                        "system_identifier": binding.system_identifier,
                        "fingerprint": binding.fingerprint,
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
        stop_flag = Path(args.stop_flag) if args.stop_flag else None
        deadline = time.monotonic() + args.max_seconds
        while time.monotonic() < deadline:
            if stop_flag is not None and stop_flag.exists():
                print("KEEPER_STOP_FLAG_SEEN", flush=True)
                break
            time.sleep(0.5)
    finally:
        for keeper in keepers:
            keeper.close()
    print("KEEPER_STOPPED", flush=True)
    return 0


def _resolve_path(cfg: LabConfig, value: str | None, default_name: str) -> Path | None:
    if not value:
        return None
    path = Path(value)
    if not path.is_absolute():
        path = cfg.runtime_dir / value
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def cmd_export(cfg: LabConfig, args: argparse.Namespace) -> int:
    registry = CursorRegistry()
    token_secret = cfg.token_secret
    resume_after: tuple[int, int] | None = None
    mode = "fresh"
    target_generation = args.target or "old"
    binding = None

    if args.resume_token:
        token_path = Path(args.resume_token)
        token_text = token_path.read_text(encoding="utf-8").strip()
        from .guards import validate_resume_token

        try:
            continuation, engine = validate_resume_token(cfg, target_generation, token_text)
        except TokenError as exc:
            report = {"ok": False, "stage": "token_validation", **exc.to_dict()}
            report_path = _resolve_path(cfg, args.report, "export_rejected.report.json")
            if report_path:
                _atomic_write_json(report_path, report)
            print("TOKEN_REJECTED " + json.dumps(report, ensure_ascii=False))
            return 3
        binding = continuation.binding
        resume_after = continuation.boundary()
        mode = "resume"
        print(
            "EXPORT_RESUME valid token view={} boundary={}".format(
                binding.view_id, resume_after
            ),
            flush=True,
        )
    else:
        record = load_view_record(cfg, args.view)
        binding = binding_from_record(record)
        target_generation = binding.generation
        engine = create_engine(cfg.url(target_generation), future=True)
        from .schema import db_identity

        system_identifier, _db_oid = db_identity(engine)
        if system_identifier != binding.system_identifier:
            engine.dispose()
            raise RuntimeError(
                f"view {args.view} identity drifted: record cluster "
                f"{binding.system_identifier} but target is {system_identifier}"
            )

    out_path = _resolve_path(cfg, args.out, f"{args.view or 'stream'}.jsonl")
    token_out = _resolve_path(cfg, args.token_out, None)
    tokens_log = _resolve_path(cfg, args.tokens_out, None)
    heartbeat_path = _resolve_path(cfg, args.heartbeat, None)
    report_path = _resolve_path(cfg, args.report, f"{args.view or 'stream'}.report.json")

    rows_written = 0
    batches_seen = 0
    last_key: tuple[int, int] | None = None
    stream_stats: dict[str, Any] = {}
    stats = None
    memory_dict: dict[str, Any] = {}
    try:
        with StreamMemoryMeter() as meter:
            with out_path.open("w", encoding="utf-8") as out_f:
                tokens_f = tokens_log.open("a", encoding="utf-8") if tokens_log else None
                try:
                    for batch, stats, _result in stream_row_batches(
                        engine,
                        generation=target_generation,
                        binding=binding,
                        table_name=ITEMS_TABLE,
                        batch_size=args.batch,
                        resume_after=resume_after,
                        max_rows=args.max_rows,
                        registry=registry,
                        throttle_s=args.throttle,
                    ):
                        for record in batch:
                            out_f.write(json.dumps(record, ensure_ascii=False) + "\n")
                        out_f.flush()
                        rows_written += len(batch)
                        batches_seen += 1
                        last_record = batch[-1]
                        last_key = (last_record["sort_key"], last_record["id"])
                        continuation = Continuation(
                            binding=binding,
                            last_sort_key=last_key[0],
                            last_id=last_key[1],
                            rows_delivered=stats.rows,
                            batch_no=stats.batches,
                            stream_id=stats.stream_id,
                            issued_at=time.time(),
                        )
                        token = encode_token(continuation, token_secret)
                        if tokens_f is not None:
                            tokens_f.write(
                                json.dumps(
                                    {
                                        "batch": stats.batches,
                                        "rows": stats.rows,
                                        "key": list(last_key),
                                        "token": token,
                                    },
                                    ensure_ascii=False,
                                )
                                + "\n"
                            )
                            tokens_f.flush()
                        if token_out is not None:
                            tmp = token_out.with_suffix(".token.tmp")
                            tmp.write_text(token, encoding="utf-8")
                            tmp.replace(token_out)
                        if heartbeat_path is not None:
                            _atomic_write_json(
                                heartbeat_path,
                                {
                                    "batches": stats.batches,
                                    "rows": stats.rows,
                                    "last_key": list(last_key),
                                    "physical_cursor_name": stats.physical_cursor_name,
                                    "stream_id": stats.stream_id,
                                },
                            )
                    if stats is not None:
                        stream_stats = stats.to_dict()
                finally:
                    if tokens_f is not None:
                        tokens_f.close()
        memory_dict = meter.report.to_dict()
    finally:
        engine.dispose()

    report = {
        "ok": True,
        "mode": mode,
        "view_id": binding.view_id,
        "generation": target_generation,
        "snapshot_id": binding.snapshot_id,
        "resume_after": list(resume_after) if resume_after else None,
        "out": str(out_path),
        "rows_written": rows_written,
        "batches": batches_seen,
        "last_key": list(last_key) if last_key else None,
        "stream": stream_stats,
        "memory": memory_dict,
        "cursors": registry.to_list(),
    }
    if report_path is not None:
        _atomic_write_json(report_path, report)
    print("EXPORT_DONE " + json.dumps(report, ensure_ascii=False))
    return 0


def cmd_negative(cfg: LabConfig, args: argparse.Namespace) -> int:
    report = run_negative_suite(cfg, collision_token_path=args.collision_token, log=print)
    print("NEGATIVE_SUMMARY " + json.dumps({"ok": report["ok"], "cases": len(report["cases"])}, ensure_ascii=False))
    return 0 if report["ok"] else 1


def cmd_memprobe(cfg: LabConfig, args: argparse.Namespace) -> int:
    engine = create_engine(cfg.url(args.target), future=True)
    try:
        seeded = seed_memory_probe(engine, args.rows)
        registry = CursorRegistry()
        with StreamMemoryMeter() as meter:
            count = 0
            for batch, stats, _result in stream_row_batches(
                engine,
                generation="memprobe",
                binding=None,
                table_name="cutover_mem_probe",
                batch_size=args.batch,
                registry=registry,
            ):
                count += len(batch)
        mem = meter.report.to_dict()
        report = {
            "ok": count == seeded and mem["within_limit"],
            "seeded_rows": seeded,
            "streamed_rows": count,
            "batch_size": args.batch,
            "memory": mem,
            "cursors": registry.to_list(),
            "limit_mib": 12,
        }
        _atomic_write_json(cfg.runtime_dir / "memprobe_report.json", report)
        print("MEM_REPORT " + json.dumps(report["memory"], ensure_ascii=False))
        print("MEMPROBE_DONE " + json.dumps({"ok": report["ok"], "streamed": count}, ensure_ascii=False))
        return 0 if report["ok"] else 1
    finally:
        engine.dispose()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cutover_lab.worker")
    parser.add_argument("--runtime", default=None, help="shared runtime directory")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("bootstrap")

    sub.add_parser("writer-cutover")

    p_keep = sub.add_parser("keeper")
    p_keep.add_argument("--dsn", choices=["old", "new"], required=True)
    p_keep.add_argument("--views", required=True, help="comma-separated view ids")
    p_keep.add_argument("--stagger", type=float, default=0.0)
    p_keep.add_argument("--wait-flag", default=None)
    p_keep.add_argument("--wait-timeout", type=float, default=120.0)
    p_keep.add_argument("--stop-flag", default=None)
    p_keep.add_argument("--max-seconds", type=float, default=220.0)

    p_exp = sub.add_parser("export")
    p_exp.add_argument("--view", default=None)
    p_exp.add_argument("--target", choices=["old", "new"], default=None)
    p_exp.add_argument("--out", required=True)
    p_exp.add_argument("--token-out", default=None)
    p_exp.add_argument("--tokens-out", default=None)
    p_exp.add_argument("--resume-token", default=None)
    p_exp.add_argument("--heartbeat", default=None)
    p_exp.add_argument("--report", default=None)
    p_exp.add_argument("--max-rows", type=int, default=None)
    p_exp.add_argument("--batch", type=int, default=512)
    p_exp.add_argument("--throttle", type=float, default=0.0)

    p_neg = sub.add_parser("negative")
    p_neg.add_argument("--collision-token", default=None)

    p_mem = sub.add_parser("memprobe")
    p_mem.add_argument("--target", choices=["old", "new"], default="old")
    p_mem.add_argument("--rows", type=int, default=100_000)
    p_mem.add_argument("--batch", type=int, default=512)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(args.runtime)
    handlers = {
        "bootstrap": cmd_bootstrap,
        "writer-cutover": cmd_writer,
        "keeper": cmd_keeper,
        "export": cmd_export,
        "negative": cmd_negative,
        "memprobe": cmd_memprobe,
    }
    return handlers[args.command](cfg, args)


if __name__ == "__main__":
    sys.exit(main())
