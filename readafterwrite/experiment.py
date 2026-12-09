"""End-to-end cutover drill for confirmed-write read visibility (T13).

Runs the full story against two independent PostgreSQL instances:

1. continuous pressure writes on BOTH ends plus a measured small-query reader
   fleet;
2. customer confirmations on the old authority, immediate read-your-writes;
3. cutover old -> new while the new side has no copy yet: the confirmed
   numbers report explicit WAITING (never empty / never stale-as-answer);
4. version-gated catch-up resolves every WAITING receipt to READY with at
   least the confirmed version;
5. a deliberate older-generation row on the read side is blocked by the
   version gate (the "reads an older version later" regression);
6. switch-back new -> old and a second re-cut, with bidirectional catch-up;
7. side-by-side terminal evidence of actual per-instance transaction
   visibility and the call receipts, plus write-failure and read-P99 metrics.

Exit code is 0 only when every invariant holds and the read P99 SLO is met.

Examples
--------
Against the official Linux lab (LAB_OLD_HOST/LAB_NEW_HOST are set by lab.py):

    python -m readafterwrite.experiment --quick

Against explicit DSNs:

    T13_OLD_DSN=postgresql://lab:lab@old:5432/lab \\
    T13_NEW_DSN=postgresql://lab:lab@new:5432/lab \\
    python -m readafterwrite.experiment --json-out t13-report.json

Offline orchestration check with the in-memory twin backend:

    python -m readafterwrite.experiment --backend memory --quick
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import random
import sys
import time
from dataclasses import asdict
from typing import Any, Optional

from .core import GateStatus, Side, WaitReason
from .gateway import ReadAfterWriteGateway
from .store import MemorySideStore, SideStore, resolve_dsn

MARK = "T13"


def log(section: str, message: str = "") -> None:
    print(f"{MARK}_{section} {message}".rstrip(), flush=True)


def percentile_ms(samples: list[float], percentile: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    rank = max(1, math.ceil(len(ordered) * percentile))
    return ordered[min(rank, len(ordered)) - 1]


class Drill:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.run_id = args.run_id or os.environ.get("T13_RUN_ID") or (
            os.environ.get("LAB_EXPERIMENT")
            and f"{os.environ['LAB_EXPERIMENT']}-p{os.environ.get('LAB_PEER', '0')}"
        ) or f"local-{os.getpid()}-{int(time.time())}"
        self.violations: list[str] = []
        self.write_total = 0
        self.write_failures = 0
        self.read_errors = 0
        self.read_latency_ms: list[float] = []
        self.receipts: list[dict[str, Any]] = []
        self.waiting_absent = 0
        self.waiting_behind = 0
        self.waiting_resolved = 0
        self.stale_blocked = 0
        self.cutovers: list[dict[str, Any]] = []
        self.known_numbers: list[str] = []
        self._stop_load: Optional[asyncio.Event] = None

    # ------------------------------------------------------------- assertions
    def check(self, condition: bool, label: str, detail: str = "") -> bool:
        if condition:
            log("ASSERT_OK", f"{label} {detail}".strip())
            return True
        self.violations.append(f"{label} {detail}".strip())
        log("ASSERT_FAIL", f"{label} {detail}".strip())
        return False

    # --------------------------------------------------------------- loading
    async def pressure_lane(self, lane: int, side: Side) -> None:
        store = self.gw.store(side)
        iteration = 0
        while not self._stop_load.is_set():
            self.write_total += 1
            try:
                await store.record_pressure(lane, f"pressure-{self.run_id}-{iteration}")
                if iteration % 12 == 0:
                    await store.bump_progress(pressure=1)
            except Exception as exc:  # noqa: BLE001 - count healthy-write failures
                self.write_failures += 1
                log("WRITE_ERROR", f"lane={lane} side={side.value} {type(exc).__name__}: {exc}")
            iteration += 1
            await asyncio.sleep(self.args.pressure_interval)

    async def reader_fleet(self, reader_id: int) -> None:
        rng = random.Random(1337 + reader_id)
        while not self._stop_load.is_set():
            if self.known_numbers and rng.random() < 0.92:
                number = rng.choice(self.known_numbers)
            else:
                number = f"{self.run_id}-nonexistent-{reader_id}-{rng.randrange(10**6)}"
            start = time.perf_counter()
            try:
                decision = await self.gw.query(number)
                elapsed = (time.perf_counter() - start) * 1000.0
                self.read_latency_ms.append(elapsed)
                if decision.status is GateStatus.WAITING and decision.reason.value == "absent":
                    # Nonexistent keys are expected to be explicit WAITING too.
                    pass
            except Exception as exc:  # noqa: BLE001
                self.read_errors += 1
                log("READ_ERROR", f"reader={reader_id} {type(exc).__name__}: {exc}")
            await asyncio.sleep(self.args.read_interval)

    async def start_load(self) -> list[asyncio.Task]:
        self._stop_load = asyncio.Event()
        tasks: list[asyncio.Task] = []
        lanes = self.args.pressure_lanes
        for lane in range(lanes):
            side = Side.OLD if lane % 2 == 0 else Side.NEW
            tasks.append(asyncio.create_task(self.pressure_lane(lane, side), name=f"pressure-{lane}"))
        for reader in range(self.args.readers):
            tasks.append(asyncio.create_task(self.reader_fleet(reader), name=f"reader-{reader}"))
        return tasks

    async def stop_load(self, tasks: list[asyncio.Task]) -> None:
        assert self._stop_load is not None
        self._stop_load.set()
        await asyncio.gather(*tasks, return_exceptions=True)

    # -------------------------------------------------------------- helpers
    async def confirm(self, tag: str, index: int, *, side: Optional[Side] = None,
                      version: Optional[int] = None,
                      payload: Optional[str] = None) -> Any:
        number = f"{self.run_id}-{tag}-{index:04d}"
        self.write_total += 1
        receipt = await self.gw.confirm(
            number,
            payload=payload or f"{tag}-payload-{index}",
            side=side,
            version=version,
        )
        self.receipts.append({
            "number": receipt.number,
            "version": receipt.version,
            "origin": receipt.origin.value,
            "xid": receipt.xid,
            "seq": receipt.seq,
        })
        self.known_numbers.append(number)
        log("RECEIPT", f"number={receipt.number} v{receipt.version} "
                       f"origin={receipt.origin.value} xid={receipt.xid} seq={receipt.seq}")
        return receipt

    async def assert_ready_on(self, receipt: Any, side: Side, *, timeout: float = 20.0) -> Any:
        decision = await self.gw.wait_ready(
            receipt.number,
            timeout=timeout,
            interval=0.01,
            target=side,
            required_version=receipt.version,
        )
        if decision.status is GateStatus.READY:
            self.waiting_resolved += 1
        return decision

    async def report_table(self, sample_numbers: list[str]) -> None:
        lines = []
        for number in sample_numbers:
            receipt = self.gw.ledger.get(number)
            views = await self.gw.inspect(number)
            evidence = {
                side: await self.gw.store(side).evidence()
                for side in (Side.OLD, Side.NEW)
            }

            def fmt_view(side: Side) -> str:
                view = views[side]
                ev = evidence[side]
                if not view.present:
                    return (f"{side.value}:ABSENT snap_xid={ev.get('snapshot_xid')} "
                            f"local_lsn={ev.get('lsn')}")
                return (
                    f"{side.value}:v{view.version}/xid={view.xid}/seq={view.seq} "
                    f"origin={view.origin.value if view.origin else '?'} "
                    f"local_lsn={ev.get('lsn')} rows={ev.get('total_versions')}"
                )

            routed = await self.gw.query(number)
            receipt_text = (
                f"receipt=v{receipt.version}@{receipt.origin.value}(xid={receipt.xid})"
                if receipt else "receipt=discovered"
            )
            lines.append(
                f"{number} | {receipt_text} | {fmt_view(Side.OLD)} | "
                f"{fmt_view(Side.NEW)} | gate={routed.status.value}/"
                f"{routed.reason.value} req=v{routed.required_version} "
                f"obs={routed.observed_version}"
            )
        for line in lines:
            print(f"{MARK}_VISIBILITY {line}", flush=True)
        log("TABLE_END", f"samples={len(lines)}")

    # ----------------------------------------------------------------- main
    async def run(self) -> int:
        args = self.args
        log("START", f"backend={args.backend} run_id={self.run_id} quick={args.quick}")

        if args.backend == "memory":
            self.gw = ReadAfterWriteGateway.memory()
            await self.gw.install_schema()
        else:
            dsn_old = args.dsn_old or resolve_dsn(Side.OLD)
            dsn_new = args.dsn_new or resolve_dsn(Side.NEW)
            log("DSN", f"old={self._redact(dsn_old)} new={self._redact(dsn_new)}")
            old_store = await SideStore(
                Side.OLD, dsn_old, min_size=args.pool_min, max_size=args.pool_max
            ).connect()
            new_store = await SideStore(
                Side.NEW, dsn_new, min_size=args.pool_min, max_size=args.pool_max
            ).connect()
            self.gw = ReadAfterWriteGateway(old_store, new_store)
            await self.gw.install_schema()

        load_tasks = await self.start_load()
        try:
            n_a = 24 if args.quick else 48
            n_b = 12 if args.quick else 24
            n_c = 12 if args.quick else 24
            n_d = 12 if args.quick else 24

            # Phase 1: steady writes on the OLD authority; read-your-writes.
            log("PHASE", "1 steady old authority + read-your-writes")
            receipts_a = []
            for i in range(n_a):
                receipt = await self.confirm("A", i)
                receipts_a.append(receipt)
                decision = await self.gw.query(receipt.number, target=Side.OLD)
                self.check(
                    decision.is_ready and decision.observed_version >= receipt.version,
                    "phase1_read_own_write",
                    f"{receipt.number} {decision.status.value}/{decision.reason.value}",
                )

            # Phase 2: a confirmed OLD number is not yet visible on NEW.
            log("PHASE", "2 confirmed on old, query routed to untouched new -> WAITING")
            lag = await self.confirm("LAG", 0)
            lag_decision = await self.gw.query(lag.number, target=Side.NEW)
            if lag_decision.status is GateStatus.WAITING and lag_decision.reason.value == "absent":
                self.waiting_absent += 1
            self.check(
                lag_decision.status is GateStatus.WAITING
                and lag_decision.reason is WaitReason.ABSENT,
                "phase2_explicit_waiting_not_empty",
                f"{lag.number} -> {lag_decision.status.value}/{lag_decision.reason.value}",
            )
            early_a = await self.gw.query(receipts_a[0].number, target=Side.NEW)
            self.check(
                early_a.status is GateStatus.WAITING,
                "phase2_other_confirmed_also_waiting",
                f"{receipts_a[0].number} -> {early_a.status.value}/{early_a.reason.value}",
            )

            # Phase 3: cutover to NEW (no copy yet), then catch-up loop.
            log("PHASE", "3 cutover old->new under continuous load, then version-gated catch-up")
            generation = await self.gw.cutover(
                Side.NEW, note="drill-cut-to-new", copy_once=False
            )
            self.cutovers.append({"generation": generation, "target": "new", "phase": 3})
            self.check(self.gw.state.write_side is Side.NEW, "phase3_routing_flips_to_new",
                       f"generation={generation}")
            immediately = await self.gw.query(lag.number, target=Side.NEW)
            self.check(immediately.status is GateStatus.WAITING,
                       "phase3_still_waiting_right_after_flip",
                       f"{lag.number} {immediately.reason.value}")

            repl_old_new = await self.gw.replicate_forever(
                Side.OLD, Side.NEW, interval=0.02, name="catchup-old-new-p3"
            )

            # Writes now land on NEW (the new authority), still under load.
            receipts_b = []
            for i in range(n_b):
                receipt = await self.confirm("B", i, side=Side.NEW)
                receipts_b.append(receipt)
                decision = await self.gw.query(receipt.number, target=Side.NEW)
                self.check(decision.is_ready, "phase3_new_authority_readable",
                           f"{receipt.number} {decision.status.value}")

            # Every OLD-origin receipt must become READY on NEW with >= version.
            for receipt in [*receipts_a, lag]:
                resolved = await self.assert_ready_on(receipt, Side.NEW, timeout=25.0)
                self.check(
                    resolved.is_ready and resolved.observed_version >= receipt.version,
                    "phase3_confirmed_eventually_visible_on_new",
                    f"{receipt.number} req=v{receipt.version} obs=v{resolved.observed_version}",
                )
            self.check(self.waiting_resolved >= len(receipts_a) + 1,
                       "phase3_waiting_transitions_recorded",
                       f"resolved={self.waiting_resolved}")

            # Phase 4: stale older generation must not satisfy a newer receipt.
            log("PHASE", "4 stale-generation regression is gated to WAITING")
            stale = f"{self.run_id}-STALE-0000"
            stale_v1 = await self.gw.confirm_version(
                stale, 1, "stale-v1-older-payload", side=Side.OLD
            )
            await self.gw.replicate_once(Side.OLD, Side.NEW)
            d_v1 = await self.gw.query(stale, target=Side.NEW, required_version=1)
            self.check(d_v1.is_ready and d_v1.observed_version == 1,
                       "phase4_v1_copied_and_visible", str(d_v1.observed_version))

            stale_v2 = await self.gw.confirm_version(
                stale, 2, "stale-v2-NEWER-confirmed-payload", side=Side.OLD
            )
            d_stale = await self.gw.query(stale, target=Side.NEW, required_version=2)
            if (d_stale.status is GateStatus.WAITING
                    and d_stale.reason.value == "behind_generation"):
                self.waiting_behind += 1
                self.stale_blocked += 1
            self.check(
                d_stale.status is GateStatus.WAITING
                and d_stale.reason is WaitReason.BEHIND
                and d_stale.observed_version == 1
                and d_stale.row is not None
                and d_stale.row.get("payload") == "stale-v1-older-payload",
                "phase4_old_version_not_served_as_new",
                f"status={d_stale.status.value} reason={d_stale.reason.value} "
                f"obs=v{d_stale.observed_version} payload={d_stale.row.get('payload') if d_stale.row else None}",
            )
            strict_customer = await self.gw.customer_read(stale, allow_origin_fallback=False)
            self.check(not strict_customer.delivered
                       and strict_customer.status is GateStatus.WAITING,
                       "phase4_customer_gets_explicit_waiting",
                       strict_customer.summary().__str__())
            fallback_customer = await self.gw.customer_read(stale, allow_origin_fallback=True)
            self.check(
                fallback_customer.delivered and fallback_customer.served_side is Side.OLD
                and fallback_customer.routed.reason is WaitReason.BEHIND,
                "phase4_origin_fallback_honest_about_lag",
                f"served={fallback_customer.served_side} routed={fallback_customer.routed.reason.value}",
            )
            views = await self.gw.inspect(stale)
            self.check(
                views[Side.OLD].version == 2 and views[Side.NEW].version == 1,
                "phase4_dual_side_status_truthful",
                f"old=v{views[Side.OLD].version} new=v{views[Side.NEW].version}",
            )
            await self.gw.replicate_once(Side.OLD, Side.NEW)
            d_v2 = await self.gw.wait_ready(stale, target=Side.NEW,
                                            required_version=2, timeout=10.0)
            self.check(
                d_v2.is_ready and d_v2.observed_version == 2
                and d_v2.row is not None
                and d_v2.row.get("payload") == "stale-v2-NEWER-confirmed-payload",
                "phase4_new_version_then_visible",
                f"obs=v{d_v2.observed_version}",
            )

            # Phase 5: switch back to OLD and re-cut to NEW under load.
            log("PHASE", "5 switch back new->old and re-cut old->new with bidirectional catch-up")
            gen_back = await self.gw.cutover(Side.OLD, note="switch-back-to-old")
            self.cutovers.append({"generation": gen_back, "target": "old", "phase": 5})
            repl_new_old = await self.gw.replicate_forever(
                Side.NEW, Side.OLD, interval=0.02, name="catchup-new-old-p5"
            )
            receipts_c = []
            for i in range(n_c):
                receipt = await self.confirm("C", i, side=Side.OLD)
                receipts_c.append(receipt)
                decision = await self.gw.query(receipt.number, target=Side.OLD)
                self.check(decision.is_ready, "phase5_old_authority_after_switchback",
                           f"{receipt.number} {decision.status.value}")

            # Everything confirmed so far must resolve on OLD after NEW->OLD copy.
            for receipt in [*receipts_b, stale_v2, *receipts_c]:
                resolved = await self.assert_ready_on(receipt, Side.OLD, timeout=25.0)
                self.check(
                    resolved.is_ready and resolved.observed_version >= receipt.version,
                    "phase5_all_receipts_visible_on_old",
                    f"{receipt.number} req=v{receipt.version} obs=v{resolved.observed_version}",
                )

            gen_recut = await self.gw.cutover(Side.NEW, note="re-cut-to-new")
            self.cutovers.append({"generation": gen_recut, "target": "new", "phase": 5})
            receipts_d = []
            for i in range(n_d):
                receipt = await self.confirm("D", i, side=Side.NEW)
                receipts_d.append(receipt)
                decision = await self.gw.query(receipt.number, target=Side.NEW)
                self.check(decision.is_ready, "phase5_new_authority_after_recut",
                           f"{receipt.number} {decision.status.value}")

            all_receipts = [*receipts_a, lag, *receipts_b, stale_v2,
                             *receipts_c, *receipts_d]
            await self.gw.replicate_once(Side.OLD, Side.NEW)
            await self.gw.replicate_once(Side.NEW, Side.OLD)
            for receipt in all_receipts:
                current_side = self.gw.state.read_side
                resolved = await self.assert_ready_on(receipt, current_side, timeout=25.0)
                self.check(
                    resolved.is_ready and resolved.observed_version >= receipt.version,
                    "phase5_final_read_side_satisfies_every_receipt",
                    f"{receipt.number} side={current_side.value} "
                    f"req=v{receipt.version} obs=v{resolved.observed_version}",
                )

            sample_numbers = [
                receipts_a[0].number,
                receipts_a[-1].number,
                lag.number,
                stale,
                receipts_b[0].number,
                receipts_c[0].number,
                receipts_d[0].number,
            ]
            await self.report_table(sample_numbers)

            # Let the reader fleet accumulate a clean sample window under load.
            await asyncio.sleep(self.args.sample_settle)
        finally:
            await self.stop_load(load_tasks)
            await self.gw.aclose()

        # ------------------------------------------------------------- metrics
        samples = self.read_latency_ms
        p50 = percentile_ms(samples, 0.50)
        p95 = percentile_ms(samples, 0.95)
        p99 = percentile_ms(samples, 0.99)
        metrics = {
            "backend": args.backend,
            "run_id": self.run_id,
            "write_total": self.write_total,
            "write_failures": self.write_failures,
            "read_errors": self.read_errors,
            "read_samples": len(samples),
            "read_p50_ms": round(p50, 3),
            "read_p95_ms": round(p95, 3),
            "read_p99_ms": round(p99, 3),
            "p99_limit_ms": args.p99_limit,
            "waiting_absent_observed": self.waiting_absent,
            "waiting_behind_observed": self.waiting_behind,
            "waiting_resolved": self.waiting_resolved,
            "stale_generations_blocked": self.stale_blocked,
            "cutovers": self.cutovers,
            "receipt_count": len(self.receipts),
            "violations": self.violations,
        }
        print(f"{MARK}_METRICS {json.dumps(metrics, ensure_ascii=False)}", flush=True)
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as handle:
                json.dump({"metrics": metrics, "receipts": self.receipts},
                          handle, ensure_ascii=False, indent=2)
            log("JSON_OUT", args.json_out)

        slo_ok = args.backend == "memory" or p99 < args.p99_limit
        healthy_writes = self.write_failures == 0
        all_invariants = not self.violations
        verdict = "PASS" if (slo_ok and healthy_writes and all_invariants
                             and self.read_errors == 0) else "FAIL"
        log("VERDICT", f"{verdict} write_failures={self.write_failures} "
                       f"read_errors={self.read_errors} p99={p99:.3f}ms "
                       f"slo_ok={slo_ok} violations={len(self.violations)}")
        if verdict == "FAIL":
            for violation in self.violations:
                log("VIOLATION", violation)
            return 1
        return 0

    @staticmethod
    def _redact(dsn: str) -> str:
        if "@" not in dsn:
            return dsn
        scheme, rest = dsn.split("://", 1)
        cred, host = rest.split("@", 1)
        user = cred.split(":", 1)[0]
        return f"{scheme}://{user}:***@{host}"




def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="T13 confirmed-write read-visibility cutover drill"
    )
    parser.add_argument("--backend", choices=("pg", "memory"), default="pg")
    parser.add_argument("--dsn-old", default=None)
    parser.add_argument("--dsn-new", default=None)
    parser.add_argument("--quick", action="store_true",
                        help="shorter workload for fixture smoke runs")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--json-out", default=None)
    parser.add_argument("--p99-limit", type=float, default=65.0)
    parser.add_argument("--pressure-lanes", type=int, default=4)
    parser.add_argument("--readers", type=int, default=3)
    parser.add_argument("--pressure-interval", type=float, default=0.004)
    parser.add_argument("--read-interval", type=float, default=0.002)
    parser.add_argument("--sample-settle", type=float, default=3.0)
    parser.add_argument("--pool-min", type=int, default=2)
    parser.add_argument("--pool-max", type=int, default=16)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
    args = build_parser().parse_args(argv)
    drill = Drill(args)
    try:
        return asyncio.run(drill.run())
    except KeyboardInterrupt:
        log("INTERRUPT", "stopped")
        return 130
    except Exception as exc:  # noqa: BLE001 - surface a clear failure receipt
        log("FATAL", f"{type(exc).__name__}: {exc}")
        raise


if __name__ == "__main__":
    raise SystemExit(main())
