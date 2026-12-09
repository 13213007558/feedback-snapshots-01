"""End-to-end incident replay and acceptance drill.

Run with::

    python -m device_audit.drill [--workdir DIR] [--quiet]

The script replays the FB-20261209-SS-R01 incident in one process:

1. public + permanent standing audit are live for two device groups;
2. a scoped temporary audit is enabled for exactly one group;
3. traffic is flooded from several threads while the scope is revoked in the
   middle of the backlog, then enabled/revoked a second time (round trip);
4. all three destinations are reconciled by real sequence numbers;
5. one output is slowed and query latency P99 is compared against baseline.

It prints a human-readable evidence report and exits non-zero if any acceptance
invariant is violated.  ``run_drill()`` returns the same structured result for
the pytest suite and independent probes.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .service import (
    DEST_PUBLIC,
    DEST_STANDING,
    DEST_TEMP,
    DeviceAuditService,
)
from .sinks import parse_audit_line

GROUP_ALPHA = "device-group-alpha"
GROUP_BETA = "device-group-beta"
TARGET_GROUP = GROUP_ALPHA
OTHER_GROUP = GROUP_BETA
BOTH_GROUPS = (GROUP_ALPHA, GROUP_BETA)

P99_BUDGET_DELTA_MS = 15.0


def percentile_ms(samples_ms: List[float], percentile: float = 99.0) -> float:
    if not samples_ms:
        return 0.0
    ordered = sorted(samples_ms)
    index = int(round((percentile / 100.0) * (len(ordered) - 1)))
    return ordered[min(index, len(ordered) - 1)]


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class DrillResult:
    ok: bool
    workdir: str
    pid: int
    checks: List[Check] = field(default_factory=list)
    report: Optional[dict] = None
    sla: Dict[str, float] = field(default_factory=dict)
    counts: Dict[str, int] = field(default_factory=dict)
    elapsed_s: float = 0.0

    def print_report(self, stream=sys.stdout) -> None:
        def emit(line=""):
            print(line, file=stream)

        emit("=" * 72)
        emit("Device-group temporary audit drill  (FB-20261209-SS-R01)")
        emit("PID=%s  workdir=%s  elapsed=%.2fs" % (self.pid, self.workdir, self.elapsed_s))
        emit("-" * 72)
        for check in self.checks:
            mark = "PASS" if check.ok else "FAIL"
            emit("[%s] %s%s" % (mark, check.name, (" -- " + check.detail) if check.detail else ""))
        if self.report:
            emit("-" * 72)
            emit("Reconciliation: accepted=%s ok=%s" % (self.report["accepted_total"], self.report["ok"]))
            for name, dest in self.report["destinations"].items():
                emit(
                    "  %-9s expected=%-4d delivered=%-4d missing=%s extra=%s "
                    "duplicates=%s cross_group=%s rule_mismatch=%s"
                    % (
                        name,
                        dest["expected"],
                        dest["delivered"],
                        len(dest["missing"]),
                        len(dest["extra"]),
                        len(dest["duplicates"]),
                        len(dest["cross_group"]),
                        len(dest["rule_mismatch"]),
                    )
                )
            for group, seq_info in self.report["group_sequences"].items():
                accepted = seq_info.get("accepted") or []
                if len(accepted) > 12:
                    shown = "%s ... %s (%d total)" % (accepted[:4], accepted[-4:], len(accepted))
                else:
                    shown = str(accepted)
                emit("  sequence %-22s contiguous=%s accepted=%s" % (
                    group, seq_info.get("contiguous"), shown
                ))
        if self.sla:
            emit("-" * 72)
            emit(
                "Query P99 baseline=%.3fms slow=%s=%.3fms delta=%.3fms (budget +%.0fms)"
                % (
                    self.sla.get("p99_baseline_ms", 0.0),
                    self.sla.get("slow_destination", "-"),
                    self.sla.get("p99_slow_ms", 0.0),
                    self.sla.get("p99_delta_ms", 0.0),
                    P99_BUDGET_DELTA_MS,
                )
            )
        emit("=" * 72)
        emit("DRILL RESULT: %s" % ("PASS" if self.ok else "FAIL"))


class ProducerThread(threading.Thread):
    def __init__(self, service: DeviceAuditService, *, rounds: int, offset: int,
                 groups: Tuple[str, ...] = BOTH_GROUPS, stop_after: Optional[threading.Event] = None):
        super().__init__(name="audit-producer-%d" % offset, daemon=True)
        self.service = service
        self.rounds = rounds
        self.offset = offset
        self.groups = groups
        self.stop_after = stop_after
        self.errors: List[BaseException] = []
        self.accepted = 0

    def run(self) -> None:
        try:
            for index in range(self.rounds):
                if self.stop_after is not None and self.stop_after.is_set():
                    break
                group = self.groups[(index + self.offset) % len(self.groups)]
                self.service.accept(group, "drill request thread=%d index=%d" % (self.offset, index))
                self.accepted += 1
        except BaseException as exc:  # captured and asserted by the drill
            self.errors.append(exc)


def _run_query_benchmark(service: DeviceAuditService, rounds: int) -> Tuple[List[float], int]:
    samples: List[float] = []
    successes = 0
    for _ in range(rounds):
        start = time.perf_counter()
        result = service.query(destination=DEST_PUBLIC)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        samples.append(elapsed_ms)
        if result.count >= 0:
            successes += 1
    return samples, successes


def _verify_jsonl_files(service: DeviceAuditService, workdir: Path, checks: List[Check]) -> None:
    for destination in (DEST_PUBLIC, DEST_STANDING, DEST_TEMP):
        path = workdir / ("%s.jsonl" % destination)
        if not path.exists():
            if destination == DEST_TEMP:
                continue
            checks.append(Check("jsonl:%s exists" % destination, False, str(path)))
            continue
        lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        parsed_ids = []
        parse_error = None
        for line in lines:
            try:
                parsed = parse_audit_line(line)
                parsed_ids.append(parsed["request_id"])
            except Exception as exc:  # noqa: BLE001
                parse_error = repr(exc)
                break
        ledger_ids = {
            e.request_id for e in service.query(destination=destination).entries
        }
        file_ids = set(parsed_ids)
        checks.append(
            Check(
                "jsonl:%s lines match ledger" % destination,
                parse_error is None and file_ids == ledger_ids and len(parsed_ids) == len(lines),
                "lines=%d parsed=%d ledger=%d error=%s"
                % (len(lines), len(parsed_ids), len(ledger_ids), parse_error),
            )
        )
        if destination == DEST_TEMP:
            bad_groups = {
                parse_audit_line(line)["group"]
                for line in lines
                if line.strip()
                and parse_audit_line(line)["group"] != TARGET_GROUP
            }
            checks.append(
                Check(
                    "jsonl:temp contains only target group %s" % TARGET_GROUP,
                    not bad_groups,
                    "foreign_groups=%s" % sorted(bad_groups),
                )
            )


def run_drill(
    workdir: Optional[str] = None,
    *,
    query_rounds: int = 300,
    producer_threads: int = 4,
    per_thread_rounds: int = 24,
    verbose: bool = True,
) -> DrillResult:
    started = time.monotonic()
    checks: List[Check] = []
    workdir_path = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="device-audit-drill-"))
    workdir_path.mkdir(parents=True, exist_ok=True)

    service = DeviceAuditService(
        state_dir=workdir_path,
        standing_groups=BOTH_GROUPS,
        sink_delays={DEST_TEMP: 0.002},
    )
    pid0 = os.getpid()
    sla: Dict[str, float] = {}
    flood_threads: List[ProducerThread] = []
    try:
        # Phase 1 -- baseline traffic before any temporary audit exists.
        for index in range(10):
            service.accept(GROUP_ALPHA, "baseline alpha %d" % index)
            service.accept(GROUP_BETA, "baseline beta %d" % index)
        service.drain()
        checks.append(Check("baseline public/standing complete", service.reconcile().ok))

        # Phase 2 -- enable scoped temp audit, flood with backlog, revoke mid-flood.
        scope = service.enable_temporary_audit(TARGET_GROUP)
        checks.append(
            Check("enable temp affects same PID", scope.pid == pid0, "scope_pid=%s pid=%s" % (scope.pid, pid0))
        )

        producers = [
            ProducerThread(service, rounds=per_thread_rounds, offset=index)
            for index in range(producer_threads)
        ]
        for thread in producers:
            thread.start()

        # Wait until a backlog of accepts exists, then switch scope while the
        # producers are still submitting (the core "switch with backlog" case).
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and service.acceptance.total < 30:
            time.sleep(0.005)
        time.sleep(0.05)
        revocation = service.revoke_temporary_audit()
        checks.append(
            Check(
                "revoke drains temp in same PID",
                revocation is not None and revocation.pid == pid0 and revocation.drained,
                str(revocation),
            )
        )
        for thread in producers:
            thread.join(timeout=30.0)
        flood_threads.extend(producers)
        producer_errors = [exc for thread in producers for exc in thread.errors]
        checks.append(Check("concurrent producers had no errors", not producer_errors, repr(producer_errors[:2])))
        checks.append(Check("all phase-2 producers finished", all(not t.is_alive() for t in producers)))

        # Phase 3 -- second round trip in the same PID with a slow temp sink.
        scope2 = service.enable_temporary_audit(TARGET_GROUP)
        for index in range(20):
            service.accept(GROUP_ALPHA, "round2 alpha %d" % index)
            service.accept(GROUP_BETA, "round2 beta %d" % index)
        revocation2 = service.revoke_temporary_audit()
        checks.append(
            Check(
                "second enable/revoke round trip same PID",
                scope2.pid == pid0 and revocation2 is not None and revocation2.pid == pid0,
                "v=%s->%s" % (scope2.rule_version, revocation2.rule_version if revocation2 else None),
            )
        )
        service.drain()

        # Phase 4 -- strict reconciliation and file evidence.
        report = service.reconcile()
        report_dict = report.to_dict()
        checks.append(Check("reconciliation ok after switches", report.ok, _failure_summary(report_dict)))
        temp_report = report.destinations[DEST_TEMP]
        checks.append(
            Check(
                "temp collected every planned target copy (no missing/extra/dup)",
                temp_report.ok and temp_report.expected > 0,
                "expected=%d delivered=%d missing=%s extra=%s dup=%s"
                % (temp_report.expected, temp_report.delivered, temp_report.missing[:5],
                   temp_report.extra[:5], temp_report.duplicates[:5]),
            )
        )
        temp_entries = service.query(destination=DEST_TEMP).entries
        foreign = sorted({e.group for e in temp_entries if e.group != TARGET_GROUP})
        checks.append(Check("temp never contains the other group", not foreign, "foreign=%s" % foreign))
        for destination in (DEST_PUBLIC, DEST_STANDING):
            dest_report = report.destinations[destination]
            checks.append(
                Check(
                    "%s complete for both groups" % destination,
                    dest_report.ok and dest_report.delivered == report.accepted_total,
                    "delivered=%d accepted=%d" % (dest_report.delivered, report.accepted_total),
                )
            )
        checks.append(Check("PID unchanged across whole drill", service.pid == pid0))
        _verify_jsonl_files(service, workdir_path, checks)

        # Phase 5 -- query SLA while one output is slow.
        baseline_samples, baseline_success = _run_query_benchmark(service, query_rounds)
        p99_baseline = percentile_ms(baseline_samples)

        service.set_output_delay(DEST_PUBLIC, 0.020)
        slow_flood = ProducerThread(
            service, rounds=120, offset=99, groups=BOTH_GROUPS
        )
        slow_flood.start()
        time.sleep(0.05)
        slow_samples, slow_success = _run_query_benchmark(service, query_rounds)
        p99_slow = percentile_ms(slow_samples)
        slow_flood.join(timeout=30.0)
        service.set_output_delay(DEST_PUBLIC, 0.0)
        service.drain(timeout=30.0)

        sla.update(
            p99_baseline_ms=p99_baseline,
            p99_slow_ms=p99_slow,
            p99_delta_ms=max(0.0, p99_slow - p99_baseline),
            slow_destination=DEST_PUBLIC,
            query_rounds=query_rounds,
            query_success_baseline=baseline_success,
            query_success_slow=slow_success,
            slow_flood_errors=len(slow_flood.errors),
        )
        checks.append(
            Check(
                "queries 100% successful under slow output",
                slow_success == query_rounds and baseline_success == query_rounds
                and not slow_flood.errors,
                "baseline=%d/%d slow=%d/%d flood_errors=%d"
                % (baseline_success, query_rounds, slow_success, query_rounds, len(slow_flood.errors)),
            )
        )
        checks.append(
            Check(
                "P99 query overhead <= %.0fms under slow output" % P99_BUDGET_DELTA_MS,
                sla["p99_delta_ms"] <= P99_BUDGET_DELTA_MS,
                "baseline=%.3fms slow=%.3fms delta=%.3fms"
                % (p99_baseline, p99_slow, sla["p99_delta_ms"]),
            )
        )
        final_report = service.reconcile()
        checks.append(Check("reconciliation still ok after slow-output phase", final_report.ok))
        report_dict = final_report.to_dict()
        counts = {name: dest.delivered for name, dest in final_report.destinations.items()}
    finally:
        service.close()

    elapsed = time.monotonic() - started
    ok = all(check.ok for check in checks)
    result = DrillResult(
        ok=ok,
        workdir=str(workdir_path),
        pid=pid0,
        checks=checks,
        report=report_dict if "report_dict" in locals() else None,
        sla=sla,
        counts=counts if "counts" in locals() else {},
        elapsed_s=elapsed,
    )
    if verbose:
        result.print_report()
    return result


def _failure_summary(report_dict: dict) -> str:
    bits = []
    for name, dest in report_dict["destinations"].items():
        if not dest["ok"]:
            bits.append("%s(missing=%d extra=%d dup=%d cross=%d mismatch=%d)" % (
                name, len(dest["missing"]), len(dest["extra"]), len(dest["duplicates"]),
                len(dest["cross_group"]), len(dest["rule_mismatch"]),
            ))
    return "; ".join(bits) or "all destinations clean"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Device-group temporary audit drill")
    parser.add_argument("--workdir", default=None, help="directory for JSONL outputs")
    parser.add_argument("--query-rounds", type=int, default=300)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    result = run_drill(
        workdir=args.workdir,
        query_rounds=args.query_rounds,
        verbose=not args.quiet,
    )
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
