"""Acceptance drill for FB-20261209-SS-T03.

Runs inside the batch Linux laboratory via ``.feedback/lab.py`` against the
two independent Redis services (``LAB_OLD_HOST`` / ``LAB_NEW_HOST``) with up
to four concurrent peer containers (``LAB_PEER`` / ``LAB_PEERS``).

Timeline (one controller = peer 0; every peer runs writer load):

1. ``baseline``  - stable single-end throughput against OLD.
2. ``boundary``  - deterministic WRAP/SAT/FAIL matrix on both ends plus load.
3. ``storm``     - every peer resends the same twelve request ids concurrently.
4. ``cutover_1`` - fence OLD, ordered pipelined replay OLD->NEW, open NEW gate.
5. ``steady``    - healthy load on NEW.
6. ``cutover_2`` - fence NEW, ordered replay NEW->OLD, reopen OLD gate.
7. ``tail``      - healthy load on OLD after cutback.

The controller then drains once more, reconstructs the canonical acceptance
order from both logs and verifies state bytes, every receipt, exactly-once
resend and the throughput gate.  It writes ``report.json`` / ``report.md``
under ``bitfield_cutover/evidence/<experiment>/`` and prints
``BITFIELD_CUTOVER_RESULT=PASS|FAIL``.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .boundary import run_boundary_suite
from .reconcile import (
    THROUGHPUT_GATE,
    build_canonical,
    build_markdown,
    run_resend_probes,
    storm_server_check,
    verify_state_and_receipts,
    write_report,
)
from .store import Endpoint, PeerCounters, Router, drain_replay
from .workload import STORM_COUNT, STORM_IDS, run_load_round, run_storm_round

QUESTION_ID = "FB-20261209-SS-T03"
PACKAGE_ROOT = Path(__file__).resolve().parent

DURATIONS = {
    "full": {
        "baseline": 12.0,
        "boundary": 3.0,
        "storm": 4.0,
        "cutover_1": 18.0,
        "steady": 8.0,
        "cutover_2": 18.0,
        "tail": 6.0,
        "switch_offset": 0.40,
        "writers": 8,
    },
    "quick": {
        "baseline": 4.0,
        "boundary": 2.0,
        "storm": 2.0,
        "cutover_1": 7.0,
        "steady": 3.0,
        "cutover_2": 7.0,
        "tail": 2.0,
        "switch_offset": 0.35,
        "writers": 4,
    },
}
ROUND_ORDER = (
    "baseline",
    "boundary",
    "storm",
    "cutover_1",
    "steady",
    "cutover_2",
    "tail",
)
LOAD_ROUNDS = ("baseline", "cutover_1", "steady", "cutover_2", "tail")
THROUGHPUT_ROUNDS = ("baseline", "cutover_1", "cutover_2")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_json_atomic(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    tmp.replace(path)


class Drill:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.exp = os.environ.get("LAB_EXPERIMENT") or f"local-{os.getpid()}"
        self.peer = int(os.environ.get("LAB_PEER", "0"))
        self.expected_peers = int(os.environ.get("LAB_PEERS", "1"))
        self.quick = bool(args.quick)
        self.cfg = DURATIONS["quick" if self.quick else "full"]
        self.writers = int(args.writers) if args.writers else self.cfg["writers"]
        if args.rate_per_peer is not None:
            self.rate_per_peer = int(args.rate_per_peer)
        else:
            # Conservative per-peer caps keep the fixture's 192 MiB Redis
            # containers safe while the baseline/cutover ratio stays valid.
            self.rate_per_peer = 200 if self.quick else 300
        self.fault_rate = float(args.fault_rate)
        self.evidence_dir = (
            Path(args.evidence_root) / self.exp
            if args.evidence_root
            else PACKAGE_ROOT / "evidence" / self.exp
        )
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

        self.old = Endpoint("old", self.exp)
        self.new = Endpoint("new", self.exp)
        self.control = self.old
        self.counters = PeerCounters()
        self.router = Router(
            self.old,
            self.new,
            self.control,
            self.counters,
            fault_rate=self.fault_rate,
            seed=self.exp,
        )
        self.round_results: dict[int, dict[str, Any]] = {}
        self.timeline: list[dict[str, Any]] = []
        self.boundary_results: dict[str, Any] = {}
        self.topology_info: dict[str, Any] | None = None
        self.controller_done = threading.Event()
        self.controller_pass = False
        self.supervisor_error: str | None = None

    # ------------------------------------------------------------------
    # Peer-side round execution
    # ------------------------------------------------------------------
    def _controller_error(self) -> str | None:
        try:
            return self.control.ctl_get("controller_error")
        except Exception:  # noqa: BLE001 - control plane must not mask the wait
            return None

    def wait_ready(self, timeout: float = 90.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            error = self._controller_error()
            if error:
                raise RuntimeError(f"controller failed before ready: {error[:500]}")
            if self.control.ctl_get("ready") == "1":
                return
            time.sleep(0.2)
        raise RuntimeError("controller did not publish ready")

    def wait_round_index(self, index: int, timeout: float = 240.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            error = self._controller_error()
            if error:
                raise RuntimeError(
                    f"controller failed during round {index}: {error[:500]}"
                )
            value = self.control.ctl_get("round_index")
            if value is not None and int(value) >= index:
                spec_raw = self.control.ctl_get(f"round:{index}")
                if spec_raw:
                    return json.loads(spec_raw)
            time.sleep(0.1)
        raise RuntimeError(f"timed out waiting for round {index}")

    def post_stats(self, index: int, payload: dict[str, Any]) -> None:
        self.control.ctl_hset("stats", f"peer-{self.peer}:r{index}", payload)
        write_json_atomic(
            self.evidence_dir / f"peer-{self.peer}.json",
            {
                "peer": self.peer,
                "exp": self.exp,
                "updated_utc": utc_now(),
                "rounds": self.round_results,
                "counters": self.counters.snapshot(),
            },
        )

    def run_peer_loop(self) -> int:
        self.control.register_peer(self.peer)
        self.wait_ready()
        for index, name in enumerate(ROUND_ORDER):
            spec = self.wait_round_index(index)
            if spec["name"] != name:
                raise RuntimeError(
                    f"round plan mismatch at {index}: {spec['name']} != {name}"
                )
            if name == "storm":
                result = run_storm_round(self.old, self.peer)
            elif name == "boundary":
                # Load traffic continues on the disjoint dev-* devices while
                # the controller runs the deterministic matrix.
                result = run_load_round(
                    self.router,
                    self.counters,
                    spec,
                    self.peer,
                    self.writers,
                    self.exp,
                    self.rate_per_peer,
                )
            else:
                result = run_load_round(
                    self.router,
                    self.counters,
                    spec,
                    self.peer,
                    self.writers,
                    self.exp,
                    self.rate_per_peer,
                )
            self.round_results[index] = result
            self.post_stats(index, result)
        # Let the controller finish final verification; peers only need to
        # report their own health.
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline and self.control.ctl_get("done") != "1":
            time.sleep(0.2)
        write_json_atomic(
            self.evidence_dir / f"peer-{self.peer}.json",
            {
                "peer": self.peer,
                "exp": self.exp,
                "updated_utc": utc_now(),
                "rounds": self.round_results,
                "counters": self.counters.snapshot(),
            },
        )
        final_counters = self.counters.snapshot()
        local_errors = sum(
            len(r.get("errors", [])) for r in self.round_results.values()
        )
        healthy = final_counters["failures"] == 0 and local_errors == 0
        print(
            f"[peer {self.peer}] rounds complete; counters={final_counters} "
            f"local_error_samples={local_errors} healthy={healthy}",
            flush=True,
        )
        return 0 if healthy else 1

    # ------------------------------------------------------------------
    # Controller timeline
    # ------------------------------------------------------------------
    def topology(self) -> dict[str, Any]:
        def info(endpoint: Endpoint) -> dict[str, Any]:
            kwargs = endpoint.client.connection_pool.connection_kwargs
            return {
                "host": kwargs.get("host"),
                "port": kwargs.get("port"),
                "url": kwargs.get("url"),
                "version": endpoint.server_version(),
                "ping": endpoint.ping(),
            }

        return {"old": info(self.old), "new": info(self.new)}

    def wait_members(self, timeout: float = 45.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.old.member_count() >= self.expected_peers:
                return
            time.sleep(0.3)
        raise RuntimeError(
            f"only {self.old.member_count()} peers registered "
            f"(expected {self.expected_peers})"
        )

    def wait_stats_barrier(self, index: int, timeout: float) -> dict[str, str]:
        fields = {f"peer-{peer}:r{index}" for peer in range(self.expected_peers)}
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            stats = self.control.ctl_hgetall("stats")
            if fields <= set(stats):
                return stats
            time.sleep(0.4)
        stats = self.control.ctl_hgetall("stats")
        missing = sorted(fields - set(stats))
        raise RuntimeError(
            f"round {index} ({ROUND_ORDER[index]}) barrier missing {missing}"
        )

    def publish_round(self, index: int) -> dict[str, Any]:
        name = ROUND_ORDER[index]
        duration = float(self.cfg[name])
        start = time.time()
        spec = {
            "index": index,
            "name": name,
            "kind": "storm" if name == "storm" else "load",
            "duration_s": duration,
            "start_epoch": start,
            "end_epoch": start + duration,
            "generation": 1
            if name in ("cutover_1", "steady")
            else (2 if name in ("cutover_2",) else 0),
        }
        if name in ("cutover_1", "cutover_2"):
            spec["switch_at_epoch"] = start + duration * float(
                self.cfg["switch_offset"]
            )
        self.control.ctl_set(f"round:{index}", spec)
        self.control.ctl_set("round_index", str(index))
        return spec

    def record_timeline(self, event: dict[str, Any]) -> None:
        event["utc"] = utc_now()
        self.timeline.append(event)
        write_json_atomic(self.evidence_dir / "timeline.json", self.timeline)

    def run_boundary_matrices(self) -> None:
        old_result = run_boundary_suite(self.old, "bndold", "boundary", "bnd")
        new_result = run_boundary_suite(self.new, "semnew", "semantic-new", "sem")
        self.boundary_results = {"old": old_result, "new": new_result}
        write_json_atomic(self.evidence_dir / "boundary.json", self.boundary_results)
        self.record_timeline(
            {
                "event": "boundary_matrix",
                "old_pass": f"{old_result['passed']}/{old_result['total']}",
                "new_pass": f"{new_result['passed']}/{new_result['total']}",
            }
        )
        print(
            f"[controller] boundary matrix old {old_result['passed']}/{old_result['total']} "
            f"new {new_result['passed']}/{new_result['total']}",
            flush=True,
        )

    def do_cutover(self, direction: str, generation: int) -> dict[str, Any]:
        if direction == "old->new":
            outgoing, incoming = self.old, self.new
            active = "new"
        else:
            outgoing, incoming = self.new, self.old
            active = "old"
        fence_token = f"gen{generation}:{direction}"
        self.record_timeline(
            {"event": "cutover_start", "direction": direction, "generation": generation}
        )
        # The incoming end may still carry the fence it received when it was
        # the outgoing end in the previous switch; it is becoming
        # authoritative again, so its stale fence must be cleared before
        # post-switch client writes arrive.
        incoming.clear_fence()
        outgoing.set_fence(fence_token)
        fenced = outgoing.get_fence()
        drain = drain_replay(outgoing, incoming, direction)
        self.control.ctl_set("active", active)
        self.control.ctl_set("generation", generation)
        marker = {
            "direction": direction,
            "generation": generation,
            "fence_token": fenced,
            "drain": drain,
            "active_published": active,
        }
        self.record_timeline({"event": "cutover_complete", **marker})
        print(
            f"[controller] cutover {direction} fence={fenced} drain={drain}", flush=True
        )
        return marker

    def aggregate_throughput(self, stats: dict[str, str]) -> dict[str, Any]:
        per_round: dict[str, dict[str, float]] = {}
        for index, name in enumerate(ROUND_ORDER):
            requests = 0
            elapsed_max = 0.0
            for peer in range(self.expected_peers):
                raw = stats.get(f"peer-{peer}:r{index}")
                if not raw:
                    continue
                result = json.loads(raw)
                if result.get("kind") == "load":
                    requests += int(result["delta"]["requests"])
                    elapsed_max = max(elapsed_max, float(result.get("elapsed_s", 0)))
            duration = float(self.cfg[name])
            per_round[name] = {
                "requests": requests,
                "duration_s": duration,
                "fleet_rps": round(requests / duration, 2) if duration else 0.0,
                "peer_span_max_s": round(elapsed_max, 2),
            }
        baseline = per_round["baseline"]
        cut_requests = (
            per_round["cutover_1"]["requests"] + per_round["cutover_2"]["requests"]
        )
        cut_seconds = (
            per_round["cutover_1"]["duration_s"] + per_round["cutover_2"]["duration_s"]
        )
        cut_rps = cut_requests / cut_seconds if cut_seconds else 0.0
        base_rps = baseline["fleet_rps"]
        ratio = cut_rps / base_rps if base_rps > 0 else 0.0
        return {
            "per_round": per_round,
            "baseline_rps": round(base_rps, 2),
            "baseline_seconds": baseline["duration_s"],
            "cutover_rps": round(cut_rps, 2),
            "cutover_seconds": cut_seconds,
            "ratio": round(ratio, 4),
            "gate": THROUGHPUT_GATE,
            "pass": ratio >= THROUGHPUT_GATE and base_rps > 0,
        }

    def collect_peer_failures(self, stats: dict[str, str]) -> tuple[int, list[str]]:
        failures = 0
        error_samples: list[str] = []
        for field, raw in stats.items():
            result = json.loads(raw)
            if result.get("kind") == "load":
                failures += int(result["delta"].get("failures", 0))
                for err in result.get("errors", []):
                    error_samples.append(f"{field}: {err}")
            elif result.get("kind") == "storm":
                failures += len(result.get("errors", []))
                error_samples.extend(
                    f"{field}: {err}" for err in result.get("errors", [])
                )
        return failures, error_samples

    def supervisor(self) -> None:
        try:
            # Setup is controller-only; the Redis services are fresh per lab run.
            self.old.ping()
            self.new.ping()
            self.topology_info = self.topology()
            self.old.flushdb()
            self.new.flushdb()
            self.control.ctl_set("active", "old")
            self.control.ctl_set("generation", 0)
            self.control.ctl_set("done", "0")
            self.control.ctl_set(
                "plan",
                json.dumps(
                    {
                        "question_id": QUESTION_ID,
                        "quick": self.quick,
                        "writers": self.writers,
                        "peers": self.expected_peers,
                        "durations": self.cfg,
                    },
                    ensure_ascii=False,
                ),
            )
            self.control.ctl_set("ready", "1")
            self.record_timeline({"event": "ready", "topology": self.topology_info})
            self.wait_members()

            markers: list[dict[str, Any]] = []
            stats: dict[str, str] = {}
            for index, name in enumerate(ROUND_ORDER):
                spec = self.publish_round(index)
                if name == "boundary":
                    self.run_boundary_matrices()
                if name in ("cutover_1", "cutover_2"):
                    switch_at = float(spec["switch_at_epoch"])
                    delay = max(0.0, switch_at - time.time())
                    time.sleep(delay)
                    direction = "old->new" if name == "cutover_1" else "new->old"
                    markers.append(
                        self.do_cutover(direction, 1 if name == "cutover_1" else 2)
                    )
                stats = self.wait_stats_barrier(
                    index, timeout=float(self.cfg[name]) + 90
                )

            self.control.ctl_set("done", "1")
            self.record_timeline({"event": "rounds_complete"})

            # Final convergence drain in the active->standby direction.
            final_drain = drain_replay(self.old, self.new, "final-old-to-new")
            self.record_timeline({"event": "final_drain", **final_drain})

            old_entries = self.old.log_entries()
            new_entries = self.new.log_entries()
            canonical = build_canonical(old_entries, new_entries)
            recon = verify_state_and_receipts(self.exp, self.old, self.new, canonical)
            storm = storm_server_check(self.old, STORM_IDS)
            resend = run_resend_probes(canonical, self.old, self.new)
            throughput = self.aggregate_throughput(stats)
            failures, error_samples = self.collect_peer_failures(stats)

            boundary_old = self.boundary_results.get("old", {})
            boundary_new = self.boundary_results.get("new", {})

            def target_key(endpoint: Endpoint) -> tuple[Any, ...]:
                kwargs = endpoint.client.connection_pool.connection_kwargs
                return (kwargs.get("host"), kwargs.get("port"), kwargs.get("path"))

            topo = self.topology_info or self.topology()
            independent = target_key(self.old) != target_key(self.new)
            checks = [
                {
                    "name": "two independent Redis ends healthy",
                    "pass": bool(
                        topo["old"]["ping"] and topo["new"]["ping"] and independent
                    ),
                    "detail": f"old={topo['old']} new={topo['new']} targets="
                    f"{target_key(self.old)} vs {target_key(self.new)}",
                },
                {
                    "name": "boundary semantics matrix on OLD (overflow/old-new receipt/write)",
                    "pass": bool(boundary_old.get("all_pass")),
                    "detail": f"{boundary_old.get('passed')}/{boundary_old.get('total')} cases; "
                    f"mismatch rows={[r['case_id'] for r in boundary_old.get('rows', []) if not r['pass']][:8]}",
                },
                {
                    "name": "boundary semantics matrix on NEW",
                    "pass": bool(boundary_new.get("all_pass")),
                    "detail": f"{boundary_new.get('passed')}/{boundary_new.get('total')} cases; "
                    f"mismatch rows={[r['case_id'] for r in boundary_new.get('rows', []) if not r['pass']][:8]}",
                },
                {
                    "name": "both cutover directions completed with fenced ordered replay",
                    "pass": len(markers) == 2
                    and all(m["drain"]["fenced"] == 0 for m in markers),
                    "detail": json.dumps(markers, ensure_ascii=False),
                },
                {
                    "name": "canonical bit-field state matches oracle on BOTH ends",
                    "pass": recon["state_pass"],
                    "detail": f"{recon['devices_match']}/{recon['devices_total']} device keys match; "
                    f"mismatches={[r['device'] for r in recon['device_rows'] if not r['match']][:10]}",
                },
                {
                    "name": "every returned receipt matches the oracle and the other end",
                    "pass": recon["receipt_pass"] and recon["replica_pass"],
                    "detail": f"receipts={recon['receipts_checked']} "
                    f"home_mismatches={len(recon['receipt_mismatches'])} "
                    f"replica_mismatches={len(recon['replica_mismatches'])}",
                },
                {
                    "name": "same request id resend takes effect exactly once (storm)",
                    "pass": storm["pass"],
                    "detail": json.dumps(storm, ensure_ascii=False),
                },
                {
                    "name": "post-cutover resends and concurrent bursts are no-op duplicates",
                    "pass": resend["pass"],
                    "detail": f"sequential_sample={resend['sampled']} pass={resend['sequential_pass']} "
                    f"burst={resend['burst_requests']} statuses={resend['burst_statuses']} "
                    f"failures={resend['failures'][:5]}",
                },
                {
                    "name": "healthy traffic zero business failures",
                    "pass": failures == 0,
                    "detail": f"aggregate_failures={failures}; samples={error_samples[:5]}",
                },
                {
                    "name": f"cutover window throughput >= {THROUGHPUT_GATE:.0%} of stable single end",
                    "pass": throughput["pass"],
                    "detail": f"baseline={throughput['baseline_rps']} rps; cutover="
                    f"{throughput['cutover_rps']} rps; ratio={throughput['ratio']}",
                },
            ]
            overall = all(bool(check["pass"]) for check in checks)
            report = {
                "question_id": QUESTION_ID,
                "experiment": self.exp,
                "generated_utc": utc_now(),
                "quick": self.quick,
                "peers": self.expected_peers,
                "writers_per_peer": self.writers,
                "rate_per_peer": self.rate_per_peer,
                "fault_rate": self.fault_rate,
                "topology": topo,
                "throughput": throughput,
                "checks": checks,
                "overall_pass": overall,
                "reconciliation": {
                    k: v for k, v in recon.items() if k not in ("device_rows",)
                },
                "device_rows": recon["device_rows"],
                "storm": storm,
                "resend": {k: v for k, v in resend.items() if k != "rows"},
                "boundary_summary": {
                    "old": {
                        "passed": boundary_old.get("passed"),
                        "total": boundary_old.get("total"),
                    },
                    "new": {
                        "passed": boundary_new.get("passed"),
                        "total": boundary_new.get("total"),
                    },
                },
                "markers": markers,
                "peer_stats_raw": stats,
                "failure_samples": error_samples[:20],
            }
            json_path, md_path = write_report(str(self.evidence_dir), report)
            self.record_timeline(
                {
                    "event": "report_written",
                    "json": json_path,
                    "md": md_path,
                    "overall_pass": overall,
                }
            )
            print("\n" + build_markdown(report), flush=True)
            print(f"[controller] report: {json_path}", flush=True)
            print(
                f"BITFIELD_CUTOVER_RESULT={'PASS' if overall else 'FAIL'}", flush=True
            )
            self.controller_pass = overall
        except Exception as exc:  # noqa: BLE001
            self.supervisor_error = (
                f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
            )
            print(
                f"[controller] SUPERVISOR ERROR: {self.supervisor_error}",
                file=sys.stderr,
                flush=True,
            )
            try:
                self.control.ctl_set("controller_error", self.supervisor_error[:4000])
                self.control.ctl_set("done", "1")
            except Exception:  # noqa: BLE001
                pass
            write_json_atomic(
                self.evidence_dir / "controller-error.json",
                {"error": self.supervisor_error, "utc": utc_now()},
            )
            print("BITFIELD_CUTOVER_RESULT=FAIL", flush=True)
        finally:
            self.controller_done.set()

    def run(self) -> int:
        if self.peer == 0:
            supervisor_thread = threading.Thread(
                target=self.supervisor, name="controller", daemon=True
            )
            supervisor_thread.start()
            peer_code = self.run_peer_loop()
            if not self.controller_done.wait(timeout=240):
                print(
                    "[controller] verification did not finish in time",
                    file=sys.stderr,
                    flush=True,
                )
                return 1
            if self.supervisor_error is not None:
                return 1
            return 0 if self.controller_pass and peer_code == 0 else 1
        return self.run_peer_loop()


def run_selftest(args: argparse.Namespace) -> int:
    exp = os.environ.get("LAB_EXPERIMENT") or f"selftest-{os.getpid()}"
    old = Endpoint("old", exp)
    new = Endpoint("new", exp)
    old.ping()
    new.ping()
    old.flushdb()
    new.flushdb()
    evidence = (
        Path(args.evidence_root) / exp
        if args.evidence_root
        else PACKAGE_ROOT / "evidence" / exp
    )
    evidence.mkdir(parents=True, exist_ok=True)
    old_matrix = run_boundary_suite(old, "st-old", "selftest", "bnd")
    new_matrix = run_boundary_suite(new, "st-new", "selftest", "sem")
    write_json_atomic(
        evidence / "selftest-boundary.json", {"old": old_matrix, "new": new_matrix}
    )
    storm_round = run_storm_round(old, 0)
    assert storm_round["statuses"].get("applied") == STORM_COUNT
    assert not storm_round["errors"]
    server = storm_server_check(old, STORM_IDS)
    drain = drain_replay(old, new, "selftest-old-to-new")
    canonical = build_canonical(old.log_entries(), new.log_entries())
    resend = (
        run_resend_probes(canonical, old, new)
        if canonical
        else {
            "pass": server["pass"],
            "sampled": 0,
            "sequential_pass": True,
            "burst_pass": True,
            "burst_requests": 0,
            "burst_statuses": {},
            "failures": [],
        }
    )
    ok = (
        old_matrix["all_pass"]
        and new_matrix["all_pass"]
        and server["pass"]
        and resend["pass"]
    )
    print(
        f"selftest old={old_matrix['passed']}/{old_matrix['total']} "
        f"new={new_matrix['passed']}/{new_matrix['total']} storm={server['pass']} "
        f"drain={drain} resend={resend.get('pass')}"
    )
    print(f"BITFIELD_CUTOVER_SELFTEST={'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Cross-Redis BITFIELD cutover acceptance drill"
    )
    parser.add_argument(
        "--quick", action="store_true", help="shortened timeline for fast probes"
    )
    parser.add_argument("--mode", choices=("drill", "selftest"), default="drill")
    parser.add_argument(
        "--writers",
        type=int,
        default=0,
        help="writer threads per peer (default by timeline)",
    )
    parser.add_argument(
        "--rate-per-peer",
        type=int,
        default=None,
        help="aggregate batch rate cap per peer container (0 = unlimited; "
        "default 200 quick / 300 full in the lab)",
    )
    parser.add_argument(
        "--fault-rate",
        type=float,
        default=0.02,
        help="deterministic simulated lost-receipt rate for retry coverage",
    )
    parser.add_argument(
        "--evidence-root", default="", help="override evidence directory root"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.mode == "selftest":
        return run_selftest(args)
    try:
        return Drill(args).run()
    except Exception as exc:  # noqa: BLE001
        print(
            f"[scenario] fatal: {type(exc).__name__}: {exc}\n{traceback.format_exc()}",
            file=sys.stderr,
            flush=True,
        )
        print("BITFIELD_CUTOVER_RESULT=FAIL", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
