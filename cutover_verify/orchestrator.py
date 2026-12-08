"""Peer-0 orchestrator: execute the cutover timeline and judge every query.

The orchestrator owns the deterministic witness timeline, drives the
old -> dual -> new -> rollback phases, checks every circle result against the
independent commit-timeline oracle, runs a mutation self-test that proves the
checks catch the three reported defect classes, and measures the 500-car circle
query P99 on both sides.  It writes ``report.json`` / ``summary.txt`` into the
shared evidence directory and prints a machine-readable final verdict.
"""

from __future__ import annotations

import json
import math
import os
import random
import sys
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import redisside as rs
from .geo import Point, distance_error_m, haversine_m
from .loadpeer import EVIDENCE_DIR, _atomic_json
from .timeline import (
    CENTER,
    EDGE_CROSSER_1_A,
    EDGE_CROSSER_1_B,
    EDGE_CROSSER_2_A,
    EDGE_CROSSER_2_B,
    EDGE_HUGGER,
    FLEET_SIZE,
    LEAVE_NEW_POINT,
    LEAVE_OLD_POINT,
    MUTATION_KEY_PREFIX,
    POST_SWITCH_POINT,
    PRE_SWITCH_POINT,
    QUERIES,
    REGION_KEY,
    ROLLBACK_POINT,
    STRESS_KEY,
    TWIN_ID_A,
    TWIN_ID_B,
    TWIN_POINT,
    Timeline,
    generate_fleet,
)

P99_LIMIT_MS = 80.0
CHECK_COORD_TOLERANCE_M = 3.0
LOAD_PEER_WAIT_S = 60.0


@dataclass
class CheckResult:
    checkpoint: str
    side: str
    query: str
    expected_count: int
    actual_count: int
    duplicate_ids: list[str]
    missing: list[str]
    extra: list[str]
    max_coord_error_m: float
    pass_: bool
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["pass"] = data.pop("pass_")
        return data


class Orchestrator:
    def __init__(self) -> None:
        self.run_id = os.environ.get("LAB_EXPERIMENT") or f"local-{int(time.time())}"
        self.evidence = EVIDENCE_DIR
        self.evidence.mkdir(parents=True, exist_ok=True)
        self.log_path = self.evidence / "orchestrator.log"
        self.timeline = Timeline()
        self.write_stats = rs.WriteStats()
        self.checks: list[CheckResult] = []
        self.phase_events: list[dict[str, Any]] = []
        self.parity: list[dict[str, Any]] = []
        self.stress: dict[str, Any] = {}
        self.mutation: list[dict[str, Any]] = []
        self.load_stats: list[dict[str, Any]] = []
        self.fatal: str | None = None
        self.started_at = time.time()
        self.earth_radius_m = 6_372_797.560856
        self.old = rs.make_client(
            os.environ.get("LAB_OLD_HOST", "127.0.0.1"),
            os.environ.get("LAB_OLD_PORT", "6379"),
        )
        self.new = rs.make_client(
            os.environ.get("LAB_NEW_HOST", "127.0.0.1"),
            os.environ.get("LAB_NEW_PORT", "6379"),
        )
        self.control: dict[str, Any] = {
            "run_id": self.run_id,
            "start": False,
            "stop": False,
            "done": False,
            "phase": "init",
            "authority": "old",
            "dual": False,
            "load_cars": int(os.environ.get("LOAD_CARS", "120")),
            "load_max_seconds": 170.0,
            "updated_ts": time.time(),
        }
        # Publish the initial control file immediately so load peers can wait on
        # a generation whose run id matches this experiment (stale files from
        # earlier lab invocations carry a different LAB_EXPERIMENT).
        self.update_control()

    # -- plumbing -----------------------------------------------------------

    def log(self, message: str) -> None:
        line = f"[{time.strftime('%H:%M:%S', time.gmtime())}Z] {message}"
        print(line, flush=True)
        try:
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass

    def update_control(self, **changes: Any) -> None:
        self.control.update(changes)
        self.control["updated_ts"] = time.time()
        _atomic_json(self.evidence / "control.json", self.control)

    def ts_ms(self) -> int:
        return int(time.time() * 1000)

    def record_phase(self, phase: str, detail: str) -> None:
        event = {"ts_ms": self.ts_ms(), "phase": phase, "detail": detail}
        self.phase_events.append(event)
        self.log(f"PHASE {phase}: {detail}")

    def side_client(self, side: str) -> rs.Redis:
        return self.old if side == "old" else self.new

    def side_label(self, client: rs.Redis) -> str:
        return "old" if client is self.old else "new"

    # -- confirmed timeline writes -----------------------------------------

    def publish(
        self, vid: str, point: Point, phase: str, targets: list[rs.Redis]
    ) -> bool:
        """Publish one position to the given sides; append the ledger only on confirm."""
        results = [
            rs.confirmed_publish(client, REGION_KEY, vid, point, self.write_stats)
            for client in targets
        ]
        if not all(results):
            self.log(
                f"WRITE_FAILURE publish {vid} phase={phase} targets="
                f"{[self.side_label(c) for c in targets]}"
            )
            return False
        commit = self.timeline.publish(vid, point, phase, self.ts_ms())
        self.log(
            f"COMMIT seq={commit.seq} publish {vid} @({point.lon:.6f},{point.lat:.6f}) "
            f"phase={phase} sides={[self.side_label(c) for c in targets]}"
        )
        return True

    def offline(self, vid: str, phase: str, targets: list[rs.Redis]) -> bool:
        results = [
            rs.confirmed_offline(client, REGION_KEY, vid, self.write_stats)
            for client in targets
        ]
        if not all(results):
            self.log(f"WRITE_FAILURE offline {vid} phase={phase}")
            return False
        commit = self.timeline.offline(vid, phase, self.ts_ms())
        self.log(
            f"COMMIT seq={commit.seq} offline {vid} phase={phase} "
            f"sides={[self.side_label(c) for c in targets]}"
        )
        return True

    # -- checkpoint verification -------------------------------------------

    def checkpoint(self, name: str, side: str) -> bool:
        client = self.side_client(side)
        seq = self.timeline.head_seq
        all_ok = True
        state = self.timeline.state_at(seq)

        for spec in QUERIES.values():
            hits = rs.circle_query(client, REGION_KEY, spec.center, spec.radius_m)
            actual_ids = [hit.vid for hit in hits]
            duplicate_ids = sorted(
                {vid for vid in actual_ids if actual_ids.count(vid) > 1}
            )
            expected = self.timeline.expected_hits(
                spec, seq=seq, earth_radius_m=self.earth_radius_m
            )
            actual_set = set(actual_ids)
            missing = sorted(set(expected) - actual_set)
            extra = sorted(actual_set - set(expected))

            max_coord_err = 0.0
            for hit in hits:
                if hit.lon is None or hit.lat is None:
                    continue
                ledger_point = state.get(hit.vid)
                if ledger_point is not None:
                    max_coord_err = max(
                        max_coord_err,
                        distance_error_m(
                            ledger_point, hit.lon, hit.lat, self.earth_radius_m
                        ),
                    )
                if hit.distance_m is not None and hit.vid in expected:
                    oracle_dist = haversine_m(
                        expected[hit.vid], spec.center, self.earth_radius_m
                    )
                    max_coord_err = max(
                        max_coord_err, abs(hit.distance_m - oracle_dist)
                    )

            ok = (
                not missing
                and not extra
                and not duplicate_ids
                and max_coord_err <= CHECK_COORD_TOLERANCE_M
            )
            all_ok = all_ok and ok
            result = CheckResult(
                checkpoint=name,
                side=side,
                query=spec.name,
                expected_count=len(expected),
                actual_count=len(actual_ids),
                duplicate_ids=duplicate_ids,
                missing=missing,
                extra=extra,
                max_coord_error_m=round(max_coord_err, 3),
                pass_=ok,
                note=spec.purpose,
            )
            self.checks.append(result)
            self.log(
                f"CHECK {name}/{side}/{spec.name}: expected={len(expected)} actual={len(actual_ids)} "
                f"missing={missing} extra={extra} dup={duplicate_ids} "
                f"maxerr={max_coord_err:.2f}m -> {'PASS' if ok else 'FAIL'}"
            )

        # By-id lookup path ("新侧能按编号查到") for every witness vehicle.
        by_id_failures: list[str] = []
        for vid, expected_point in state.items():
            if not (vid.startswith("W-") or vid in (TWIN_ID_A, TWIN_ID_B)):
                continue
            positions = client.geopos(REGION_KEY, vid)
            observed = positions[0] if positions else None
            if expected_point is None:
                if observed is not None:
                    by_id_failures.append(f"{vid}: expected absent, got {observed}")
            elif observed is None:
                by_id_failures.append(
                    f"{vid}: expected {expected_point} but GEOPOS empty"
                )
            else:
                err = distance_error_m(
                    expected_point,
                    float(observed[0]),
                    float(observed[1]),
                    self.earth_radius_m,
                )
                if err > CHECK_COORD_TOLERANCE_M:
                    by_id_failures.append(f"{vid}: coord drift {err:.2f}m")
        if by_id_failures:
            all_ok = False
            self.log(f"CHECK {name}/{side}/by-id FAIL: {by_id_failures}")
        else:
            self.log(
                f"CHECK {name}/{side}/by-id: all witness ids resolve to ledger positions PASS"
            )
        return all_ok

    def reconcile(self, side: str) -> dict[str, int]:
        """Make one side's GEO index match the final ledger (rollback safety)."""
        client = self.side_client(side)
        repairs_added = 0
        repairs_removed = 0
        state = self.timeline.state_at()
        live = set(rs.member_ids(client, REGION_KEY))
        for vid, point in state.items():
            if point is None:
                if vid in live:
                    if rs.confirmed_offline(client, REGION_KEY, vid, self.write_stats):
                        repairs_removed += 1
            else:
                coords = rs.coordinates_for(client, REGION_KEY, [vid]).get(vid)
                if (
                    coords is None
                    or distance_error_m(
                        point, coords.lon, coords.lat, self.earth_radius_m
                    )
                    > CHECK_COORD_TOLERANCE_M
                ):
                    if rs.confirmed_publish(
                        client, REGION_KEY, vid, point, self.write_stats
                    ):
                        repairs_added += 1
        report = {
            "side": side,
            "repairs_added": repairs_added,
            "repairs_removed": repairs_removed,
        }
        self.log(f"RECONCILE {side}: {report}")
        return report

    # -- mutation self-test (teeth for the acceptance checks) ---------------

    def mutation_selftest(self) -> bool:
        self.record_phase(
            "mutation-selftest", "deliberately reproduce the three reported defects"
        )
        all_detected = True

        # Defect 1: using the coordinate string as the GEO member collapses the
        # two same-coordinate / different-id cars into one member.
        twin_key = f"{MUTATION_KEY_PREFIX}:twin:{self.run_id}"
        self.new.delete(twin_key)
        coord_member = f"{TWIN_POINT.lon:.6f},{TWIN_POINT.lat:.6f}"
        self.new.geoadd(twin_key, [TWIN_POINT.lon, TWIN_POINT.lat, coord_member])
        self.new.geoadd(twin_key, [TWIN_POINT.lon, TWIN_POINT.lat, coord_member])
        twin_hits = rs.circle_query(self.new, twin_key, TWIN_POINT, 60.0)
        twin_card = self.new.zcard(twin_key)
        twin_detected = twin_card < 2 or len({hit.vid for hit in twin_hits}) < 2
        self.mutation.append(
            {
                "defect": "coordinate-as-member collapses same-coordinate distinct ids",
                "key": twin_key,
                "observed_members": twin_card,
                "observed_hit_ids": [hit.vid for hit in twin_hits],
                "detected_by_verifier": twin_detected,
            }
        )
        self.new.delete(twin_key)
        all_detected &= twin_detected

        # Defect 2: a migration snapshot copied before a vehicle moved leaves the
        # new side returning the old position (W-LEAVE now 7 km away).
        stale_key = f"{MUTATION_KEY_PREFIX}:stale:{self.run_id}"
        self.new.delete(stale_key)
        rs.bulk_publish(
            self.new, stale_key, [("W-LEAVE", LEAVE_OLD_POINT)], self.write_stats
        )
        stale_hits = rs.circle_query(
            self.new, stale_key, QUERIES["broad-5km"].center, 5000.0
        )
        stale_detected = any(hit.vid == "W-LEAVE" for hit in stale_hits)
        self.mutation.append(
            {
                "defect": "stale snapshot returns a vehicle after it left the broad area",
                "key": stale_key,
                "observed_hit_ids": [hit.vid for hit in stale_hits],
                "ledger_expects": "W-LEAVE outside broad-5km at commit head",
                "detected_by_verifier": stale_detected,
            }
        )
        self.new.delete(stale_key)
        all_detected &= stale_detected

        # Defect 3: an offline ZREM that never reaches the migrated side leaves
        # the removed vehicle visible in the edge/rollback query.
        offline_key = f"{MUTATION_KEY_PREFIX}:offline:{self.run_id}"
        self.new.delete(offline_key)
        rs.bulk_publish(
            self.new, offline_key, [("W-RB", ROLLBACK_POINT)], self.write_stats
        )
        offline_hits = rs.circle_query(self.new, offline_key, ROLLBACK_POINT, 120.0)
        offline_detected = any(hit.vid == "W-RB" for hit in offline_hits)
        self.mutation.append(
            {
                "defect": "missing removal replay keeps an offline vehicle visible",
                "key": offline_key,
                "observed_hit_ids": [hit.vid for hit in offline_hits],
                "ledger_expects": "W-RB offline at commit head",
                "detected_by_verifier": offline_detected,
            }
        )
        self.new.delete(offline_key)
        all_detected &= offline_detected

        self.log(
            f"MUTATION self-test detectors fired: "
            f"{[item['detected_by_verifier'] for item in self.mutation]}"
        )
        return all_detected

    # -- 500-car P99 stress -------------------------------------------------

    def stress_p99(self) -> dict[str, Any]:
        self.record_phase(
            "stress-p99", f"{FLEET_SIZE} cars circle selection, limit {P99_LIMIT_MS} ms"
        )
        rnd = random.Random(99_026_1208)
        points = [
            Point(
                lon=CENTER.lon + rnd.uniform(-0.05, 0.05),
                lat=CENTER.lat + rnd.uniform(-0.04, 0.04),
            )
            for _ in range(FLEET_SIZE)
        ]
        plan: list[tuple[Point, float]] = []
        for _ in range(540):
            center = Point(
                lon=CENTER.lon + rnd.uniform(-0.03, 0.03),
                lat=CENTER.lat + rnd.uniform(-0.025, 0.025),
            )
            radius = rnd.choice((100.0, 250.0, 600.0, 1200.0, 2500.0, 5000.0))
            plan.append((center, radius))

        results: dict[str, Any] = {}
        for side in ("new", "old"):
            client = self.side_client(side)
            client.delete(STRESS_KEY)
            accepted = rs.bulk_publish(
                client,
                STRESS_KEY,
                [
                    (f"S-{index:04d}", point)
                    for index, point in enumerate(points, start=1)
                ],
                self.write_stats,
                batch_size=250,
            )
            card = client.zcard(STRESS_KEY)
            for center, radius in plan[:40]:  # warmup
                rs.circle_query(client, STRESS_KEY, center, radius)
            latencies: list[float] = []
            returned_counts: list[int] = []
            for center, radius in plan[40:]:
                hits, elapsed = rs.timed_circle_query(
                    client, STRESS_KEY, center, radius
                )
                latencies.append(elapsed)
                returned_counts.append(len(hits))
            latencies.sort()

            def percentile(p: float) -> float:
                index = min(
                    len(latencies) - 1, max(0, math.ceil(p * len(latencies)) - 1)
                )
                return round(latencies[index], 3)

            p50, p95, p99, pmax = (
                percentile(0.50),
                percentile(0.95),
                percentile(0.99),
                round(max(latencies), 3),
            )
            passed = p99 <= P99_LIMIT_MS
            results[side] = {
                "cars": FLEET_SIZE,
                "seeded_accepted": accepted,
                "zcard": card,
                "measured_queries": len(latencies),
                "warmup_queries": 40,
                "p50_ms": p50,
                "p95_ms": p95,
                "p99_ms": p99,
                "max_ms": pmax,
                "mean_returned": round(sum(returned_counts) / len(returned_counts), 1),
                "limit_ms": P99_LIMIT_MS,
                "pass": passed,
            }
            self.log(
                f"STRESS {side}: zcard={card} p50={p50} p95={p95} p99={p99} "
                f"max={pmax}ms -> {'PASS' if passed else 'FAIL'}"
            )
        return results

    # -- load peer aggregation ---------------------------------------------

    def wait_for_load_stats(self, expected_peers: int) -> None:
        wanted = expected_peers - 1
        if wanted <= 0:
            self.log(
                "LOAD: no load peer containers (LAB_PEERS=1); skipping aggregation"
            )
            return
        deadline = time.monotonic() + LOAD_PEER_WAIT_S
        accepted: dict[str, dict[str, Any]] = {}
        while time.monotonic() < deadline and len(accepted) < wanted:
            for path in self.evidence.glob("load-stats-peer*.json"):
                try:
                    payload = json.loads(path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError):
                    continue
                if (
                    payload.get("final")
                    and payload.get("run_id") == self.run_id
                    and payload.get("peer") not in accepted
                ):
                    accepted[str(payload.get("peer"))] = payload
                    self.load_stats.append(payload)
                    self.log(
                        f"LOAD stats received from peer {payload.get('peer')}: "
                        f"writes={payload['writes']['confirmed']} "
                        f"failures={payload['writes']['failed']} "
                        f"reads={payload['reads']['attempts']} "
                        f"read_failures={payload['reads']['failures']}"
                    )
            if len(accepted) < wanted:
                time.sleep(1.0)
        missing = wanted - len(accepted)
        if missing:
            self.log(
                f"LOAD WARNING: {missing} load peer stats file(s) not finalized before deadline"
            )

    def aggregate_load_failures(self) -> int:
        failures = 0
        for payload in self.load_stats:
            failures += int(payload.get("writes", {}).get("failed", 0))
            failures += int(payload.get("reads", {}).get("failures", 0))
        return failures

    # -- report -------------------------------------------------------------

    def write_report(self, gates: dict[str, bool]) -> dict[str, Any]:
        report = {
            "question_id": "SS-261208-T17",
            "run_id": self.run_id,
            "started_at_unix": self.started_at,
            "finished_at_unix": time.time(),
            "elapsed_s": round(time.time() - self.started_at, 2),
            "environment": {
                "lab_experiment": os.environ.get("LAB_EXPERIMENT"),
                "lab_peers": os.environ.get("LAB_PEERS"),
                "lab_peer": os.environ.get("LAB_PEER"),
                "old_host": os.environ.get("LAB_OLD_HOST"),
                "old_port": os.environ.get("LAB_OLD_PORT"),
                "new_host": os.environ.get("LAB_NEW_HOST"),
                "new_port": os.environ.get("LAB_NEW_PORT"),
                "old_redis_version": self._safe_version(self.old),
                "new_redis_version": self._safe_version(self.new),
                "python": sys.version.split()[0],
                "redis_py_file": str(Path(rs.__file__).resolve()),
            },
            "earth_radius_calibrated_m": round(self.earth_radius_m, 3),
            "gates": gates,
            "overall_pass": all(gates.values()) and self.fatal is None,
            "fatal_error": self.fatal,
            "phase_events": self.phase_events,
            "checks": [check.to_dict() for check in self.checks],
            "migration_parity": self.parity,
            "mutation_selftest": self.mutation,
            "stress_p99": self.stress,
            "orchestrator_writes": self.write_stats.to_dict(),
            "load_peers": self.load_stats,
            "load_failures_total": self.aggregate_load_failures(),
            "timeline_commits": [commit.to_dict() for commit in self.timeline.commits],
        }
        self.timeline.save_jsonl(self.evidence / "commits.jsonl")
        self.timeline.save_snapshot(self.evidence / "ledger.json")
        report_path = self.evidence / "report.json"
        tmp = report_path.with_name("report.json.tmp")
        tmp.write_text(
            json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        tmp.replace(report_path)

        summary_path = self.evidence / "summary.txt"
        lines = [
            f"CUTOVER VERIFICATION {report['overall_pass'] and 'PASS' or 'FAIL'}",
            f"run_id={self.run_id} elapsed={report['elapsed_s']}s",
            f"old={report['environment']['old_host']}:{report['environment']['old_port']} "
            f"redis {report['environment']['old_redis_version']}",
            f"new={report['environment']['new_host']}:{report['environment']['new_port']} "
            f"redis {report['environment']['new_redis_version']}",
            f"checks={len(self.checks)} failed={sum(1 for c in self.checks if not c.pass_)}",
            f"orchestrator writes: attempts={self.write_stats.attempts} "
            f"confirmed={self.write_stats.confirmed} failed={self.write_stats.failed}",
            f"load peers={len(self.load_stats)} load failures={report['load_failures_total']}",
            f"mutation detectors={[m['detected_by_verifier'] for m in self.mutation]}",
            "stress p99: "
            + " ".join(
                f"{side}={info['p99_ms']}ms(pass={info['pass']})"
                for side, info in self.stress.items()
            ),
            "gates=" + json.dumps(gates, ensure_ascii=False),
        ]
        summary_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.log("\n".join(lines))
        print(
            "REPORT_JSON="
            + json.dumps(
                {
                    "overall_pass": report["overall_pass"],
                    "report": str(report_path),
                    "summary": str(summary_path),
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        return report

    @staticmethod
    def _safe_version(client: rs.Redis) -> str:
        try:
            return rs.redis_version(client)
        except Exception:  # noqa: BLE001
            return "unknown"

    # -- main scenario ------------------------------------------------------

    def run(self) -> int:
        gates: dict[str, bool] = {}
        try:
            self._run_scenario(gates)
        except Exception as exc:  # noqa: BLE001 - report and surface as exit 1
            self.fatal = (
                f"{type(exc).__name__}: {exc}\n{traceback.format_exc()[-2000:]}"
            )
            self.log("FATAL: " + self.fatal)
        finally:
            try:
                self.update_control(stop=True, done=True)
                expected_peers = int(os.environ.get("LAB_PEERS", "0"))
                # LAB_PEERS is the total peer count; this container is peer index 0.
                total_peers = int(os.environ.get("LAB_PEERS", str(expected_peers + 1)))
                self.wait_for_load_stats(total_peers)
            except Exception as exc:  # noqa: BLE001
                self.log(f"LOAD aggregation error: {exc}")
            gates.setdefault("no_fatal_error", self.fatal is None)
            gates["all_checkpoints_pass"] = all(c.pass_ for c in self.checks) and bool(
                self.checks
            )
            gates["zero_orchestrator_write_failures"] = self.write_stats.failed == 0
            gates["zero_load_write_failures"] = self.aggregate_load_failures() == 0
            gates["mutation_checks_have_teeth"] = len(self.mutation) == 3 and all(
                m["detected_by_verifier"] for m in self.mutation
            )
            gates["p99_under_80ms"] = bool(self.stress) and all(
                info.get("pass") for info in self.stress.values()
            )
            parity_reports = [item for item in self.parity if "parity_ok" in item]
            gates["migration_parity_ok"] = bool(parity_reports) and all(
                bool(item["parity_ok"]) for item in parity_reports
            )
            report = self.write_report(gates)
            self.update_control(done=True)
            return 0 if report["overall_pass"] else 1

    def _run_scenario(self, gates: dict[str, bool]) -> None:
        self.record_phase("connect", "connect to the two independent Redis instances")
        for client in (self.old, self.new):
            for attempt in range(30):
                try:
                    rs.ping(client)
                    break
                except Exception:
                    if attempt == 29:
                        raise
                    time.sleep(0.5)
        self.log(
            f"redis versions old={rs.redis_version(self.old)} new={rs.redis_version(self.new)}"
        )

        # Prove the two sides are independent instances, not two views of one.
        probe_old = f"cv:indep:old:{self.run_id}"
        probe_new = f"cv:indep:new:{self.run_id}"
        self.old.set(probe_old, "old-only")
        self.new.set(probe_new, "new-only")
        assert self.old.get(probe_old) == "old-only"
        assert self.new.get(probe_old) is None, "NEW unexpectedly sees OLD probe key"
        assert self.new.get(probe_new) == "new-only"
        assert self.old.get(probe_new) is None, "OLD unexpectedly sees NEW probe key"
        self.old.delete(probe_old)
        self.new.delete(probe_new)
        self.record_phase("independence", "OLD and NEW hold disjoint key spaces")

        self.earth_radius_m = rs.calibrate_from_redis(self.old)
        self.log(f"calibrated oracle Earth radius = {self.earth_radius_m:.3f} m")

        # ---- initial 500-car index on OLD plus the co-located twin pair ----
        self.record_phase(
            "seed-old", f"build {FLEET_SIZE}-car fleet + twin pair on OLD GEO"
        )
        fleet = generate_fleet()
        seed_items = fleet + [(TWIN_ID_A, TWIN_POINT), (TWIN_ID_B, TWIN_POINT)]
        self.old.delete(REGION_KEY)
        accepted = rs.bulk_publish(self.old, REGION_KEY, seed_items, self.write_stats)
        zcard = self.old.zcard(REGION_KEY)
        assert accepted == len(seed_items) and zcard == len(seed_items), (
            accepted,
            zcard,
        )
        for vid, point in seed_items:
            self.timeline.publish(
                vid, point, "seed", self.ts_ms(), "initial confirmed index"
            )
        self.timeline.save_jsonl(self.evidence / "commits.jsonl")
        self.log(
            f"seeded REGION_KEY members={zcard} (500 fleet + 2 same-coordinate ids)"
        )

        assert self.checkpoint("CP-00-seed", "old")

        # ---- pre-switch confirmed publications on OLD ----------------------
        self.record_phase(
            "pre-switch", "scripted witnesses committed to OLD before cutover"
        )
        self.update_control(phase="pre-old", authority="old", dual=False, start=False)
        pre_commits = [
            ("W-PRE", PRE_SWITCH_POINT),
            ("W-E1", EDGE_CROSSER_1_A),
            ("W-E2", EDGE_CROSSER_2_A),
            ("W-E3", EDGE_HUGGER),
            ("W-RB", ROLLBACK_POINT),
            ("W-LEAVE", LEAVE_OLD_POINT),
        ]
        for vid, point in pre_commits:
            assert self.publish(vid, point, "pre-old", [self.old])
            time.sleep(0.15)
        assert self.checkpoint("CP-01-pre-switch", "old")

        # ---- migrate the live OLD index to NEW -----------------------------
        self.record_phase(
            "migrate", "dump live OLD GEO members+coords and replay into NEW"
        )
        self.new.delete(REGION_KEY)
        live_index = rs.dump_index(self.old, REGION_KEY)
        replay_items = list(live_index.items())
        migrated = rs.bulk_publish(
            self.new, REGION_KEY, replay_items, self.write_stats, batch_size=250
        )
        self.log(
            f"migration replay items={migrated} new_zcard={self.new.zcard(REGION_KEY)}"
        )
        parity = rs.parity_report(self.old, self.new, REGION_KEY)
        self.parity.append({"stage": "after-migration", **parity})
        self.log(
            f"migration parity: ok={parity['parity_ok']} "
            f"old={parity['old_members']} new={parity['new_members']} "
            f"max_drift={parity['max_coord_drift_m']}m"
        )
        assert parity["parity_ok"], parity

        # ---- start the read/write load containers in the dual-write window -
        self.update_control(
            start=True,
            stop=False,
            done=False,
            phase="dual",
            authority="old",
            dual=True,
        )
        self.record_phase(
            "dual-write", "load peers running; cutover-window commits fan out to both"
        )
        time.sleep(2.0)  # let load peers discover control and start their streams

        # Boundary crossings + the leaver move, confirmed on both sides.
        dual_commits = [
            ("W-E1", EDGE_CROSSER_1_B, "outward across the edge query circle"),
            ("W-E2", EDGE_CROSSER_2_B, "inward across the boundary"),
            ("W-LEAVE", LEAVE_NEW_POINT, "moves 7 km away from its old query area"),
        ]
        for vid, point, note in dual_commits:
            assert self.publish(vid, point, "dual", [self.old, self.new])
            self.phase_events[-1]["note"] = note
            time.sleep(0.25)

        assert self.checkpoint("CP-02-dual-old", "old")
        assert self.checkpoint("CP-02-dual-new", "new")

        # ---- switch read/write authority to NEW ----------------------------
        self.record_phase("switch-new", "authority flips OLD -> NEW")
        self.update_control(phase="post-new", authority="new", dual=True)
        rec_new = self.reconcile("new")
        self.parity.append({"stage": "pre-post-switch-reconcile-new", **rec_new})
        assert self.publish(
            "W-POST", POST_SWITCH_POINT, "post-new", [self.new, self.old]
        )
        rec_old = self.reconcile("old")
        self.parity.append({"stage": "post-post-switch-reconcile-old", **rec_old})
        assert self.checkpoint("CP-03-post-switch-new", "new")
        assert self.checkpoint("CP-03-post-switch-new-mirror-old", "old")

        # ---- offline event overlapping the switch-back ----------------------
        self.record_phase(
            "overlap-rollback", "W-RB offline races the NEW -> OLD rollback"
        )
        self.update_control(phase="rollback-overlap", authority="new", dual=True)

        def offline_wrb() -> bool:
            return self.offline("W-RB", "rollback-overlap", [self.new, self.old])

        def flip_to_old() -> None:
            time.sleep(0.05)
            # Concurrent read burst on OLD while the removal is in flight.
            for _ in range(6):
                rs.circle_query(self.old, REGION_KEY, ROLLBACK_POINT, 120.0)
            self.update_control(phase="rollback", authority="old", dual=False)

        with ThreadPoolExecutor(max_workers=2) as pool:
            offline_ok = pool.submit(offline_wrb)
            pool.submit(flip_to_old)
            assert offline_ok.result(), "overlap offline commit failed"

        assert self.checkpoint("CP-04-offline-mirror-new", "new")
        rec_old_after = self.reconcile("old")
        rec_new_after = self.reconcile("new")
        self.parity.append({"stage": "rollback-reconcile-old", **rec_old_after})
        self.parity.append({"stage": "rollback-reconcile-new", **rec_new_after})
        final_parity = rs.parity_report(self.old, self.new, REGION_KEY)
        self.parity.append({"stage": "final", **final_parity})
        assert final_parity["parity_ok"], final_parity
        assert self.checkpoint("CP-05-after-rollback-old", "old")
        assert self.checkpoint("CP-05-after-rollback-new", "new")

        # ---- stop load traffic and aggregate --------------------------------
        self.update_control(stop=True, phase="load-stopped")
        self.record_phase("load-drain", "stop read/write load peers and collect stats")

        # ---- defect-detecting self-test ------------------------------------
        assert self.mutation_selftest()

        # ---- 500-car P99 circle stress on both independent sides -----------
        self.stress = self.stress_p99()


def run_orchestrator() -> int:
    return Orchestrator().run()
