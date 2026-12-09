"""Acceptance drill for per-field hash cutover between two independent Redis.

Runs unchanged inside the batch laboratory with ``--peers 3``: every peer
container executes this module with a distinct ``LAB_PEER``.  Peers 1 and 2
are pure production writers; peer 0 runs a writer as well and additionally
drives the drill timeline (incident injection, OLD->NEW cutover and NEW->OLD
rollback, per-field reconciliation, latency and memory gates).

The same module also provides ``--mode selftest``, a single-process fast
protocol check used for iteration, and a :class:`Drill` class that the
independent review probes can import and drive directly.

Exit code is 0 only when every delivered invariant and both performance gates
pass.  All output is plain terminal text, including the per-field
old-vs-new reconciliation table and the request group whose copy crosses an
expiry instant.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import random
import threading
import time
from pathlib import Path
from typing import Any, Optional

from .protocol import (
    CHANGE_APPLIED,
    CHANGE_DUPLICATE,
    CHANGE_STALE,
    Change,
    now_ms,
)
from .store import (
    CutoverManager,
    Endpoint,
    memory_gate,
    overall_stats,
    wait_for_redis,
)

EVIDENCE_DIR = "device_cutover_evidence"
LATENCY_GATE_MS = 40.0
MEMORY_GATE_MIB_PER_10K = 8.0

# Fields tracked through the whole drill and shown in the reconciliation table.
TRACKED_FIELDS = [
    "long-device-001",
    "long-stable",
    "short-lease-001",
    "base-long-00",
    "base-short-00",
    "ghost",
    "reborn",
    "fresh",
    "neighbor",
    "new-authority-field",
    "post-rollback-field",
    "order-probe",
    "shared-reg-a",
    "shared-reg-b",
]

PROFILES: dict[str, dict[str, Any]] = {
    "full": {
        "workload_s": 108.0,
        "rate_per_peer": 26.0,
        "pool_fields": 48,
        "ghost_ttl_ms": 1500,
        "reborn_ttl_ms": 900,
        "fresh_v1_ttl_ms": 4000,
        "fresh_extend_ttl_ms": 12000,
        "neighbor_ttl_ms": 3000,
        "marker_ttl_ms": 300_000,
        "evidence_wait_s": 45.0,
    },
    "quick": {
        "workload_s": 46.0,
        "rate_per_peer": 20.0,
        "pool_fields": 24,
        "ghost_ttl_ms": 800,
        "reborn_ttl_ms": 500,
        "fresh_v1_ttl_ms": 2200,
        "fresh_extend_ttl_ms": 6000,
        "neighbor_ttl_ms": 1400,
        "marker_ttl_ms": 120_000,
        "evidence_wait_s": 25.0,
    },
}


def log(message: str) -> None:
    peer = os.environ.get("LAB_PEER", "-")
    print(
        f"[dc {time.strftime('%H:%M:%S')} pid={os.getpid()} peer={peer}] {message}",
        flush=True,
    )


class CheckRecorder:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []

    def check(self, name: str, ok: bool, detail: Any = "") -> bool:
        self.checks.append({"name": name, "ok": bool(ok), "detail": _jsonable(detail)})
        print(
            f"[CHECK] {'PASS' if ok else 'FAIL'} {name} :: {_short(detail)}",
            flush=True,
        )
        return bool(ok)

    @property
    def all_ok(self) -> bool:
        return all(item["ok"] for item in self.checks)


def _jsonable(value: Any) -> Any:
    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        return repr(value)


def _short(detail: Any, limit: int = 240) -> str:
    text = (
        detail
        if isinstance(detail, str)
        else json.dumps(_jsonable(detail), ensure_ascii=False)
    )
    return text if len(text) <= limit else text[: limit - 1] + "…"


def print_table(rows: list[dict[str, Any]]) -> None:
    header = (
        f"{'field':<22} {'side':<4} {'exists':<6} {'value':<20} "
        f"{'pxat_ms':<15} {'remain_ms':<11} {'ver':<5} {'fenced'}"
    )
    print("-" * len(header) + "-" * 8, flush=True)
    print(
        "PER-FIELD RECONCILIATION (absolute deadlines, both independent Redis)",
        flush=True,
    )
    print(header, flush=True)
    for row in rows:
        field = str(row.get("field", "?"))[:22]
        for side in ("old", "new"):
            cell = row.get(side) or {}
            if "error" in cell:
                print(f"{field:<22} {side:<4} ERROR {cell['error']}", flush=True)
                continue
            value = str(cell.get("value") or "")[:20]
            pxat = cell.get("pxat_ms")
            remain = cell.get("ttl_remaining_ms")
            print(
                f"{field:<22} {side:<4} {str(cell.get('exists')):<6} {value:<20} "
                f"{str(pxat):<15} {str(remain):<11} {str(cell.get('meta_version')):<5} "
                f"{cell.get('fenced')}",
                flush=True,
            )
    print("-" * 96, flush=True)


def wait_field_absent(manager: CutoverManager, field: str, timeout_s: float) -> bool:
    deadline = time.monotonic() + timeout_s
    keys = manager.keys
    while time.monotonic() < deadline:
        old = manager.eps["old"].field_row(keys, field)
        new = manager.eps["new"].field_row(keys, field)
        if not old.get("exists") and not new.get("exists"):
            return True
        time.sleep(0.05)
    return False


def wait_field_present(manager: CutoverManager, field: str, timeout_s: float) -> bool:
    return manager.wait_converged([field], timeout_s=timeout_s)


def final_row_agrees(row: dict[str, Any]) -> bool:
    old = row.get("old") or {}
    new = row.get("new") or {}
    if "error" in old or "error" in new:
        return False
    return (
        old.get("exists") == new.get("exists")
        and old.get("pxat_ms") == new.get("pxat_ms")
        and old.get("meta_version") == new.get("meta_version")
    )


def sleep_until_wall_ms(target_ms: int) -> None:
    delay = (target_ms - now_ms()) / 1000.0
    if delay > 0:
        time.sleep(delay)


# ---------------------------------------------------------------------------
# Writer workload (one long-lived process per peer container)
# ---------------------------------------------------------------------------


class Writer:
    def __init__(
        self,
        manager: CutoverManager,
        peer_index: int,
        profile: dict[str, Any],
        *,
        duration_s: float,
    ) -> None:
        self.manager = manager
        self.peer_index = peer_index
        self.profile = profile
        self.duration_s = duration_s
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.ops = 0
        self.unexpected: list[str] = []
        self._rng = random.Random(0xDC00 + peer_index * 7919)

    def start(self) -> None:
        self.thread = threading.Thread(
            target=self.run, name=f"writer-peer-{self.peer_index}", daemon=True
        )
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=10)

    def run(self) -> None:
        p = self.profile
        rng = self._rng
        pool = [f"w{self.peer_index}-f{i:03d}" for i in range(int(p["pool_fields"]))]
        shared = ["shared-reg-a", "shared-reg-b"]
        deadline = time.monotonic() + self.duration_s
        next_at = time.perf_counter()
        count = 0
        while not self.stop_event.is_set() and time.monotonic() < deadline:
            roll = rng.random()
            field = rng.choice(pool + shared)
            try:
                if roll < 0.55:
                    if rng.random() < 0.45:
                        ttl = None  # long-lived field
                    else:
                        ttl = rng.choice([2000, 4000, 8000, 15000, 30000])
                    change = Change.set_field(
                        field,
                        f"p{self.peer_index}-op{count}-{rng.randrange(1 << 20)}",
                        ttl_ms=ttl,
                        idem_ttl_ms=int(p["marker_ttl_ms"]),
                    )
                elif roll < 0.72:
                    change = Change.extend(
                        field,
                        ttl_ms=rng.choice([3000, 6000, 12000, 20000]),
                    )
                elif roll < 0.88:
                    change = Change.delete(field)
                else:
                    change = Change.persist(field)
                self.manager.submit(change)
                self.ops += 1
                count += 1
            except Exception as exc:  # the drill must surface every failed write
                self.unexpected.append(f"{field}: {type(exc).__name__}: {exc}")
                log(f"peer {self.peer_index} write failure: {self.unexpected[-1]}")
            # Steady pacing; keep the loop responsive to stop.
            rate = float(p["rate_per_peer"])
            next_at += 1.0 / rate
            delay = next_at - time.perf_counter()
            if delay > 0:
                if self.stop_event.wait(delay):
                    break
            elif delay < -1.0:
                next_at = time.perf_counter()


# ---------------------------------------------------------------------------
# Coordinator timeline (runs only in LAB_PEER=0)
# ---------------------------------------------------------------------------


class Drill:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.profile = PROFILES["quick" if args.quick else "full"]
        self.experiment = os.environ.get("LAB_EXPERIMENT") or f"local-{os.getpid()}"
        self.prefix = args.prefix or f"dc-{self.experiment}"
        self.evidence_root = Path(args.evidence_root)
        self.manager = (
            CutoverManager.from_env(self.prefix)
            if not args.old_url
            else (
                CutoverManager(
                    Endpoint.from_url("old", args.old_url),
                    Endpoint.from_url("new", args.new_url or args.old_url),
                    self.prefix,
                )
            )
        )
        self.recorder = CheckRecorder()
        self.writer: Optional[Writer] = None
        self.switch_records: list[dict[str, Any]] = []
        self.stale_envelopes: list[dict[str, Any]] = []

    # -- setup ---------------------------------------------------------------

    def prepare(self) -> None:
        wait_for_redis(self.manager.eps.values(), timeout_s=40)
        info_old = self.manager.eps["old"].server_info()
        info_new = self.manager.eps["new"].server_info()
        log(
            "endpoints ready "
            f"OLD redis={info_old.get('redis_version')} run_id={str(info_old.get('run_id'))[:12]} "
            f"NEW redis={info_new.get('redis_version')} run_id={str(info_new.get('run_id'))[:12]} "
            f"prefix={self.prefix}"
        )
        # Never FLUSHDB: only our own namespaced keys are touched.
        keys = self.manager.keys
        for side in ("old", "new"):
            ep = self.manager.eps[side]
            ep.delete_keys(
                keys.data,
                keys.meta,
                keys.control,
                keys.fence,
                f"{self.prefix}:barrier:ready",
            )
            for tag in ("10k",):
                ep.delete_keys(keys.mem_data(tag), keys.mem_meta(tag))
        self.manager.bootstrap(active="old")

        # Baseline registration hash: long-term and short-term fields side by
        # side, all written through the versioned path on the OLD authority.
        # Long-lived fields are created with a value and no TTL via ``set``
        # (the persist action only clears the TTL of an existing field).
        baseline = [
            Change.set_field(
                "long-device-001",
                "device-long-001-value",
                ttl_ms=None,
                change_id=f"{self.prefix}-seed-long-1",
            ),
            Change.set_field(
                "long-stable",
                "long-stable-value",
                ttl_ms=None,
                change_id=f"{self.prefix}-seed-long-2",
            ),
            Change.set_field(
                "short-lease-001",
                "lease-001-value",
                ttl_ms=180_000,
                change_id=f"{self.prefix}-seed-short-1",
            ),
        ]
        for i in range(20):
            baseline.append(
                Change.set_field(
                    f"base-long-{i:02d}",
                    f"base-long-{i}-value",
                    ttl_ms=None,
                    change_id=f"{self.prefix}-seed-bl-{i}",
                )
            )
            baseline.append(
                Change.set_field(
                    f"base-short-{i:02d}",
                    f"base-short-{i}",
                    ttl_ms=120_000,
                    change_id=f"{self.prefix}-seed-bs-{i}",
                )
            )
        for change in baseline:
            self.manager.submit(change)
        report = self.manager.reconcile("old", "new")
        self.recorder.check(
            "baseline-migration-per-field",
            report.ok and report.errors == [],
            {
                "checked": report.checked,
                "applied": report.applied,
                "errors": report.errors,
            },
        )
        converged = self.manager.wait_converged(
            ["long-device-001", "short-lease-001", "base-long-00", "base-short-00"],
            timeout_s=15,
        )
        self.recorder.check("baseline-both-sides-converged", converged)
        print_table(
            self.manager.reconciliation_table(
                [
                    "long-device-001",
                    "long-stable",
                    "short-lease-001",
                    "base-long-00",
                    "base-short-00",
                ]
            )
        )
        # Release peer writers.
        self.manager.eps["old"].client.set(f"{self.prefix}:barrier:ready", b"1")
        log("baseline seeded; ready barrier published")

    def wait_ready(self, timeout_s: float = 90.0) -> bool:
        key = f"{self.prefix}:barrier:ready"
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            try:
                if self.manager.eps["old"].client.get(key) == b"1":
                    return True
            except Exception:
                pass
            time.sleep(0.1)
        return False

    # -- incident A ---------------------------------------------------------

    def incident_resurrection(self) -> None:
        p = self.profile
        m = self.manager
        keys = m.keys
        ch_ghost = Change.set_field(
            "ghost",
            "ghost-value-v1",
            ttl_ms=int(p["ghost_ttl_ms"]),
            change_id=f"{self.prefix}-ghost-v1",
        )
        receipt = m.submit(ch_ghost)
        log(
            f"INCIDENT-A register ghost ver={receipt.version} pxat={ch_ghost.pxat_ms} "
            f"ttl={p['ghost_ttl_ms']}ms via {receipt.side}"
        )
        # A whole-key migrator snapshots value + deadline at this instant;
        # the envelope below carries the same captured deadline/version.
        captured_pxat = ch_ghost.pxat_ms
        self.stale_envelopes.append(
            {
                "field": "ghost",
                "value": "ghost-value-v1",
                "pxat_ms": captured_pxat,
                "version": receipt.version,
                "label": "ghost-v1-snapshot",
            }
        )

        died = wait_field_absent(m, "ghost", timeout_s=p["ghost_ttl_ms"] / 1000 + 4)
        self.recorder.check(
            "A1-ghost-disappears-at-its-deadline",
            died,
            {"pxat_ms": captured_pxat, "now_ms": now_ms()},
        )

        # The copy group crosses the expiry instant: replay the pre-expiry
        # snapshot envelope with its original fencing version on BOTH sides.
        log("COPY-GROUP start: delayed per-field copy crossing expiry instant")
        for side in ("new", "old"):
            ep = m.eps[side]
            stale = Change(
                field="ghost",
                action="set",
                value="ghost-value-v1",
                pxat_ms=captured_pxat,
                change_id=f"{self.prefix}-copy-ghost-{side}",
            )
            code, current = ep.apply_replica(keys, stale, receipt.version)
            verdict = {
                CHANGE_APPLIED: "applied",
                CHANGE_DUPLICATE: "duplicate",
                CHANGE_STALE: "stale-skip",
            }.get(code, f"code={code}")
            print(
                f"[COPY-GROUP] req=copy-ghost-{side} field=ghost action=set "
                f"value=ghost-value-v1 pxat={captured_pxat} ver={receipt.version} "
                f"-> {side} code={code} ({verdict}) meta_current={current}",
                flush=True,
            )
            self.recorder.check(
                f"A2-stale-copy-fenced-{side}",
                code in (CHANGE_STALE, CHANGE_DUPLICATE),
                {"code": code, "current": current},
            )
        m.reconcile_both()
        rows = m.reconciliation_table(["ghost"])
        print_table(rows)
        ghost_ok = wait_field_absent(m, "ghost", timeout_s=3)
        versions = {row["old"]["meta_version"] for row in rows} | {
            row["new"]["meta_version"] for row in rows
        }
        self.recorder.check(
            "A3-expired-field-does-not-resurrect",
            ghost_ok and versions == {receipt.version},
            {"rows": rows, "expected_version": receipt.version},
        )

        # A genuinely new business registration after expiry is a new accepted
        # change and must create the field again with a fresh deadline.
        ch_reborn_1 = Change.set_field(
            "reborn",
            "reborn-v1",
            ttl_ms=int(p["reborn_ttl_ms"]),
            change_id=f"{self.prefix}-reborn-v1",
        )
        r1 = m.submit(ch_reborn_1)
        wait_field_absent(m, "reborn", timeout_s=p["reborn_ttl_ms"] / 1000 + 4)
        ch_reborn_2 = Change.set_field(
            "reborn",
            "reborn-re-registered",
            ttl_ms=300_000,
            change_id=f"{self.prefix}-reborn-v2-legitimate",
        )
        r2 = m.submit(ch_reborn_2)
        ok = wait_field_present(m, "reborn", timeout_s=8)
        row = m.reconciliation_table(["reborn"])[0]
        self.recorder.check(
            "A4-legitimate-reregister-gets-new-version-and-deadline",
            ok
            and row["old"]["exists"]
            and row["new"]["exists"]
            and row["old"]["meta_version"] == r2.version == r1.version + 1
            and row["old"]["pxat_ms"] == ch_reborn_2.pxat_ms
            and row["new"]["pxat_ms"] == ch_reborn_2.pxat_ms,
            row,
        )

    # -- incident B ----------------------------------------------------------

    def incident_stale_deadline(self) -> None:
        p = self.profile
        m = self.manager
        ch_f1 = Change.set_field(
            "fresh",
            "fresh-value-v1",
            ttl_ms=int(p["fresh_v1_ttl_ms"]),
            change_id=f"{self.prefix}-fresh-v1",
        )
        r_f1 = m.submit(ch_f1)
        ch_n = Change.set_field(
            "neighbor",
            "neighbor-value",
            ttl_ms=int(p["neighbor_ttl_ms"]),
            change_id=f"{self.prefix}-neighbor-v1",
        )
        m.submit(ch_n)
        m.submit(
            Change.persist(
                "long-stable", change_id=f"{self.prefix}-long-stable-refresh"
            )
        )
        log(
            f"INCIDENT-B fresh v1 deadline={ch_f1.pxat_ms} (ttl={p['fresh_v1_ttl_ms']}ms); "
            f"neighbor deadline={ch_n.pxat_ms}"
        )

        time.sleep(1.2 if not self.args.quick else 0.7)
        ch_f2 = Change.set_field(
            "fresh",
            "fresh-value-v2-updated",
            ttl_ms=int(p["fresh_extend_ttl_ms"]),
            change_id=f"{self.prefix}-fresh-v2-update",
        )
        r_f2 = m.submit(ch_f2)
        log(
            f"INCIDENT-B fresh update accepted ver={r_f2.version} new deadline={ch_f2.pxat_ms} "
            f"(old deadline={ch_f1.pxat_ms})"
        )
        self.stale_envelopes.append(
            {
                "field": "fresh",
                "value": "fresh-value-v1",
                "pxat_ms": ch_f1.pxat_ms,
                "version": r_f1.version,
                "label": "fresh-v1-old-deadline",
            }
        )

        # Cross the OLD deadline of the pre-update value.  The updated field
        # must still be alive and carry the LAST accepted absolute deadline.
        sleep_until_wall_ms(ch_f1.pxat_ms + 600)
        rows = m.reconciliation_table(["fresh", "neighbor", "long-stable"])
        print_table(rows)
        fresh_row = m.reconciliation_table(["fresh"])[0]
        fresh_ok = (
            fresh_row["old"]["exists"]
            and fresh_row["new"]["exists"]
            and fresh_row["old"]["pxat_ms"] == ch_f2.pxat_ms
            and fresh_row["new"]["pxat_ms"] == ch_f2.pxat_ms
            and (fresh_row["old"]["ttl_remaining_ms"] or 0) > 0
        )
        self.recorder.check(
            "B1-updated-field-keeps-last-accepted-deadline",
            fresh_ok,
            {"expected_pxat": ch_f2.pxat_ms, "row": fresh_row},
        )

        neighbor_gone = wait_field_absent(m, "neighbor", timeout_s=6)
        neighbor_row = m.reconciliation_table(["neighbor"])[0]
        self.recorder.check(
            "B2-neighbor-expires-on-its-own-deadline",
            neighbor_gone and not neighbor_row["old"]["exists"],
            neighbor_row,
        )
        fresh_still = m.reconciliation_table(["fresh"])[0]
        self.recorder.check(
            "B3-other-field-ttl-independent",
            fresh_still["old"]["exists"]
            and fresh_still["new"]["exists"]
            and fresh_still["old"]["pxat_ms"] == ch_f2.pxat_ms,
            fresh_still,
        )
        long_row = m.reconciliation_table(["long-stable"])[0]
        self.recorder.check(
            "B4-long-field-remains-persistent",
            long_row["old"]["exists"]
            and long_row["old"]["pxat_ms"] is None
            and long_row["new"]["pxat_ms"] is None,
            long_row,
        )

    # -- switch probes -------------------------------------------------------

    def out_of_order_delivery_probe(self) -> None:
        """Reversed delivery of set/delete versions must not erase final state."""
        m = self.manager
        keys = m.keys
        field = "order-probe"
        final_change = Change(
            field=field,
            action="set",
            value="final-state",
            pxat_ms=now_ms() + 300_000,
            change_id=f"{self.prefix}-order-final-v11",
        )
        delete_change = Change(
            field=field,
            action="delete",
            value=None,
            pxat_ms=None,
            change_id=f"{self.prefix}-order-delete-v10",
        )
        c_new_high, cur_high = m.eps["new"].apply_replica(keys, final_change, 11)
        c_del_late, cur_del = m.eps["new"].apply_replica(keys, delete_change, 10)
        row = m.eps["new"].field_row(keys, field)
        ok = (
            c_new_high == CHANGE_APPLIED
            and c_del_late == CHANGE_STALE
            and row["exists"]
            and row["meta_version"] == 11
        )
        self.recorder.check(
            "C1-reversed-delete-cannot-overwrite-newer-set",
            ok,
            {
                "high_code": c_new_high,
                "late_delete_code": c_del_late,
                "current": cur_del,
                "row": row,
            },
        )
        m.reconcile_both()

    def stale_replay_round(self, phase: str) -> None:
        m = self.manager
        keys = m.keys
        outcomes = []
        for env in self.stale_envelopes:
            for side in ("old", "new"):
                change = Change(
                    field=env["field"],
                    action="set",
                    value=env["value"],
                    pxat_ms=env["pxat_ms"],
                    change_id=f"{self.prefix}-replay-{phase}-{env['label']}-{side}",
                )
                code, current = m.eps[side].apply_replica(
                    keys, change, int(env["version"])
                )
                outcomes.append(
                    {
                        "env": env["label"],
                        "side": side,
                        "code": code,
                        "current": current,
                    }
                )
        m.reconcile_both()
        accepted_bad = [o for o in outcomes if o["code"] == CHANGE_APPLIED]
        self.recorder.check(
            f"C2-stale-replays-fenced-{phase}",
            not accepted_bad,
            {"outcomes": outcomes},
        )

    # -- memory gate ---------------------------------------------------------

    def memory_gate_phase(self) -> dict[str, Any]:
        tag = "10k"
        n = 10_000
        results = {}
        for side in ("old", "new"):
            ep = self.manager.eps[side]
            keys = self.manager.keys
            data_key = keys.mem_data(tag)
            meta_key = keys.mem_meta(tag)
            ep.client.delete(data_key, meta_key)
            pipe = ep.client.pipeline(transaction=False)
            batch = 500
            for i in range(n):
                field = f"m{i:05d}"
                pipe.hset(data_key, field, f"device-payload-{i}")
                pipe.hset(meta_key, field, 1)
                if i % 5 == 0:
                    pipe.hpexpireat(data_key, now_ms() + 3_600_000, field)
                if (i + 1) % batch == 0:
                    pipe.execute()
            pipe.execute()
            result = memory_gate(ep, keys, tag, field_count=n)
            results[side] = result
            self.recorder.check(
                f"D1-memory-extra-under-8MiB-per-10k-{side}",
                result["pass"],
                result,
            )
            log(f"MEMORY {side}: {result}")
            ep.delete_keys(data_key, meta_key)
        return results

    # -- evidence / final report --------------------------------------------

    def write_peer_evidence(self, peer_index: int) -> Path:
        self.evidence_root.mkdir(parents=True, exist_ok=True)
        snap = self.manager.stats.snapshot()
        path = self.evidence_root / f"peer-{peer_index}.json"
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(snap, indent=2), encoding="utf-8")
        tmp.replace(path)
        return path

    def collect_peer_snapshots(self, *, wait_s: float) -> list[dict[str, Any]]:
        deadline = time.monotonic() + wait_s
        paths = (
            sorted(self.evidence_root.glob("peer-*.json"))
            if self.evidence_root.exists()
            else []
        )
        while time.monotonic() < deadline and len(paths) < int(
            os.environ.get("LAB_PEERS", "1")
        ):
            time.sleep(0.5)
            paths = sorted(self.evidence_root.glob("peer-*.json"))
        snapshots = []
        for path in paths:
            try:
                snapshots.append(json.loads(path.read_text(encoding="utf-8")))
            except Exception as exc:
                log(f"cannot read evidence {path}: {exc!r}")
        return snapshots

    def finalize(
        self, peer_snapshots: list[dict[str, Any]], memory: dict[str, Any]
    ) -> int:
        metrics = overall_stats(peer_snapshots)
        p99_ok = metrics["p99_ms"] < LATENCY_GATE_MS
        zero_fail = metrics["failures"] == 0 and all(
            s.get("failures", 0) == 0 for s in peer_snapshots
        )
        self.recorder.check("E1-normal-writes-zero-failures", zero_fail, metrics)
        self.recorder.check(
            "E2-p99-below-40ms",
            p99_ok,
            {
                "p99_ms": metrics["p99_ms"],
                "gate_ms": LATENCY_GATE_MS,
                "metrics": metrics,
            },
        )

        # Final invariant sweep over the fields that must survive the whole
        # timeline (long-lived or with long marker TTLs).  One last
        # bidirectional reconcile repairs any lagging fanout after the last
        # writer process exited.
        m = self.manager
        m.reconcile_both()
        final_fields = [
            "long-device-001",
            "long-stable",
            "short-lease-001",
            "base-long-00",
            "base-short-00",
            "reborn",
            "new-authority-field",
            "post-rollback-field",
            "order-probe",
            "shared-reg-a",
            "shared-reg-b",
        ]
        table = m.reconciliation_table(final_fields)
        print_table(table)
        agree = all(final_row_agrees(row) for row in table)
        self.recorder.check("E3-final-both-sides-per-field-agree", agree, table)

        ghost_rows = m.reconciliation_table(["ghost"])
        ghost_final = wait_field_absent(m, "ghost", timeout_s=3)
        self.recorder.check(
            "E4-ghost--still-tombstoned-after-cutover-and-rollback",
            ghost_final
            and ghost_rows[0]["old"]["meta_version"]
            == ghost_rows[0]["new"]["meta_version"],
            ghost_rows,
        )

        result = {
            "question_id": "FB-20261209-SS-T01",
            "prefix": self.prefix,
            "experiment": self.experiment,
            "profile": "quick" if self.args.quick else "full",
            "time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "checks": self.recorder.checks,
            "metrics": metrics,
            "memory": memory,
            "switches": self.switch_records,
            "table_final": table,
            "result": "PASS" if self.recorder.all_ok else "FAIL",
        }
        self.evidence_root.mkdir(parents=True, exist_ok=True)
        summary_path = self.evidence_root / "summary.json"
        summary_path.write_text(
            json.dumps(result, indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        print("", flush=True)
        print(
            f"DRILL RESULT: {result['result']} | checks={len(self.recorder.checks)} "
            f"passed={sum(c['ok'] for c in self.recorder.checks)} | "
            f"writes={metrics['accepted']} failures={metrics['failures']} | "
            f"P99={metrics['p99_ms']}ms (gate {LATENCY_GATE_MS}ms) | "
            f"memory_meta={memory.get('old', {}).get('meta_mib_per_10k')} MiB/10k "
            f"(gate {MEMORY_GATE_MIB_PER_10K})",
            flush=True,
        )
        print(f"summary written to {summary_path}", flush=True)
        return 0 if self.recorder.all_ok else 1

    # -- main timeline -------------------------------------------------------

    def run_coordinator(self) -> int:
        args = self.args
        p = self.profile
        self.prepare()

        # Peer 0 is itself one of the three production writer processes.
        self.writer = Writer(
            self.manager, 0, p, duration_s=float(args.duration or p["workload_s"])
        )
        self.writer.start()
        log("three writer processes active (peer0 writer thread + peer1/2 containers)")

        try:
            self.incident_resurrection()
            self.incident_stale_deadline()
            self.out_of_order_delivery_probe()

            log("=== CUTOVER OLD -> NEW (writers keep running) ===")
            sw1 = self.manager.cutover_to_new()
            self.switch_records.append(_switch_summary(sw1))
            self.recorder.check(
                "S1-cutover-old-to-new-effective",
                self.manager.active == "new"
                and not sw1["first_drain"]["errors"]
                and not sw1["second_drain"]["errors"],
                _switch_summary(sw1),
            )
            time.sleep(2.0)
            print_table(
                self.manager.reconciliation_table(
                    [
                        "ghost",
                        "fresh",
                        "neighbor",
                        "long-device-001",
                        "shared-reg-a",
                        "shared-reg-b",
                    ]
                )
            )

            r_new = self.manager.submit(
                Change.set_field(
                    "new-authority-field",
                    "written-by-new-authority",
                    ttl_ms=300_000,
                    change_id=f"{self.prefix}-new-authority-write",
                )
            )
            self.recorder.check(
                "S2-write-accepted-by-new-replicates-to-old",
                self.manager.wait_converged(["new-authority-field"], timeout_s=10)
                and self.manager.active == "new",
                {"receipt": dataclasses.asdict(r_new)},
            )
            self.stale_replay_round("post-cutover")
            self.recorder.check(
                "S3-ghost-dead-while-new-is-authority",
                wait_field_absent(self.manager, "ghost", timeout_s=3),
            )

            log("=== ROLLBACK NEW -> OLD (writers keep running) ===")
            sw2 = self.manager.rollback_to_old()
            self.switch_records.append(_switch_summary(sw2))
            self.recorder.check(
                "S4-rollback-new-to-old-effective",
                self.manager.active == "old"
                and not sw2["first_drain"]["errors"]
                and not sw2["second_drain"]["errors"],
                _switch_summary(sw2),
            )
            time.sleep(2.0)
            r_rb = self.manager.submit(
                Change.set_field(
                    "post-rollback-field",
                    "written-after-rollback",
                    ttl_ms=300_000,
                    change_id=f"{self.prefix}-post-rollback-write",
                )
            )
            self.recorder.check(
                "S5-write-after-rollback-converges",
                self.manager.wait_converged(["post-rollback-field"], timeout_s=10)
                and self.manager.active == "old",
                {"receipt": dataclasses.asdict(r_rb)},
            )
            self.recorder.check(
                "S6-new-tenure-changes-survive-rollback",
                self.manager.wait_converged(["new-authority-field"], timeout_s=10),
            )
            print_table(
                self.manager.reconciliation_table(
                    [
                        "new-authority-field",
                        "post-rollback-field",
                        "ghost",
                        "reborn",
                        "fresh",
                    ]
                )
            )

            self.stale_replay_round("post-rollback")
            memory = self.memory_gate_phase()

            # Let peer-0's own writer run the full workload window so its
            # latency sample covers both authority tenures, then publish its
            # evidence alongside the other two peer containers.
            duration_s = float(args.duration or p["workload_s"])
            if self.writer.thread is not None:
                self.writer.thread.join(timeout=duration_s + 25)
            peer0_snap = self.manager.stats.snapshot()
            (self.evidence_root / "peer-0.json").write_text(
                json.dumps(peer0_snap, indent=2), encoding="utf-8"
            )
            if self.writer.unexpected:
                self.recorder.check(
                    "W0-peer0-writer-no-unexpected-errors",
                    False,
                    self.writer.unexpected[:5],
                )
            else:
                self.recorder.check(
                    "W0-peer0-writer-ops", self.writer.ops > 0, {"ops": self.writer.ops}
                )

            snapshots = self.collect_peer_snapshots(wait_s=float(p["evidence_wait_s"]))
            expected_peers = int(os.environ.get("LAB_PEERS", "1"))
            if len(snapshots) < expected_peers:
                log(
                    f"warning: expected {expected_peers} peer evidence files, got {len(snapshots)}"
                )
            return self.finalize(snapshots, memory)
        except Exception as exc:
            import traceback

            traceback.print_exc()
            self.recorder.check("coordinator-exception", False, repr(exc))
            try:
                self.writer.stop()
            except Exception:
                pass
            memory = {"old": {"pass": False}, "new": {"pass": False}}
            snapshots = self.collect_peer_snapshots(wait_s=5)
            return self.finalize(snapshots, memory)
        finally:
            self.manager.close()

    # -- single-process selftest -------------------------------------------

    def run_selftest(self) -> int:
        m = self.manager
        self.prepare()
        try:
            self.incident_resurrection()
            self.incident_stale_deadline()
            self.out_of_order_delivery_probe()
            sw1 = m.cutover_to_new()
            self.recorder.check(
                "selftest-cutover",
                m.active == "new" and not sw1["second_drain"]["errors"],
                _switch_summary(sw1),
            )
            m.submit(
                Change.set_field(
                    "new-authority-field",
                    "new",
                    ttl_ms=300_000,
                    change_id=f"{self.prefix}-st-new",
                )
            )
            sw2 = m.rollback_to_old()
            self.recorder.check(
                "selftest-rollback",
                m.active == "old" and not sw2["second_drain"]["errors"],
                _switch_summary(sw2),
            )
            m.submit(
                Change.set_field(
                    "post-rollback-field",
                    "old",
                    ttl_ms=300_000,
                    change_id=f"{self.prefix}-st-rb",
                )
            )
            self.recorder.check(
                "selftest-converged",
                m.wait_converged(
                    ["new-authority-field", "post-rollback-field", "reborn"],
                    timeout_s=10,
                ),
            )
            self.memory_gate_phase()
            metrics = overall_stats([m.stats.snapshot()])
            self.recorder.check(
                "selftest-p99", metrics["p99_ms"] < LATENCY_GATE_MS, metrics
            )
            result = "PASS" if self.recorder.all_ok else "FAIL"
            print(
                f"SELFTEST RESULT: {result} checks={len(self.recorder.checks)}",
                flush=True,
            )
            self.evidence_root.mkdir(parents=True, exist_ok=True)
            (self.evidence_root / "selftest.json").write_text(
                json.dumps(
                    {
                        "result": result,
                        "checks": self.recorder.checks,
                        "metrics": metrics,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            return 0 if self.recorder.all_ok else 1
        except Exception:
            import traceback

            traceback.print_exc()
            return 1
        finally:
            m.close()


def _switch_summary(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "generation": record["generation"],
        "active": record["active"],
        "from": record["from"],
        "first_drain": record["first_drain"],
        "second_drain": record["second_drain"],
    }


# ---------------------------------------------------------------------------
# Peer entry points
# ---------------------------------------------------------------------------


def wait_ready_barrier(
    manager: CutoverManager, prefix: str, timeout_s: float = 120.0
) -> bool:
    key = f"{prefix}:barrier:ready"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if manager.eps["old"].client.get(key) == b"1":
                return True
        except Exception:
            pass
        time.sleep(0.1)
    return False


def run_worker_peer(args: argparse.Namespace, peer_index: int) -> int:
    profile = PROFILES["quick" if args.quick else "full"]
    experiment = os.environ.get("LAB_EXPERIMENT") or f"local-{os.getpid()}"
    prefix = args.prefix or f"dc-{experiment}"
    evidence_root = Path(args.evidence_root)
    manager = (
        CutoverManager.from_env(prefix)
        if not args.old_url
        else CutoverManager(
            Endpoint.from_url("old", args.old_url),
            Endpoint.from_url("new", args.new_url or args.old_url),
            prefix,
        )
    )
    wait_for_redis(manager.eps.values(), timeout_s=40)
    manager._stop.clear()
    manager._poller = threading.Thread(
        target=manager._poll_control_loop,
        name=f"ctl-poll-peer-{peer_index}",
        daemon=True,
    )
    manager._poller.start()

    if not wait_ready_barrier(manager, prefix, timeout_s=120):
        log(f"peer {peer_index}: ready barrier never appeared")
        manager.close()
        return 2

    writer = Writer(
        manager,
        peer_index,
        profile,
        duration_s=float(args.duration or profile["workload_s"]),
    )
    writer.run()
    evidence_root.mkdir(parents=True, exist_ok=True)
    snap = manager.stats.snapshot()
    (evidence_root / f"peer-{peer_index}.json").write_text(
        json.dumps(snap, indent=2), encoding="utf-8"
    )
    log(
        f"peer {peer_index} done ops={writer.ops} accepted={snap['accepted']} "
        f"failures={snap['failures']} p99={snap['p99_ms']}ms unexpected={len(writer.unexpected)}"
    )
    manager.close()
    return 1 if snap["failures"] > 0 or writer.unexpected else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("drill", "selftest"), default="drill")
    parser.add_argument(
        "--quick", action="store_true", help="compressed timeline for fast iteration"
    )
    parser.add_argument(
        "--duration", type=float, default=None, help="writer duration seconds"
    )
    parser.add_argument(
        "--rate", type=float, default=None, help="ops/s per peer (profile default)"
    )
    parser.add_argument("--pool-fields", type=int, default=None)
    parser.add_argument("--evidence-root", default=EVIDENCE_DIR)
    parser.add_argument(
        "--prefix", default=None, help="key prefix (default dc-$LAB_EXPERIMENT)"
    )
    parser.add_argument(
        "--old-url", default=None, help="override OLD endpoint URL (host env otherwise)"
    )
    parser.add_argument("--new-url", default=None, help="override NEW endpoint URL")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.rate is not None:
        PROFILES["full"]["rate_per_peer"] = args.rate
        PROFILES["quick"]["rate_per_peer"] = args.rate
    if args.pool_fields is not None:
        PROFILES["full"]["pool_fields"] = args.pool_fields
        PROFILES["quick"]["pool_fields"] = args.pool_fields

    peer = int(os.environ.get("LAB_PEER", "0"))
    peers = int(os.environ.get("LAB_PEERS", "1"))
    log(f"device_cutover mode={args.mode} quick={args.quick} peer={peer}/{peers}")

    if args.mode == "selftest":
        drill = Drill(args)
        return drill.run_selftest()

    if peer == 0 and peers > 1:
        drill = Drill(args)
        return drill.run_coordinator()
    if peer == 0:
        # Single-process drill: coordinator also owns the only writer and the
        # evidence aggregation still works with one peer file.
        drill = Drill(args)
        return drill.run_coordinator()
    return run_worker_peer(args, peer)


if __name__ == "__main__":
    raise SystemExit(main())
