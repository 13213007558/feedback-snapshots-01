"""Concurrent metering workload generation.

Writer threads build canonical batches for the fixed device layout.  Values
are deliberately biased toward field boundaries and the three overflow
modes so that the drill exercises the same edge conditions as the reported
production traffic ("values near the boundary, different write patterns on
the two ends").
"""

from __future__ import annotations

import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .protocol import BatchRequest, Op
from .schema import DEVICE_FIELDS
from .store import Endpoint, PeerCounters, Router

DEVICE_COUNT = 24
STORM_COUNT = 12
STORM_IDS = [f"storm-{index:03d}" for index in range(STORM_COUNT)]
STORM_COPIES_PER_PEER = 16

# Boundary-heavy argument pools per encoding.  Small in-range deltas keep
# the steady traffic realistic; the extreme values force WRAP/SAT/FAIL.
_BOUNDARY_ARGS: dict[str, tuple[int, ...]] = {
    "u8": (250, 255, 256, 300, -1, -200, 100, 127, 128),
    "u16": (65530, 65535, 65536, 1000, -1, -65535, 40000),
    "i8": (127, 128, 200, -128, -129, -200, 120, -120, 1),
}
_SMALL_DELTA = (-3, -2, -1, 0, 1, 1, 2, 3, 5)
_POLICIES = ("WRAP", "WRAP", "WRAP", "SAT", "SAT", "FAIL")


def device_id(index: int) -> str:
    return f"dev-{index:04d}"


def _make_op(rng: random.Random) -> Op:
    spec = rng.choice(DEVICE_FIELDS)
    roll = rng.random()
    policy = rng.choice(_POLICIES) if roll < 0.72 else None
    if roll < 0.38:
        # Explicit SET, often out of range under the chosen policy.
        value = rng.choice(_BOUNDARY_ARGS[spec.fmt])
        return Op("SET", spec.fmt, spec.offset, value, overflow=policy)
    if roll < 0.88:
        # INCRBY with a boundary-heavy or small delta.
        if rng.random() < 0.55:
            value = rng.choice(_BOUNDARY_ARGS[spec.fmt])
        else:
            value = rng.choice(_SMALL_DELTA)
        return Op("INCRBY", spec.fmt, spec.offset, value, overflow=policy)
    return Op("GET", spec.fmt, spec.offset)


def make_load_envelope(
    exp_tag: str,
    peer: int,
    thread_id: int,
    sequence: int,
    phase: str,
    generation: int,
    rng: random.Random,
) -> BatchRequest:
    device = device_id(rng.randrange(DEVICE_COUNT))
    op_count = rng.randint(1, 4)
    chosen: list[Op] = []
    used_fields: set[str] = set()
    for _ in range(op_count):
        op = _make_op(rng)
        # Prefer distinct counters within one batch so the batch exercises
        # several packed fields while still allowing same-field chains.
        key = f"{op.fmt}@{op.offset}"
        if key in used_fields and op.kind != "GET":
            continue
        used_fields.add(key)
        chosen.append(op)
    if not any(op.kind != "GET" for op in chosen):
        chosen.append(Op("INCRBY", "u8", 24, rng.choice(_SMALL_DELTA)))
    short_exp = exp_tag.replace("fs", "")[-12:]
    req_id = f"{short_exp}-p{peer}-w{thread_id}-{sequence:09d}"
    return BatchRequest(
        req_id=req_id,
        device=device,
        ops=tuple(chosen),
        overflow="WRAP",
        phase=phase,
        generation=generation,
        client=f"peer-{peer}-w{thread_id}",
    )


def run_load_round(
    router: Router,
    counters: PeerCounters,
    spec: dict[str, Any],
    peer: int,
    writers: int,
    exp_tag: str,
    rate_per_peer: int = 0,
) -> dict[str, Any]:
    """Run writer threads until the round's absolute end epoch.

    ``rate_per_peer`` caps the aggregate batch rate of this peer container;
    ``0`` means no pacing.  The cap is split evenly across writer threads so
    the fixture's small Redis containers stay within their memory budget
    while the baseline/cutover ratio is measured at the same load.
    """
    before = counters.snapshot()
    started = time.monotonic()
    end_epoch = float(spec["end_epoch"])
    phase = spec["name"]
    generation = int(spec.get("generation", 0))
    errors: list[str] = []
    errors_lock = threading.Lock()
    seq_lock = threading.Lock()
    sequence = 0
    interval_per_thread = (writers / rate_per_peer) if rate_per_peer > 0 else 0.0

    def worker(thread_id: int) -> None:
        nonlocal sequence
        rng = random.Random(f"{exp_tag}:{peer}:{thread_id}:{phase}")
        next_shot = time.monotonic()
        while time.time() < end_epoch:
            if interval_per_thread:
                now = time.monotonic()
                if now < next_shot:
                    time.sleep(min(next_shot - now, 0.05))
                    continue
                next_shot += interval_per_thread
            with seq_lock:
                sequence += 1
                seq = sequence
            envelope = make_load_envelope(
                exp_tag, peer, thread_id, seq, phase, generation, rng
            )
            try:
                router.submit(envelope)
            except Exception as exc:  # noqa: BLE001 - counted and reported
                with errors_lock:
                    if len(errors) < 5:
                        errors.append(f"{envelope.req_id}: {type(exc).__name__}: {exc}")

    threads = [
        threading.Thread(
            target=worker, args=(tid,), name=f"writer-p{peer}-{tid}", daemon=True
        )
        for tid in range(writers)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=float(spec["duration_s"]) + 30)
    elapsed = time.monotonic() - started
    after = counters.snapshot()
    delta = {key: after[key] - before[key] for key in after}
    return {
        "round": phase,
        "peer": peer,
        "kind": "load",
        "writers": writers,
        "rate_per_peer": rate_per_peer,
        "elapsed_s": round(elapsed, 3),
        "end_epoch": end_epoch,
        "delta": delta,
        "errors": errors,
    }


def build_storm_envelopes(peer: int, phase: str = "storm") -> list[BatchRequest]:
    envelopes = []
    for index, req_id in enumerate(STORM_IDS):
        envelopes.append(
            BatchRequest(
                req_id=req_id,
                device=f"stm-{index % 4:02d}",
                ops=(
                    Op("INCRBY", "u16", 0, 7, overflow="WRAP"),
                    Op("INCRBY", "u8", 16, 1, overflow="WRAP"),
                ),
                overflow="WRAP",
                phase=phase,
                generation=0,
                client=f"storm-peer-{peer}",
            )
        )
    return envelopes


def run_storm_round(endpoint: Endpoint, peer: int) -> dict[str, Any]:
    """Fire every shared storm id concurrently from this peer.

    All peers use the identical req ids, so the atomic dedup script must make
    each id effective exactly once cluster-wide (on the active end).
    """
    envelopes = build_storm_envelopes(peer)
    statuses: dict[str, int] = {}
    status_lock = threading.Lock()
    errors: list[str] = []

    def fire(envelope: BatchRequest) -> str:
        result = endpoint.apply_envelope(envelope, via="native")
        status = result.get("status", "?")
        with status_lock:
            statuses[status] = statuses.get(status, 0) + 1
        return status

    calls: list[BatchRequest] = []
    for envelope in envelopes:
        calls.extend([envelope] * STORM_COPIES_PER_PEER)
    started = time.monotonic()
    with ThreadPoolExecutor(
        max_workers=min(32, STORM_COUNT * STORM_COPIES_PER_PEER),
        thread_name_prefix=f"storm-p{peer}",
    ) as pool:
        futures = [pool.submit(fire, envelope) for envelope in calls]
        for future in futures:
            try:
                future.result(timeout=60)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{type(exc).__name__}: {exc}")
    elapsed = time.monotonic() - started
    return {
        "round": "storm",
        "peer": peer,
        "kind": "storm",
        "ids": STORM_COUNT,
        "copies_per_id": STORM_COPIES_PER_PEER,
        "calls": len(calls),
        "statuses": statuses,
        "errors": errors[:10],
        "elapsed_s": round(elapsed, 3),
    }
