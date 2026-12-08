"""T27 dual-domain JetStream pull cutover acceptance scenario (v2).

Topology (provided by .feedback/lab.py): two independent NATS brokers with
JetStream domains LAB_OLD_DOMAIN / LAB_NEW_DOMAIN.  Each domain hosts the same
two logical streams (BIG high-throughput large messages, SMALL sporadic
alerts) on domain-qualified subjects so the lab's optional leaf link does not
echo one domain's traffic into the other's ledger.

The collector runs reader pools on BOTH domains for the whole window ("reads at
both ends in parallel").  Writers continuously produce BIG and intermittent
SMALL messages to the currently active write domain; the active domain flips
old->new->old at two cutovers.  At shutdown every pool stops between fetches
(the in-flight batch is promised to completion), PullSubscription.drain()
settles late replies with deterministic ownership, and a final fetch sweep
closes the account.

Metrics reported (JSON to stdout and /work/t27_lab/reports*):
  * published == processed unique ids, no same-domain duplicate delivery
  * max fetch-pipeline held payload (queue + active batches) vs 24 MiB
  * SMALL delivery P99 (publish monotonic stamp -> processed) < 250 ms
  * broker-side num_waiting and stream ledger snapshots
Exit code 2 when a criterion fails.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import random
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import nats
from nats.js import api as jsapi

TAG = os.environ.get("LAB_EXPERIMENT", "local")
PEER = int(os.environ.get("LAB_PEER", "0"))
REPORT_DIR = Path(os.environ.get("T27_REPORT_DIR", "/work/t27_lab"))

DURATION = float(os.environ.get("T27_DURATION", "90"))
CUT1 = float(os.environ.get("T27_CUT1", str(DURATION * 0.24)))
CUT2 = float(os.environ.get("T27_CUT2", str(DURATION * 0.62)))
BIG_SIZE = int(os.environ.get("T27_BIG_SIZE", str(64 * 1024)))
BIG_INTERVAL = float(os.environ.get("T27_BIG_INTERVAL", "0.012"))
SMALL_INTERVAL = float(os.environ.get("T27_SMALL_INTERVAL", "1.2"))
BIG_BATCH = int(os.environ.get("T27_BIG_BATCH", "16"))
SMALL_BATCH = int(os.environ.get("T27_SMALL_BATCH", "4"))
FETCH_TIMEOUT = float(os.environ.get("T27_FETCH_TIMEOUT", "2.0"))
HEARTBEAT = float(os.environ.get("T27_HEARTBEAT", "0") or 0.0) or None
BIG_POOL = int(os.environ.get("T27_BIG_POOL", "2"))
SMALL_POOL = int(os.environ.get("T27_SMALL_POOL", "1"))
DRAIN_DEADLINE = float(os.environ.get("T27_DRAIN_DEADLINE", "25"))
WAIT_SAMPLE_INTERVAL = float(os.environ.get("T27_WAIT_SAMPLE", "0.2"))
HELD_LIMIT = int(os.environ.get("T27_HELD_LIMIT", str(24 * 1024 * 1024)))
REQ_MAX_BYTES = int(os.environ.get("T27_REQ_MAX_BYTES", str(8 * 1024 * 1024)))

BIG_STREAM = "T27_BIG"
SMALL_STREAM = "T27_SMALL"

H_ID = "X-T27-Id"
H_PUB_TS = "X-T27-Pub-Ns"
H_STREAM = "X-T27-Stream"


def big_subject(side: str) -> str:
    return f"t27.big.{side}"


def small_subject(side: str) -> str:
    return f"t27.alert.{side}"


def now_ns() -> int:
    return time.monotonic_ns()


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    k = (len(sorted_values) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = k - lo
    return sorted_values[lo] * (1 - frac) + sorted_values[hi] * frac


@dataclass
class LedgerEntry:
    mid: str
    stream: str
    domain: str
    pub_ns: int
    size: int


@dataclass
class StreamStats:
    published: int = 0
    processed: int = 0
    same_location_dups: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    max_held_bytes: int = 0
    max_pending_bytes: int = 0
    max_batch_held_bytes: int = 0
    max_num_waiting: int = 0
    pull_requests: int = 0
    fetch_calls: int = 0
    fetch_timeouts: int = 0
    fetch_errors: int = 0
    batches_returned: int = 0
    drain_reclaimed: int = 0
    drain_status_discarded: int = 0
    budget_waits: int = 0


class Metrics:
    def __init__(self) -> None:
        self.entries: dict[str, LedgerEntry] = {}
        # mid -> set of (domain, stream) locations that processed it
        self.locations: dict[str, set[tuple[str, str]]] = {}
        self.latency_by_id: dict[str, float] = {}
        self.stats: dict[tuple[str, str], StreamStats] = {}
        self.held_samples: list[int] = []
        self.waiting_samples: list[int] = []
        self.loop_lag_ms: list[float] = []
        self.cut_events: list[dict[str, Any]] = []
        self.broker_ledger: dict[str, Any] = {}
        self.start_ns = now_ns()
        self.run_start_ns = 0
        self.stop_event = asyncio.Event()
        self.active_domain = "old"
        self.psubs: dict[tuple[str, str], Any] = {}
        self.in_hand_bytes = 0
        self.max_in_hand_bytes = 0

    def st(self, domain: str, stream: str) -> StreamStats:
        key = (domain, stream)
        if key not in self.stats:
            self.stats[key] = StreamStats()
        return self.stats[key]

    def record_publish(self, entry: LedgerEntry) -> None:
        self.entries[entry.mid] = entry
        self.st(entry.domain, entry.stream).published += 1

    def record_process(
        self, mid: str, domain: str, stream: str, pub_ns: int, size: int
    ) -> tuple[float, bool]:
        lat_ms = (now_ns() - pub_ns) / 1_000_000.0
        st = self.st(domain, stream)
        st.processed += 1
        st.latencies_ms.append(lat_ms)
        loc = (domain, stream)
        locs = self.locations.setdefault(mid, set())
        is_dup = loc in locs
        if is_dup:
            st.same_location_dups += 1
        locs.add(loc)
        self.latency_by_id[mid] = min(self.latency_by_id.get(mid, float("inf")), lat_ms)
        return lat_ms, is_dup


METRICS = Metrics()


def make_big_payload(seq: int) -> bytes:
    prefix = f"T27BIG:{seq:012d}:".encode()
    block = b"abcdefghijklmnopqrstuvwxyz0123456789" * 17
    return (prefix + block * ((BIG_SIZE - len(prefix)) // len(block) + 1))[:BIG_SIZE]


async def connect_domain(side: str) -> tuple[Any, Any]:
    host = os.environ[f"LAB_{side.upper()}_HOST"]
    port = os.environ.get(f"LAB_{side.upper()}_PORT", "4222")
    domain = os.environ.get(f"LAB_{side.upper()}_DOMAIN", side)
    nc = await nats.connect(
        f"nats://{host}:{port}",
        name=f"t27-collector-{side}-{PEER}",
        connect_timeout=10,
        allow_reconnect=True,
        max_reconnect_attempts=-1,
        reconnect_time_wait=0.2,
    )
    return nc, nc.jetstream(domain=domain)


async def ensure_streams(js: Any, side: str) -> None:
    for name, subject in (
        (BIG_STREAM, big_subject(side)),
        (SMALL_STREAM, small_subject(side)),
    ):
        try:
            await js.add_stream(
                name=name,
                subjects=[subject],
                retention=jsapi.RetentionPolicy.LIMITS,
                max_age=60 * 60,
                storage=jsapi.StorageType.FILE,
            )
        except nats.js.errors.StreamNameAlreadyExistsError:
            pass


def instrument_sub(domain: str, stream: str, psub: Any) -> None:
    st = METRICS.st(domain, stream)
    orig_build = psub._build_next_req

    def counted_build(*args: Any, **kwargs: Any) -> dict[str, Any]:
        req = orig_build(*args, **kwargs)
        st.pull_requests += 1
        return req

    psub._build_next_req = counted_build


async def process_messages(domain: str, stream: str, msgs: list[Any]) -> None:
    METRICS.in_hand_bytes += sum(len(m.data) for m in msgs)
    METRICS.max_in_hand_bytes = max(METRICS.max_in_hand_bytes, METRICS.in_hand_bytes)
    worst_small = 0.0
    for msg in msgs:
        headers = msg.headers or {}
        mid = headers.get(H_ID)
        pub_raw = headers.get(H_PUB_TS)
        pub_ns = int(pub_raw) if pub_raw else now_ns()
        if mid is None:
            mid = f"UNKNOWN-{domain}-{stream}-{msg.subject}-{len(msg.data)}-{now_ns()}"
        lat, is_dup = METRICS.record_process(mid, domain, stream, pub_ns, len(msg.data))
        if stream == "SMALL":
            worst_small = max(worst_small, lat)
        if is_dup:
            print(f"[account] SAME-LOCATION DUP {mid} at {domain}/{stream}", flush=True)
        if stream == "BIG" and len(msg.data) == BIG_SIZE:
            try:
                seq = int(msg.data[len(b"T27BIG:") : len(b"T27BIG:") + 12])
                if not msg.data.startswith(f"T27BIG:{seq:012d}:".encode()):
                    print(f"[collector] {domain}/BIG payload mismatch id={mid}", flush=True)
            except ValueError:
                pass
        with contextlib.suppress(Exception):
            await msg.ack()
        METRICS.in_hand_bytes -= len(msg.data)
    if worst_small > 250:
        print(f"[collector] SMALL slow {worst_small:.1f}ms domain={domain}", flush=True)


async def collector_pool(
    domain: str,
    stream: str,
    psub: Any,
    batch: int,
    pool_id: int,
    stop: asyncio.Event,
) -> None:
    st = METRICS.st(domain, stream)
    while not stop.is_set() and not METRICS.stop_event.is_set():
        st.fetch_calls += 1
        try:
            msgs = await psub.fetch(batch=batch, timeout=FETCH_TIMEOUT, heartbeat=HEARTBEAT,
                                    max_bytes=REQ_MAX_BYTES)
        except nats.errors.TimeoutError:
            st.fetch_timeouts += 1
            await asyncio.sleep(0)
            continue
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            st.fetch_errors += 1
            if st.fetch_errors <= 20 or st.fetch_errors % 100 == 0:
                print(
                    f"[collector] {domain}/{stream} p{pool_id} fetch error "
                    f"#{st.fetch_errors}: {type(exc).__name__}: {exc}",
                    flush=True,
                )
            await asyncio.sleep(0.05)
            continue
        st.batches_returned += 1
        await process_messages(domain, stream, msgs)


async def create_domain_subs(side: str, js: Any) -> dict[str, Any]:
    common_cfg = dict(ack_wait=15, max_waiting=64, inactive_threshold=120)
    big_sub = await js.pull_subscribe(
        big_subject(side),
        durable=f"t27-big-{side}",
        stream=BIG_STREAM,
        config=jsapi.ConsumerConfig(**common_cfg),
        pending_bytes_limit=64 * 1024 * 1024,
        fetch_held_bytes=HELD_LIMIT,
        request_max_bytes=REQ_MAX_BYTES,
    )
    small_sub = await js.pull_subscribe(
        small_subject(side),
        durable=f"t27-small-{side}",
        stream=SMALL_STREAM,
        config=jsapi.ConsumerConfig(**common_cfg),
        pending_bytes_limit=16 * 1024 * 1024,
        fetch_held_bytes=HELD_LIMIT,
        request_max_bytes=REQ_MAX_BYTES,
    )
    instrument_sub(side, "BIG", big_sub)
    instrument_sub(side, "SMALL", small_sub)
    METRICS.psubs[(side, "BIG")] = big_sub
    METRICS.psubs[(side, "SMALL")] = small_sub
    return {"BIG": big_sub, "SMALL": small_sub}


def start_pools(side: str, subs: dict[str, Any], stop: asyncio.Event) -> list[asyncio.Task]:
    tasks: list[asyncio.Task] = []
    for pool_id in range(BIG_POOL):
        tasks.append(
            asyncio.create_task(collector_pool(side, "BIG", subs["BIG"], BIG_BATCH, pool_id, stop))
        )
    for pool_id in range(SMALL_POOL):
        tasks.append(
            asyncio.create_task(
                collector_pool(side, "SMALL", subs["SMALL"], SMALL_BATCH, pool_id, stop)
            )
        )
    return tasks


async def big_writer(js_by_side: dict[str, Any], domain_state: dict[str, str]) -> None:
    seq = 0
    end = (METRICS.run_start_ns or METRICS.start_ns) + int(DURATION * 1e9)
    while now_ns() < end and not METRICS.stop_event.is_set():
        side = domain_state["active"]
        seq += 1
        mid = f"BIG-{TAG}-{PEER}-{seq:06d}"
        payload = make_big_payload(seq)
        pub_ns = now_ns()
        headers = {H_ID: mid, H_PUB_TS: str(pub_ns), H_STREAM: "BIG"}
        METRICS.record_publish(LedgerEntry(mid, "BIG", side, pub_ns, len(payload)))
        try:
            await js_by_side[side].publish(big_subject(side), payload, headers=headers, timeout=10)
        except Exception as exc:  # noqa: BLE001
            print(f"[writer-big] fail seq={seq} side={side}: {type(exc).__name__}: {exc}", flush=True)
            await asyncio.sleep(0.02)
        await asyncio.sleep(BIG_INTERVAL)


async def small_writer(js_by_side: dict[str, Any], domain_state: dict[str, str], rng: random.Random) -> None:
    seq = 0
    end = (METRICS.run_start_ns or METRICS.start_ns) + int(DURATION * 1e9)
    next_at = now_ns() + int(0.2 * 1e9)
    while now_ns() < end and not METRICS.stop_event.is_set():
        now = now_ns()
        if now >= next_at:
            side = domain_state["active"]
            seq += 1
            mid = f"ALERT-{TAG}-{PEER}-{seq:05d}"
            payload = json.dumps(
                {"alert": seq, "ts": now_ns(), "kind": rng.choice(["cpu", "mem", "net", "disk"])}
            ).encode()
            pub_ns = now_ns()
            headers = {H_ID: mid, H_PUB_TS: str(pub_ns), H_STREAM: "SMALL"}
            METRICS.record_publish(LedgerEntry(mid, "SMALL", side, pub_ns, len(payload)))
            try:
                await js_by_side[side].publish(
                    small_subject(side), payload, headers=headers, timeout=10
                )
            except Exception as exc:  # noqa: BLE001
                print(f"[writer-small] fail seq={seq} side={side}: {type(exc).__name__}: {exc}", flush=True)
            gap = (
                rng.uniform(0.05, 0.25)
                if rng.random() < 0.18
                else rng.uniform(SMALL_INTERVAL * 0.6, SMALL_INTERVAL * 1.6)
            )
            next_at = now_ns() + int(gap * 1e9)
        await asyncio.sleep(0.01)


async def sampler() -> None:
    last = time.perf_counter()
    while not METRICS.stop_event.is_set():
        await asyncio.sleep(0.01)
        now = time.perf_counter()
        lag_ms = (now - last - 0.01) * 1000.0
        last = now
        if lag_ms > 0:
            METRICS.loop_lag_ms.append(lag_ms)
        total_fetch_held = 0
        for (domain, stream), psub in list(METRICS.psubs.items()):
            qb = int(getattr(psub._sub, "_pending_size", 0) or 0)
            batch_held = int(getattr(psub, "batch_held_bytes", 0) or 0)
            fetch_held = qb + batch_held
            st = METRICS.st(domain, stream)
            st.max_pending_bytes = max(st.max_pending_bytes, qb)
            st.max_batch_held_bytes = max(st.max_batch_held_bytes, batch_held)
            st.max_held_bytes = max(st.max_held_bytes, fetch_held)
            st.budget_waits = int(getattr(psub, "budget_waits", 0) or 0)
            total_fetch_held += fetch_held
        METRICS.held_samples.append(total_fetch_held + METRICS.in_hand_bytes)


async def waiting_sampler(js_by_side: dict[str, Any]) -> None:
    consumers = [
        ("old", "BIG", BIG_STREAM, "t27-big-old"),
        ("old", "SMALL", SMALL_STREAM, "t27-small-old"),
        ("new", "BIG", BIG_STREAM, "t27-big-new"),
        ("new", "SMALL", SMALL_STREAM, "t27-small-new"),
    ]
    while not METRICS.stop_event.is_set():
        total_waiting = 0
        for side, stream, stream_name, durable in consumers:
            try:
                info = await js_by_side[side].consumer_info(stream_name, durable, timeout=2)
                waiting = int(getattr(info, "num_waiting", 0) or 0)
                METRICS.st(side, stream).max_num_waiting = max(
                    METRICS.st(side, stream).max_num_waiting, waiting
                )
                total_waiting += waiting
            except Exception:  # noqa: BLE001
                pass
        METRICS.waiting_samples.append(total_waiting)
        await asyncio.sleep(WAIT_SAMPLE_INTERVAL)


async def cutover_scheduler(domain_state: dict[str, str]) -> None:
    t0 = METRICS.run_start_ns or METRICS.start_ns
    for at, target in ((CUT1, "new"), (CUT2, "old")):
        target_ns = t0 + int(at * 1e9)
        while now_ns() < target_ns:
            await asyncio.sleep(0.02)
        try:
            old = domain_state["active"]
            domain_state["active"] = target
            METRICS.cut_events.append({"t": at, "from": old, "to": target, "wall_ns": now_ns()})
            held_now = METRICS.held_samples[-1] if METRICS.held_samples else 0
            waiting_now = METRICS.waiting_samples[-1] if METRICS.waiting_samples else 0
            print(
                f"[cutover] t={at:.1f}s {old} -> {target} "
                f"held_now={held_now // 1024}KiB waiting_now={waiting_now}",
                flush=True,
            )
        except Exception as exc:  # noqa: BLE001
            print(f"[cutover] schedule error at t={at}: {type(exc).__name__}: {exc}", flush=True)


async def settle_and_drain(
    js_by_side: dict[str, Any],
    stops: dict[str, asyncio.Event],
    tasks_by_side: dict[str, list[asyncio.Task]],
    subs_by_side: dict[str, dict[str, Any]],
) -> None:
    """Stop pools, deterministically drain late replies, exhaust broker backlog."""
    METRICS.stop_event.set()
    for side in ("old", "new"):
        stop = stops.get(side)
        if stop is not None:
            stop.set()
        tasks = tasks_by_side.get(side, [])
        if tasks:
            _, pending = await asyncio.wait(tasks, timeout=DRAIN_DEADLINE)
            if pending:
                print(f"[shutdown] {side}: {len(pending)} pools still running; cancelling", flush=True)
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    # Deterministic settlement of any replies that arrived after fetch gave up.
    for side in ("old", "new"):
        for stream in ("BIG", "SMALL"):
            psub = subs_by_side[side][stream]
            st = METRICS.st(side, stream)
            with contextlib.suppress(Exception):
                late = await psub.drain(timeout=3)
                st.drain_reclaimed += len(late)
                st.drain_status_discarded = int(getattr(psub, "late_status_discarded", 0))
                if late:
                    print(f"[drain] {side}/{stream} reclaimed {len(late)} late messages", flush=True)
                    await process_messages(side, stream, late)

    # Final sweep of anything still sitting on the brokers.
    for side in ("old", "new"):
        for stream, batch in (("BIG", BIG_BATCH), ("SMALL", SMALL_BATCH)):
            psub = subs_by_side[side][stream]
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                try:
                    msgs = await psub.fetch(batch=batch, timeout=0.5, max_bytes=REQ_MAX_BYTES)
                except nats.errors.TimeoutError:
                    break
                if not msgs:
                    break
                await process_messages(side, stream, msgs)


async def collect_broker_ledger(js_by_side: dict[str, Any]) -> None:
    for side in ("old", "new"):
        for stream in (BIG_STREAM, SMALL_STREAM):
            try:
                info = await js_by_side[side].stream_info(stream)
                state = getattr(info, "state", None)
                METRICS.broker_ledger[f"{side}/{stream}"] = {
                    "messages": int(getattr(state, "messages", 0) or 0),
                    "bytes": int(getattr(state, "bytes", 0) or 0),
                    "first_seq": int(getattr(state, "first_seq", 0) or 0),
                    "last_seq": int(getattr(state, "last_seq", 0) or 0),
                }
            except Exception as exc:  # noqa: BLE001
                METRICS.broker_ledger[f"{side}/{stream}"] = {"error": f"{type(exc).__name__}: {exc}"}


def build_report() -> dict[str, Any]:
    small_lat = sorted(
        lat
        for key, st in METRICS.stats.items()
        if key[1] == "SMALL"
        for lat in st.latencies_ms
    )
    # Per-message best latency across locations (logical delivery latency).
    logical_small = sorted(v for mid, v in METRICS.latency_by_id.items() if mid.startswith("ALERT"))
    max_held = max(METRICS.held_samples) if METRICS.held_samples else 0
    fetch_held_peaks = {
        f"{k[0]}/{k[1]}": st.max_held_bytes for k, st in METRICS.stats.items()
    }
    p99_all = percentile(small_lat, 99)
    p99_logical = percentile(logical_small, 99)
    per_stream: dict[str, Any] = {}
    for key, st in sorted(METRICS.stats.items()):
        lats = sorted(st.latencies_ms)
        per_stream[f"{key[0]}/{key[1]}"] = {
            "published": st.published,
            "processed_events": st.processed,
            "same_location_dups": st.same_location_dups,
            "p99_ms": round(percentile(lats, 99), 3),
            "p50_ms": round(percentile(lats, 50), 3),
            "max_ms": round(lats[-1], 3) if lats else 0,
            "max_fetch_held_bytes": st.max_held_bytes,
            "max_pending_bytes": st.max_pending_bytes,
            "max_batch_held_bytes": st.max_batch_held_bytes,
            "max_num_waiting": st.max_num_waiting,
            "pull_requests": st.pull_requests,
            "fetch_calls": st.fetch_calls,
            "fetch_timeouts": st.fetch_timeouts,
            "fetch_errors": st.fetch_errors,
            "batches_returned": st.batches_returned,
            "drain_reclaimed": st.drain_reclaimed,
            "budget_waits": st.budget_waits,
        }
    published_ids = set(METRICS.entries)
    delivered_ids = set(METRICS.locations)
    missing = sorted(published_ids - delivered_ids)
    extra = sorted(delivered_ids - published_ids)
    same_dups = sum(st.same_location_dups for st in METRICS.stats.values())
    cross_location_copies = sum(len(locs) - 1 for locs in METRICS.locations.values() if len(locs) > 1)
    lag = sorted(METRICS.loop_lag_ms)
    report = {
        "tag": TAG,
        "peer": PEER,
        "duration_s": DURATION,
        "params": {
            "big_size": BIG_SIZE,
            "big_batch": BIG_BATCH,
            "big_pool": BIG_POOL,
            "small_pool": SMALL_POOL,
            "held_limit": HELD_LIMIT,
            "req_max_bytes": REQ_MAX_BYTES,
            "heartbeat": HEARTBEAT,
        },
        "cut_events": METRICS.cut_events,
        "totals": {
            "published": len(METRICS.entries),
            "logical_delivered": len(delivered_ids),
            "processed_events": sum(st.processed for st in METRICS.stats.values()),
            "same_location_dups": same_dups,
            "cross_location_copies": cross_location_copies,
            "missing": len(missing),
            "extra": len(extra),
            "missing_ids_sample": missing[:20],
            "extra_ids_sample": extra[:20],
        },
        "small_p99_ms": round(p99_all, 3),
        "small_logical_p99_ms": round(p99_logical, 3),
        "small_max_ms": round(small_lat[-1], 3) if small_lat else 0,
        "max_window_held_bytes": max_held,
        "max_window_held_mib": round(max_held / (1024 * 1024), 3),
        "per_subscription_peak_held_mib": {
            k: round(v / (1024 * 1024), 3) for k, v in fetch_held_peaks.items()
        },
        "max_in_hand_mib": round(METRICS.max_in_hand_bytes / (1024 * 1024), 3),
        "max_num_waiting_total": max(METRICS.waiting_samples) if METRICS.waiting_samples else 0,
        "loop_lag_p99_ms": round(percentile(lag, 99), 3) if lag else 0,
        "broker_ledger": METRICS.broker_ledger,
        "per_stream": per_stream,
        "criteria": {
            "account_reconciles": not missing and not extra and same_dups == 0,
            "held_le_24mib": max_held <= 24 * 1024 * 1024,
            "small_p99_lt_250ms": p99_all < 250.0,
        },
    }
    report["pass"] = all(report["criteria"].values())
    return report


async def amain() -> int:
    rng = random.Random(20261208 + PEER)
    print(
        f"[t27] v2 start tag={TAG} peer={PEER} duration={DURATION} cuts={CUT1},{CUT2} "
        f"big_size={BIG_SIZE} big_batch={BIG_BATCH} big_pool={BIG_POOL} "
        f"small_pool={SMALL_POOL} held_limit={HELD_LIMIT} req_max_bytes={REQ_MAX_BYTES}",
        flush=True,
    )
    nc_old, js_old = await connect_domain("old")
    nc_new, js_new = await connect_domain("new")
    js_by_side = {"old": js_old, "new": js_new}
    nc_by_side = {"old": nc_old, "new": nc_new}
    try:
        await ensure_streams(js_old, "old")
        await ensure_streams(js_new, "new")
        subs_by_side = {
            "old": await create_domain_subs("old", js_old),
            "new": await create_domain_subs("new", js_new),
        }
        domain_state = {"active": "old"}
        stops: dict[str, asyncio.Event] = {
            "old": asyncio.Event(),
            "new": asyncio.Event(),
        }
        tasks_by_side: dict[str, list[asyncio.Task]] = {
            "old": start_pools("old", subs_by_side["old"], stops["old"]),
            "new": start_pools("new", subs_by_side["new"], stops["new"]),
        }
        await asyncio.sleep(0.5)

        METRICS.run_start_ns = now_ns()
        aux = [
            asyncio.create_task(big_writer(js_by_side, domain_state)),
            asyncio.create_task(small_writer(js_by_side, domain_state, rng)),
            asyncio.create_task(sampler()),
            asyncio.create_task(waiting_sampler(js_by_side)),
            asyncio.create_task(cutover_scheduler(domain_state)),
        ]
        await asyncio.sleep(DURATION + 2)

        await settle_and_drain(js_by_side, stops, tasks_by_side, subs_by_side)
        await collect_broker_ledger(js_by_side)
        METRICS.stop_event.set()
        for task in aux:
            task.cancel()
        await asyncio.gather(*aux, return_exceptions=True)

        report = build_report()
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        out_path = REPORT_DIR / f"report-{TAG}-peer{PEER}.json"
        with contextlib.suppress(Exception):
            out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"[t27] report written to {out_path}", flush=True)
        print("T27_REPORT_JSON=" + json.dumps(report, ensure_ascii=False), flush=True)
        print("[t27] RESULT " + ("PASS" if report["pass"] else "FAIL"), flush=True)
        return 0 if report["pass"] else 2
    finally:
        for nc in nc_by_side.values():
            with contextlib.suppress(Exception):
                await nc.close()


if __name__ == "__main__":
    try:
        RC = asyncio.run(amain())
    except Exception:  # noqa: BLE001
        import traceback

        traceback.print_exc()
        RC = 1
    sys.exit(RC)
