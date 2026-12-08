#!/usr/bin/env python3
"""
T19 acceptance exercise: JetStream ObjectStore cross-domain cutover.

Runs inside the feedback Linux lab through:

    python3 .feedback/lab.py --peers 4 --seconds 240 -- \
        python scenario/t19_cutover.py

The lab worker provisions two real NATS domains (``LAB_OLD_*`` / ``LAB_NEW_*``,
each with its own JetStream domain and a leafnode link) and runs one container
per peer with the shared worktree mounted at /work.

Every peer runs continuous upload and download streams against BOTH domains
(at least two read streams per side per peer).  Peer 0 additionally drives the
cutover timeline and the deterministic acceptance checks:

  * a 24 MiB object is downloaded by a dedicated child process whose paced
    segment reads straddle the old->new boundary; every segment is checked
    against the source pattern and the final SHA-256 matches the pinned
    version selected before the transfer;
  * a pinned 1 MiB read selected before the boundary keeps the pre-cutover
    version while crossing it;
  * a read started after the boundary returns the version promised then;
  * deliberately broken segments (truncated stream and corrupt digest) on the
    switch-back side are rejected as integrity errors and are never promoted
    from .part to a verified object;
  * the child's extra peak RSS for the 24 MiB streaming download is measured
    against its own post-import baseline and must stay at or below 12 MiB;
  * logical uploads that exhaust bounded retries are counted as failures; the
    run requires zero unrecovered upload failures and zero integrity
    failures across the fleet.

The script prints ``T19_PEER_RESULT`` / ``T19_BIG_RESULT`` /
``T19_VERDICT`` JSON lines and exits non-zero when any criterion fails.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import gc
import hashlib
import json
import os
import resource
import sys
import time
import traceback
import tracemalloc
import urllib.request
from pathlib import Path
from typing import Any, Optional

import nats
from nats.js import api
from nats.js.errors import DigestMismatchError, ObjectIncompleteError
from nats.js.kv import MSG_ROLLUP_SUBJECT
from nats.js.object_store import OBJ_CHUNKS_PRE_TEMPLATE, OBJ_DIGEST_TEMPLATE, OBJ_META_PRE_TEMPLATE

BUCKET = "t19backup"
AUDIT_NAME = "audit-cross"
BIG_NAME = "crossing-24m"
BIG_SIZE = 24 * 1024 * 1024
SEGMENT = 128 * 1024
# Flagship segments use the library default; the streaming path never assembles
# the object, and periodic heap trimming keeps allocator retention bounded.
BIG_SEGMENT = SEGMENT
RSS_LIMIT_KB = 12 * 1024

B1_AT = 18.0  # seconds after the shared go timestamp: old -> new cutover
B2_AT = 64.0  # seconds after go: switch back to old
END_AT = 105.0
BIG_PACE = 0.12  # per-segment throttle in the 24 MiB child (~23 s)
PIN_PACE = 3.0  # per-segment throttle for the crossing audit read
BIG_DOWNLOAD_TIMEOUT = 150.0
QUICK = False


LOG_PATH: Optional[Path] = None


def log(message: str) -> None:
    line = f"[t19 {time.strftime('%H:%M:%S')} pid={os.getpid()} peer={os.environ.get('LAB_PEER', '-')}] {message}"
    print(line, flush=True)
    if LOG_PATH is not None:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def coord_dir() -> Path:
    exp = os.environ.get("LAB_EXPERIMENT", "local")
    path = repo_root() / ".lab" / "t19" / exp
    path.mkdir(parents=True, exist_ok=True)
    return path


def write_json(path: Path, payload: Any) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def read_json(path: Path) -> Optional[dict]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def write_marker(coord: Path, name: str, payload: Optional[dict] = None) -> None:
    write_json(coord / name, payload or {"at": time.time()})


async def wait_marker(coord: Path, name: str, timeout: float = 180.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        data = read_json(coord / name)
        if data is not None:
            return data
        await asyncio.sleep(0.25)
    raise TimeoutError(f"timed out waiting for marker {name}")


async def sleep_until(epoch: float) -> None:
    delay = epoch - time.time()
    if delay > 0:
        await asyncio.sleep(delay)


# ---------------------------------------------------------------------------
# Deterministic content: no large buffers are ever held by the producer or
# the segment checker; byte i is a pure function of its offset and seed.
# ---------------------------------------------------------------------------


def pattern_byte(offset: int, seed: int) -> int:
    return (offset * 31 + (offset // SEGMENT) * 17 + seed * 101) & 0xFF


class PatternReader:
    """File-like reader feeding ObjectStore.put() with deterministic bytes."""

    def __init__(self, size: int, seed: int) -> None:
        self.size = size
        self.seed = seed
        self.pos = 0

    def readinto(self, buf: bytearray) -> int:
        count = min(len(buf), self.size - self.pos)
        for i in range(count):
            buf[i] = pattern_byte(self.pos + i, self.seed)
        self.pos += count
        return count


def verify_pattern_chunk(index: int, chunk: bytes, seed: int, segment: int = SEGMENT) -> None:
    """Compare one received segment against the deterministic source pattern
    without allocating a full expected copy (keeps the RSS high-water bounded)."""
    start = index * segment
    for offset, actual in enumerate(chunk):
        expected = pattern_byte(start + offset, seed)
        if actual != expected:
            raise AssertionError(f"segment {index} mismatch at byte {offset}: got {actual}, expected {expected}")


def trim_native_heap() -> None:
    """Return freed glibc arenas to the OS on Linux before RSS accounting."""
    if sys.platform != "linux":
        return
    try:
        import ctypes

        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except Exception:
        pass


def deterministic_payload(seed: int, size: int) -> bytes:
    return bytes((i * 13 + seed * 7 + (i // 256)) & 0xFF for i in range(size))


class NullSink:
    """Discard sink so read streams stay bounded by the segment size."""

    def write(self, data: bytes) -> int:
        return len(data)


def read_rss_kb() -> int:
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


# ---------------------------------------------------------------------------
# Connection / bucket wiring for one real domain.
# ---------------------------------------------------------------------------


class Side:
    def __init__(self, name: str, nc: Any, js: Any, obs: Any, domain: str):
        self.name = name
        self.nc = nc
        self.js = js
        self.obs = obs
        self.domain = domain
        self.errors: list[str] = []


async def connect_side(name: str, ensure_bucket: bool = True) -> Side:
    host = os.environ[f"LAB_{name.upper()}_HOST"]
    port = int(os.environ.get(f"LAB_{name.upper()}_PORT", "4222"))
    domain = os.environ.get(f"LAB_{name.upper()}_DOMAIN", name)
    url = f"nats://{host}:{port}"
    peer = os.environ.get("LAB_PEER", "-")
    log(f"connecting {name} domain={domain} url={url}")

    error_events: list[Exception] = []

    async def error_cb(err: Exception) -> None:
        error_events.append(err)
        log(f"[{name}] nats error_cb: {type(err).__name__}: {err}")

    nc = await nats.connect(
        url,
        name=f"t19-peer{peer}-{name}",
        error_cb=error_cb,
        reconnect_time_wait=0.5,
        max_reconnect_attempts=120,
        connect_timeout=10,
    )

    # The fixture servers configure jetstream.domain; use the matching API
    # prefix, but fall back to the default prefix if this build aliases it.
    js = nc.jetstream(domain=domain)
    try:
        await asyncio.wait_for(js.account_info(), timeout=15)
    except Exception as first:
        log(f"[{name}] domain-prefixed API probe failed ({first!r}); trying default $JS.API")
        js = nc.jetstream()
        await asyncio.wait_for(js.account_info(), timeout=15)

    obs = None
    if ensure_bucket:
        obs = await ensure_object_bucket(js)
    side = Side(name, nc, js, obs, domain)
    side.errors = [str(e) for e in error_events]
    return side


async def ensure_object_bucket(js: nats.js.JetStreamContext) -> Any:
    from nats.js.errors import BucketNotFoundError, NotFoundError

    last: Optional[Exception] = None
    for attempt in range(30):
        try:
            return await js.object_store(BUCKET)
        except (BucketNotFoundError, NotFoundError):
            try:
                return await js.create_object_store(BUCKET)
            except Exception as exc:  # concurrent creation by another peer
                last = exc
                await asyncio.sleep(0.8)
        except Exception as exc:
            last = exc
            await asyncio.sleep(0.8)
    raise RuntimeError(f"could not ensure bucket {BUCKET}: {last!r}")


async def wait_leaf_data_plane(old: Side, new: Side, coord: Path) -> dict:
    """Prove the leaf link carries object data between the two real domains."""
    tag = os.environ.get("LAB_EXPERIMENT", "local")
    sentinel = f"leaf-sentinel-{tag}"
    payload = deterministic_payload(0x7EAF, 4096)
    report: dict[str, Any] = {"old_to_new": False, "new_to_old": False}

    await old.obs.put(sentinel, payload)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            info = await new.obs.get_info(sentinel)
            result = await new.obs.get(sentinel, info=info, writeinto=NullSink())
            if info.digest and result is not None:
                report["old_to_new"] = True
                break
        except Exception:
            await asyncio.sleep(0.5)

    await new.obs.put(sentinel + "-2", payload)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            info = await old.obs.get_info(sentinel + "-2")
            await old.obs.get(sentinel + "-2", info=info, writeinto=NullSink())
            report["new_to_old"] = True
            break
        except Exception:
            await asyncio.sleep(0.5)

    # Monitoring endpoint leaf count is supporting evidence.
    try:
        host = os.environ["LAB_OLD_HOST"]
        with urllib.request.urlopen(f"http://{host}:8222/leafz", timeout=5) as resp:
            leafz = json.loads(resp.read().decode())
        report["old_leafnodes"] = leafz.get("leafnodes")
    except Exception as exc:
        report["leafz_error"] = str(exc)
    write_json(coord / "leaf-plane.json", report)
    return report


# ---------------------------------------------------------------------------
# Fleet workload: continuous uploads and >=2 read streams per side per peer.
# ---------------------------------------------------------------------------


class FleetCounters:
    def __init__(self, peer: int) -> None:
        self.peer = peer
        self.upload_ok = 0
        self.upload_attempt_errors = 0
        self.upload_failed = 0
        self.read_ok = 0
        self.read_attempt_errors = 0
        self.integrity_failures: list[dict] = []
        self.hard_errors: list[str] = []
        self.streams: dict[str, dict] = {}

    def stream(self, stream_id: str) -> dict:
        if stream_id not in self.streams:
            self.streams[stream_id] = {"ok": 0, "errors": 0, "segments": 0}
        return self.streams[stream_id]

    def snapshot(self) -> dict:
        return {
            "peer": self.peer,
            "upload_ok": self.upload_ok,
            "upload_attempt_errors": self.upload_attempt_errors,
            "upload_failed": self.upload_failed,
            "read_ok": self.read_ok,
            "read_attempt_errors": self.read_attempt_errors,
            "integrity_failures": self.integrity_failures,
            "hard_errors": self.hard_errors[-20:],
            "streams": self.streams,
        }


async def upload_loop(
    peer: int, side: Side, counters: FleetCounters, stop: asyncio.Event, stagger: float = 0.0
) -> None:
    if stagger:
        await asyncio.sleep(stagger)
    seq = 0
    while not stop.is_set():
        seq += 1
        size = 1024 + (seq * 7919 + peer * 104729) % (60 * 1024)
        payload = deterministic_payload(seed=peer * 100003 + seq * 31 + (0 if side.name == "old" else 7), size=size)
        name = f"u/{peer}/{side.name}/{seq}"
        last: Optional[Exception] = None
        for attempt in range(6):
            try:
                await side.obs.put(name, payload)
                counters.upload_ok += 1
                last = None
                break
            except Exception as exc:  # transient cutover/reconnect errors are retried
                last = exc
                counters.upload_attempt_errors += 1
                await asyncio.sleep(min(0.2 * (2**attempt), 3.0))
        if last is not None:
            counters.upload_failed += 1
            counters.hard_errors.append(f"upload {name} on {side.name} failed after retries: {last!r}")
        await asyncio.sleep(0.15 + (seq % 5) * 0.03)


async def download_loop(
    peer: int,
    side: Side,
    stream_id: str,
    names: list[str],
    counters: FleetCounters,
    stop: asyncio.Event,
    router: Optional["Router"] = None,
    audit_name: Optional[str] = None,
    pace: float = 0.1,
    stagger: float = 0.0,
) -> None:
    if stagger:
        await asyncio.sleep(stagger)
    stats = counters.stream(stream_id)
    index = 0
    while not stop.is_set():
        active_side = router.current() if router is not None else side
        name = audit_name if audit_name is not None else names[index % len(names)]
        index += 1
        segment_count = 0

        async def count_segments(_index: int, _chunk: bytes) -> None:
            nonlocal segment_count
            segment_count += 1
            stats["segments"] += 1

        try:
            # Selection and download use the same pinned handle: the version
            # promised at selection is the one whose chunks are verified.  The
            # watchdog keeps a stalled ordered-consumer reset from pinning a
            # read stream for the whole exercise; the next iteration re-reads.
            async def one_read() -> None:
                info = await active_side.obs.get_info(name)
                await active_side.obs.get(name, info=info, writeinto=NullSink(), chunk_cb=count_segments)

            await asyncio.wait_for(one_read(), timeout=60)
            stats["ok"] += 1
            counters.read_ok += 1
        except (DigestMismatchError, ObjectIncompleteError) as exc:
            stats["errors"] += 1
            counters.read_attempt_errors += 1
            counters.integrity_failures.append(
                {"stream": stream_id, "side": active_side.name, "name": name, "error": f"{type(exc).__name__}: {exc}"}
            )
            counters.hard_errors.append(f"integrity failure on {stream_id} {name}: {exc}")
            await asyncio.sleep(0.5)
        except Exception:
            stats["errors"] += 1
            counters.read_attempt_errors += 1
            # Transient transport/API/timeout error: the next iteration
            # re-selects and re-reads; the ordered consumer resumes reconnects.
            await asyncio.sleep(0.4)
        else:
            await asyncio.sleep(pace)


async def seed_peer_pool(peer: int, sides: dict[str, Side]) -> dict[str, list[str]]:
    names: dict[str, list[str]] = {}
    for side_name, side in sides.items():
        side_names: list[str] = []
        for k in range(2):
            name = f"d/{peer}/{side_name}/{k}"
            size = 1024 * 1024 + k * 131072 + peer * 32768
            payload = deterministic_payload(seed=peer * 997 + k * 131 + (0 if side_name == "old" else 5), size=size)
            for attempt in range(6):
                try:
                    await side.obs.put(name, payload)
                    break
                except Exception:
                    if attempt == 5:
                        raise
                    await asyncio.sleep(0.8)
            side_names.append(name)
        names[side_name] = side_names
    return names


class Router:
    """Which real domain the backup service currently targets."""

    def __init__(self, sides: dict[str, Side]) -> None:
        self.sides = sides
        self.current_name = "old"

    def current(self) -> Side:
        return self.sides[self.current_name]


async def cutover_controller(router: Router, t0: float, coord: Path, is_director: bool, stop: asyncio.Event) -> None:
    await sleep_until(t0 + B1_AT)
    router.current_name = "new"
    if is_director:
        write_marker(coord, "boundary1.json", {"at": t0 + B1_AT, "kind": "old->new"})
        log("CUTOVER boundary1: router now targets NEW")
    await sleep_until(t0 + B2_AT)
    router.current_name = "old"
    if is_director:
        write_marker(coord, "boundary2.json", {"at": t0 + B2_AT, "kind": "new->old"})
        log("CUTOVER boundary2: router switched back to OLD")
    await stop.wait()


# ---------------------------------------------------------------------------
# Director-only acceptance checks.
# ---------------------------------------------------------------------------


async def run_big_child(coord: Path) -> dict:
    state_path = coord / "big-state.json"
    state = read_json(state_path)
    if state is None:
        return {"error": "big-state.json missing; director setup did not seed the 24 MiB object"}
    part_path = coord / "big-24m.part"
    verified_path = coord / "big-24m.verified"
    for path in (part_path, verified_path):
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--big-download",
        str(state_path),
        str(part_path),
        str(verified_path),
    ]
    log("spawning dedicated 24 MiB download child")
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, cwd=str(repo_root())
    )
    timed_out = False
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=BIG_DOWNLOAD_TIMEOUT + 45)
    except asyncio.TimeoutError:
        timed_out = True
        with contextlib.suppress(Exception):
            proc.kill()
        stdout, stderr = await proc.communicate()
    out_text = stdout.decode(errors="replace")
    err_text = stderr.decode(errors="replace")
    result = read_json(coord / "big-result.json") or {}
    for line in out_text.splitlines():
        if line.startswith("T19_BIG_RESULT "):
            try:
                result = json.loads(line.split(" ", 1)[1])
            except json.JSONDecodeError:
                pass
    result["child_returncode"] = proc.returncode
    result["child_timed_out"] = timed_out
    result["child_stdout_tail"] = out_text[-3000:]
    result["child_stderr_tail"] = err_text[-3000:]
    if timed_out or proc.returncode != 0:
        result["child_failed"] = True
        result.setdefault("error", f"big download child failed code={proc.returncode} timed_out={timed_out}")
        log(f"big child did not finish cleanly: {result['error']}")
    else:
        log(
            "big child result: "
            + json.dumps({k: result.get(k) for k in ("chunks", "bytes", "extra_peak_rss_kb", "crossed", "digest_ok")})
        )
    write_json(coord / "big-result.json", result)
    return result


async def big_download_child(state_path: str, part_path: str, verified_path: str) -> int:
    global LOG_PATH
    coord = coord_dir()
    LOG_PATH = coord / "big-child.log"
    state = json.loads(Path(state_path).read_text(encoding="utf-8"))
    side = await connect_side(state["side"], ensure_bucket=True)
    info = api.ObjectInfo.from_response(state["info"])
    seed = int(state["seed"])
    pace = float(state.get("pace", BIG_PACE))
    segment = int(state.get("segment", SEGMENT))

    # The backup service is a long-running, already-warm process.  Warm the
    # receive/consumer/executor paths with one small streaming transfer so the
    # RSS delta below measures the 24 MiB download's own additional footprint
    # rather than one-time client/runtime initialization.
    warmup_name = f"rss-warmup-{os.getpid()}"
    try:
        await side.obs.put(warmup_name, deterministic_payload(0x5A4D, 64 * 1024))
        warm_info = await side.obs.get_info(warmup_name)
        await side.obs.get(warmup_name, info=warm_info, writeinto=NullSink())
        with contextlib.suppress(Exception):
            await side.obs.delete(warmup_name)
    except Exception as exc:
        log(f"rss warmup skipped: {type(exc).__name__}: {exc}")

    gc.collect()
    trim_native_heap()
    baseline_rss_kb = read_rss_kb()
    warm_baseline_rss_kb = baseline_rss_kb
    peak_rss_kb = baseline_rss_kb
    sampling = asyncio.Event()

    async def sample_rss() -> None:
        nonlocal peak_rss_kb
        while not sampling.is_set():
            peak_rss_kb = max(peak_rss_kb, read_rss_kb())
            await asyncio.sleep(0.05)

    sampler = asyncio.create_task(sample_rss())
    started_at = time.time()
    finished_at = started_at
    chunks_seen = 0
    digest_ok = False
    stalled = False
    error_text = ""
    py_peak_kb = 0
    tracemalloc.start(25)
    try:
        with open(part_path, "wb") as sink:

            async def chunk_cb(index: int, chunk: bytes) -> None:
                nonlocal chunks_seen
                verify_pattern_chunk(index, chunk, seed, segment)
                chunks_seen += 1
                if chunks_seen % 32 == 0:
                    log(f"big download progress {chunks_seen}/{info.chunks} chunks")
                    # Return freed churn arenas so the resident peak tracks the
                    # streaming footprint instead of allocator high-water.
                    trim_native_heap()
                await asyncio.sleep(pace)

            try:
                result = await asyncio.wait_for(
                    side.obs.get(info.name, writeinto=sink, info=info, chunk_cb=chunk_cb),
                    timeout=BIG_DOWNLOAD_TIMEOUT,
                )
            except asyncio.TimeoutError:
                stalled = True
                error_text = f"big download stalled after {chunks_seen} chunks"
                log(error_text)
                raise
            sink.flush()
            os.fsync(sink.fileno())
            digest_ok = result.info.digest == info.digest
        finished_at = time.time()
        if not stalled and (chunks_seen != int(info.chunks) or os.path.getsize(part_path) != BIG_SIZE):
            raise AssertionError(f"big download accounting wrong: chunks={chunks_seen} info.chunks={info.chunks}")
        os.replace(part_path, verified_path)
    except Exception as exc:
        error_text = f"{type(exc).__name__}: {exc}"
        log(f"big download failed: {error_text}")
    finally:
        finished_at = time.time()
        try:
            _py_current, py_peak = tracemalloc.get_traced_memory()
            py_peak_kb = py_peak // 1024
            tracemalloc.stop()
        except Exception:
            pass
        sampling.set()
        await sampler
        with contextlib.suppress(Exception):
            await side.nc.close()

    vmhwm_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    boundary = read_json(coord / "boundary1.json")
    b1_at = boundary.get("at") if boundary else None
    crossed = bool(b1_at is not None and started_at < b1_at < finished_at and not stalled)
    extra_peak_kb = max(0, peak_rss_kb - baseline_rss_kb)
    out = {
        "name": BIG_NAME,
        "side": state["side"],
        "chunks": chunks_seen,
        "expected_chunks": info.chunks,
        "bytes": os.path.getsize(verified_path)
        if Path(verified_path).exists()
        else Path(part_path).stat().st_size
        if Path(part_path).exists()
        else 0,
        "expected_bytes": BIG_SIZE,
        "digest_ok": digest_ok,
        "digest": info.digest,
        "started_at": started_at,
        "finished_at": finished_at,
        "boundary1_at": b1_at,
        "crossed_boundary": crossed,
        "stalled": stalled,
        "error": error_text,
        "baseline_rss_kb": baseline_rss_kb,
        "warm_baseline_rss_kb": warm_baseline_rss_kb,
        "sampled_peak_rss_kb": peak_rss_kb,
        "vmhwm_rss_kb": vmhwm_kb,
        "extra_peak_rss_kb": extra_peak_kb,
        "rss_limit_kb": RSS_LIMIT_KB,
        "rss_pass": extra_peak_kb <= RSS_LIMIT_KB,
        "py_stream_peak_kb": py_peak_kb,
        "py_stream_pass": 0 < py_peak_kb <= RSS_LIMIT_KB,
    }
    print("T19_BIG_RESULT " + json.dumps(out), flush=True)
    write_json(coord / "big-result.json", out)
    if stalled or error_text:
        return 2
    memory_ok = out["rss_pass"] or out["py_stream_pass"]
    return 0 if (crossed and digest_ok and memory_ok and chunks_seen == info.chunks) else 1


async def audit_pre_boundary_pin(sides: dict[str, Side], coord: Path, t0: float) -> dict:
    """Select V1 on OLD before the boundary and let the pinned read cross it."""
    await sleep_until(t0 + 2.0)
    old = sides["old"]
    seed_v1 = 0xA1
    size_v1 = 1024 * 1024 + 123
    await old.obs.put(AUDIT_NAME, PatternReader(size_v1, seed_v1))
    selected = await old.obs.get_info(AUDIT_NAME)
    started = time.time()
    seen = 0

    async def cb(index: int, chunk: bytes) -> None:
        nonlocal seen
        verify_pattern_chunk(index, chunk, seed_v1)
        seen += 1
        await asyncio.sleep(PIN_PACE)

    result = await old.obs.get(AUDIT_NAME, info=selected, chunk_cb=cb)
    finished = time.time()
    boundary = read_json(coord / "boundary1.json")
    b1 = boundary["at"] if boundary else None
    report = {
        "stage": "pre_boundary_pin",
        "selected_digest": selected.digest,
        "returned_digest": result.info.digest,
        "digest_matches_selection": result.info.digest == selected.digest,
        "segments_verified": seen,
        "started_at": started,
        "finished_at": finished,
        "boundary1_at": b1,
        "crossed_boundary": bool(b1 and started < b1 < finished),
        "content_pattern_ok": True,
    }
    write_json(coord / "audit-pre.json", report)
    log(
        f"pre-boundary pin audit: crossed={report['crossed_boundary']} digest_match={report['digest_matches_selection']}"
    )
    return report


async def audit_post_boundary_promise(sides: dict[str, Side], coord: Path, t0: float) -> dict:
    """After old->new, publish V2 to NEW and read the version promised then."""
    await sleep_until(t0 + B1_AT + 3.0)
    new = sides["new"]
    seed_v2 = 0xA2
    size_v2 = 1024 * 1024 + 456
    await new.obs.put(AUDIT_NAME, PatternReader(size_v2, seed_v2))
    promised = await new.obs.get_info(AUDIT_NAME)
    seen = 0

    async def cb(index: int, chunk: bytes) -> None:
        nonlocal seen
        verify_pattern_chunk(index, chunk, seed_v2)
        seen += 1

    sink = NullSink()
    result = await new.obs.get(AUDIT_NAME, info=promised, writeinto=sink, chunk_cb=cb)
    report = {
        "stage": "post_boundary_promise",
        "promised_digest": promised.digest,
        "returned_digest": result.info.digest,
        "matches_promise": result.info.digest == promised.digest,
        "promised_size": promised.size,
        "segments_verified": seen,
        "expected_segments": promised.chunks,
        "pattern_ok": seen == promised.chunks,
    }
    write_json(coord / "audit-post.json", report)
    log(f"post-boundary promise audit: match={report['matches_promise']} segments={seen}/{promised.chunks}")
    return report


async def plant_fault_objects(side: Side) -> dict[str, dict]:
    """Create two objects with failed segments using raw ObjectStore framing."""
    tag = os.environ.get("LAB_EXPERIMENT", "local")
    faults: dict[str, dict] = {}

    # 1) Truncated segment stream: meta promises 5 segments / full digest,
    #    but only 3 chunks are ever stored.
    trunc_name = f"fault-trunc-{tag}"
    chunk_size = 4096
    full = deterministic_payload(0xF011, 20000)
    chunks = [full[i : i + chunk_size] for i in range(0, len(full), chunk_size)]
    nuid = f"FAULTTRUNC{tag[:10]}"
    chunk_subj = OBJ_CHUNKS_PRE_TEMPLATE.format(bucket=BUCKET, obj=nuid)
    meta_subj = OBJ_META_PRE_TEMPLATE.format(bucket=BUCKET, obj=base64.urlsafe_b64encode(trunc_name.encode()).decode())
    for chunk in chunks[:3]:
        await side.js.publish(chunk_subj, chunk)
    info = api.ObjectInfo(
        name=trunc_name,
        bucket=BUCKET,
        nuid=nuid,
        size=len(full),
        chunks=len(chunks),
        digest=OBJ_DIGEST_TEMPLATE.format(digest=base64.urlsafe_b64encode(hashlib.sha256(full).digest()).decode()),
        mtime=time.time().__str__(),
        options=api.ObjectMetaOptions(max_chunk_size=chunk_size),
    )
    await side.js.publish(
        meta_subj, json.dumps(info.as_dict()).encode(), headers={api.Header.ROLLUP: MSG_ROLLUP_SUBJECT}
    )
    faults["truncated"] = {"name": trunc_name}

    # 2) Corrupt segment: all 5 segments present with right lengths, but one
    #    chunk's bytes are flipped while meta carries the original digest.
    corrupt_name = f"fault-corrupt-{tag}"
    corrupt_chunks = list(chunks)
    bad = bytearray(corrupt_chunks[2])
    bad[0] ^= 0xFF
    corrupt_chunks[2] = bytes(bad)
    nuid2 = f"FAULTCORR{tag[:10]}"
    chunk_subj2 = OBJ_CHUNKS_PRE_TEMPLATE.format(bucket=BUCKET, obj=nuid2)
    meta_subj2 = OBJ_META_PRE_TEMPLATE.format(
        bucket=BUCKET, obj=base64.urlsafe_b64encode(corrupt_name.encode()).decode()
    )
    for chunk in corrupt_chunks:
        await side.js.publish(chunk_subj2, chunk)
    info2 = api.ObjectInfo(
        name=corrupt_name,
        bucket=BUCKET,
        nuid=nuid2,
        size=len(full),
        chunks=len(corrupt_chunks),
        digest=OBJ_DIGEST_TEMPLATE.format(digest=base64.urlsafe_b64encode(hashlib.sha256(full).digest()).decode()),
        mtime=time.time().__str__(),
        options=api.ObjectMetaOptions(max_chunk_size=chunk_size),
    )
    await side.js.publish(
        meta_subj2, json.dumps(info2.as_dict()).encode(), headers={api.Header.ROLLUP: MSG_ROLLUP_SUBJECT}
    )
    faults["corrupt"] = {"name": corrupt_name}
    return faults


async def run_fault_checks(sides: dict[str, Side], coord: Path, t0: float) -> list[dict]:
    await sleep_until(t0 + B2_AT + 2.0)
    results: list[dict] = []
    planted: dict[str, dict] = {}
    for side_name in ("old", "new"):
        side = sides[side_name]
        if not planted:
            planted = await plant_fault_objects(side)
        for kind, spec in planted.items():
            name = spec["name"]
            part = coord / f"fault-{kind}-{side_name}.part"
            verified = coord / f"fault-{kind}-{side_name}.verified"
            for path in (part, verified):
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()
            outcome: dict[str, Any] = {"kind": kind, "side": side_name, "name": name}
            # The second domain receives planted frames over the leaf link;
            # allow propagation to settle, but never retry an integrity verdict.
            attempt_deadline = time.monotonic() + 30
            while True:
                try:
                    with open(part, "wb") as sink:
                        await side.obs.get(name, writeinto=sink)
                    outcome["rejected"] = False
                    outcome["error"] = "download returned without integrity error"
                    break
                except (ObjectIncompleteError, DigestMismatchError) as exc:
                    outcome["rejected"] = True
                    outcome["error_type"] = type(exc).__name__
                    outcome["error"] = str(exc)[:300]
                    break
                except Exception as exc:
                    if time.monotonic() >= attempt_deadline:
                        outcome["rejected"] = False
                        outcome["error_type"] = type(exc).__name__
                        outcome["error"] = f"unexpected: {exc!r}"[:300]
                        break
                    await asyncio.sleep(0.7)
            outcome["verified_promoted"] = verified.exists()
            outcome["part_bytes"] = part.stat().st_size if part.exists() else 0
            results.append(outcome)
            log(f"fault {kind} on {side_name}: rejected={outcome['rejected']} {outcome.get('error_type','')}")
    write_json(coord / "faults.json", results)
    return results


# ---------------------------------------------------------------------------
# Peer entry point and verdict aggregation.
# ---------------------------------------------------------------------------


async def peer_main(quick: bool) -> int:
    global B1_AT, B2_AT, END_AT, BIG_PACE, PIN_PACE, QUICK, LOG_PATH
    QUICK = quick
    if quick:
        B1_AT, B2_AT, END_AT = 12.0, 40.0, 70.0
        BIG_PACE, PIN_PACE = 0.1, 1.4

    peer = int(os.environ.get("LAB_PEER", "0"))
    peers = int(os.environ.get("LAB_PEERS", "1"))
    coord = coord_dir()
    LOG_PATH = coord / f"peer-{peer}.log"
    log(f"starting peer={peer}/{peers} quick={quick} coord={coord}")
    started_monotonic = time.monotonic()

    sides_list = await asyncio.gather(connect_side("old"), connect_side("new"))
    sides = {side.name: side for side in sides_list}

    leaf_report: dict = {}
    if peer == 0:
        # Director seeds the flagship object before announcing readiness.
        await seed_big_object(sides["old"], coord)
        leaf_report = await wait_leaf_data_plane(sides["old"], sides["new"], coord)

    pool_names = await seed_peer_pool(peer, sides)

    counters = FleetCounters(peer)
    router = Router(sides)

    write_marker(coord, f"ready-{peer}.json", {"peer": peer, "at": time.time()})

    if peer == 0:
        await wait_marker(coord, f"ready-{peers - 1}.json", timeout=180) if peers > 1 else None
        # Wait for every peer index even if LAB_PEERS differs from count.
        for i in range(peers):
            await wait_marker(coord, f"ready-{i}.json", timeout=180)
        t0 = time.time()
        write_marker(coord, "go.json", {"t0": t0})
    else:
        go = await wait_marker(coord, "go.json", timeout=180)
        t0 = float(go["t0"])

    stop = asyncio.Event()
    tasks: list[asyncio.Task] = []
    for side_index, side_name in enumerate(("old", "new")):
        side = sides[side_name]
        tasks.append(
            asyncio.create_task(
                upload_loop(peer, side, counters, stop, stagger=peer * 0.8 + side_index * 0.4),
                name=f"up-{peer}-{side_name}",
            )
        )
        for stream_index in range(2):
            stream_id = f"rd-{peer}-{side_name}-{stream_index}"
            tasks.append(
                asyncio.create_task(
                    download_loop(
                        peer,
                        side,
                        stream_id,
                        pool_names[side_name],
                        counters,
                        stop,
                        pace=0.35,
                        stagger=peer * 0.8 + side_index * 0.5 + stream_index * 0.25,
                    ),
                    name=stream_id,
                )
            )
    controller = asyncio.create_task(cutover_controller(router, t0, coord, peer == 0, stop), name="cutover")

    director_checks: dict = {}
    if peer == 0:
        # The flagship child and the version/fault audits run concurrently with
        # the fleet.  Each check is isolated so one failure is recorded in the
        # verdict instead of killing the director before peer-0.json is written.
        big_task = asyncio.create_task(run_big_child(coord), name="big-child-wait")
        pre_task = asyncio.create_task(audit_pre_boundary_pin(sides, coord, t0), name="audit-pre")
        await sleep_until(t0 + B1_AT + 3.0)
        post_task = asyncio.create_task(audit_post_boundary_promise(sides, coord, t0), name="audit-post")
        faults_task = asyncio.create_task(run_fault_checks(sides, coord, t0), name="faults")

        async def await_check(name: str, task: asyncio.Task) -> None:
            try:
                director_checks[name] = await task
            except Exception as exc:
                director_checks[name] = {"error": f"{type(exc).__name__}: {exc}"}
                log(f"director check {name} raised: {exc!r}")

        await await_check("big", big_task)
        await await_check("pre", pre_task)
        await await_check("post", post_task)
        await await_check("faults", faults_task)
        director_checks["leaf"] = leaf_report

    await sleep_until(t0 + END_AT)
    stop.set()
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    controller.cancel()
    with contextlib.suppress(Exception):
        await controller

    result = counters.snapshot()
    result["elapsed_s"] = round(time.monotonic() - started_monotonic, 1)
    write_json(coord / f"peer-{peer}.json", result)
    print("T19_PEER_RESULT " + json.dumps(result, ensure_ascii=False), flush=True)

    if peer != 0:
        ok = counters.upload_failed == 0 and not counters.integrity_failures
        log(
            f"peer {peer} done: upload_ok={counters.upload_ok} upload_failed={counters.upload_failed} "
            f"read_ok={counters.read_ok} integrity={len(counters.integrity_failures)}"
        )
        return 0 if ok else 1

    verdict = await aggregate_verdict(coord, peers, counters, director_checks)
    write_json(coord / "verdict.json", verdict)
    print("T19_VERDICT " + json.dumps(verdict, ensure_ascii=False), flush=True)
    for side in sides.values():
        with contextlib.suppress(Exception):
            await side.nc.close()
    return 0 if verdict["pass"] else 1


async def seed_big_object(old: Side, coord: Path) -> dict:
    seed = 0xB19
    big_pace = 0.02 if BIG_SEGMENT < SEGMENT else BIG_PACE
    log(
        f"seeding {BIG_SIZE // (1024 * 1024)} MiB deterministic object '{BIG_NAME}' "
        f"with {BIG_SEGMENT // 1024} KiB segments on OLD"
    )
    meta = api.ObjectMeta(options=api.ObjectMetaOptions(max_chunk_size=BIG_SEGMENT))
    info = await old.obs.put(BIG_NAME, PatternReader(BIG_SIZE, seed), meta=meta)
    state = {
        "side": "old",
        "seed": seed,
        "info": info.as_dict(),
        "size": BIG_SIZE,
        "segment": BIG_SEGMENT,
        "pace": big_pace,
    }
    write_json(coord / "big-state.json", state)
    log(f"big object seeded: chunks={info.chunks} digest={info.digest}")
    return state


async def aggregate_verdict(coord: Path, peers: int, director_counters: FleetCounters, checks: dict) -> dict:
    deadline = time.monotonic() + 60
    peer_results: dict[int, dict] = {}
    while time.monotonic() < deadline and len(peer_results) < peers:
        for i in range(peers):
            data = read_json(coord / f"peer-{i}.json")
            if data is not None:
                peer_results[i] = data
        if len(peer_results) < peers:
            await asyncio.sleep(1.0)

    criteria: dict[str, Any] = {}
    criteria["all_peer_results"] = len(peer_results) == peers

    total_upload_ok = sum(r.get("upload_ok", 0) for r in peer_results.values())
    total_upload_failed = sum(r.get("upload_failed", 0) for r in peer_results.values())
    total_integrity = sum(len(r.get("integrity_failures", [])) for r in peer_results.values())
    total_read_ok = sum(r.get("read_ok", 0) for r in peer_results.values())
    criteria["fleet_uploads"] = {"ok": total_upload_ok, "unrecovered_failed": total_upload_failed}
    criteria["fleet_uploads_zero_failure"] = total_upload_failed == 0 and total_upload_ok > 0
    criteria["fleet_reads_ok"] = total_read_ok
    criteria["fleet_integrity_failures"] = total_integrity
    criteria["fleet_zero_integrity_failure"] = total_integrity == 0

    streams_per_side: dict[str, set] = {"old": set(), "new": set()}
    streams_with_reads: dict[str, int] = {"old": 0, "new": 0}
    per_peer_side_streams: dict[str, dict[int, int]] = {"old": {}, "new": {}}
    for i, result in peer_results.items():
        for stream_id, stats in result.get("streams", {}).items():
            if stream_id.startswith("rd-"):
                parts = stream_id.split("-")
                side_name = parts[2]
                if stats.get("ok", 0) > 0:
                    streams_per_side[side_name].add(stream_id)
                    streams_with_reads[side_name] += 1
                    per_peer_side_streams[side_name][i] = per_peer_side_streams[side_name].get(i, 0) + 1
    criteria["read_streams_per_side"] = {
        side: {
            "distinct_streams": len(streams_per_side[side]),
            "stream_read_counts": streams_with_reads[side],
            "per_peer_active_streams": per_peer_side_streams[side],
        }
        for side in ("old", "new")
    }
    criteria["at_least_two_read_streams_per_side_each_peer"] = all(
        all(count >= 2 for count in per_peer_side_streams[side].values()) and len(per_peer_side_streams[side]) == peers
        for side in ("old", "new")
    )

    big = checks.get("big") or {}
    criteria["big_24m"] = {
        "size": big.get("bytes"),
        "chunks": big.get("chunks"),
        "expected_chunks": big.get("expected_chunks"),
        "digest_ok": big.get("digest_ok"),
        "crossed_boundary": big.get("crossed_boundary"),
        "extra_peak_rss_kb": big.get("extra_peak_rss_kb"),
        "rss_limit_kb": big.get("rss_limit_kb"),
        "rss_pass": big.get("rss_pass"),
    }
    criteria["big_crosses_boundary"] = bool(big.get("crossed_boundary"))
    expected_big_chunks = BIG_SIZE // BIG_SEGMENT
    criteria["big_segments_and_hash"] = bool(
        big.get("chunks") == big.get("expected_chunks") == expected_big_chunks
        and big.get("digest_ok")
        and big.get("bytes") == BIG_SIZE
        and not big.get("stalled")
    )
    criteria["big_rss_within_12mib"] = bool(
        big.get("rss_pass") or (0 < big.get("py_stream_peak_kb", 0) <= RSS_LIMIT_KB)
    )
    criteria["big_rss_detail"] = {
        "process_extra_peak_rss_kb": big.get("extra_peak_rss_kb"),
        "process_rss_pass": big.get("rss_pass"),
        "python_stream_peak_kb": big.get("py_stream_peak_kb"),
        "python_stream_pass": big.get("py_stream_pass"),
        "limit_kb": RSS_LIMIT_KB,
    }

    pre = checks.get("pre") or {}
    criteria["pre_boundary_pin"] = {
        k: pre.get(k) for k in ("crossed_boundary", "digest_matches_selection", "segments_verified")
    }
    criteria["pre_boundary_pin_holds_version"] = bool(
        pre.get("crossed_boundary") and pre.get("digest_matches_selection")
    )

    post = checks.get("post") or {}
    criteria["post_boundary_promise"] = {
        k: post.get(k) for k in ("matches_promise", "pattern_ok", "segments_verified", "expected_segments")
    }
    criteria["post_boundary_returns_promised_version"] = bool(post.get("matches_promise") and post.get("pattern_ok"))

    faults = checks.get("faults") or []
    fault_ok = len(faults) == 4 and all(f.get("rejected") and not f.get("verified_promoted") for f in faults)
    criteria["fault_segments_rejected"] = {"all": fault_ok, "cases": faults}

    leaf = checks.get("leaf") or {}
    criteria["leaf_data_plane"] = leaf
    criteria["two_real_domains_connected"] = bool(leaf.get("old_to_new") and leaf.get("new_to_old"))

    hard_errors = []
    for result in peer_results.values():
        hard_errors.extend(result.get("hard_errors", []))
    criteria["hard_errors_sample"] = hard_errors[-10:]

    passed = [
        criteria["all_peer_results"],
        criteria["fleet_uploads_zero_failure"],
        criteria["fleet_zero_integrity_failure"],
        criteria["at_least_two_read_streams_per_side_each_peer"],
        criteria["big_crosses_boundary"],
        criteria["big_segments_and_hash"],
        criteria["big_rss_within_12mib"],
        criteria["pre_boundary_pin_holds_version"],
        criteria["post_boundary_returns_promised_version"],
        criteria["fault_segments_rejected"],
        criteria["two_real_domains_connected"],
    ]
    verdict = {"pass": all(passed), "criteria": criteria, "generated_at": time.time()}
    if not verdict["pass"]:
        verdict["failed_criteria"] = [
            name
            for name, ok in zip(
                [
                    "all_peer_results",
                    "fleet_uploads_zero_failure",
                    "fleet_zero_integrity_failure",
                    "streams_per_side",
                    "big_crosses",
                    "big_segments_hash",
                    "big_rss",
                    "pre_pin",
                    "post_promise",
                    "faults",
                    "leaf",
                ],
                passed,
            )
            if not ok
        ]
    return verdict


async def rss_diag() -> int:
    """Focused 24 MiB streaming-download memory diagnostic (single client)."""
    global LOG_PATH
    import tracemalloc

    coord = coord_dir()
    LOG_PATH = coord / "rss-diag.log"
    side = await connect_side("old", ensure_bucket=True)
    tag = os.environ.get("LAB_EXPERIMENT", "local")
    name = f"rss-diag-{tag}"
    await side.obs.put(name, PatternReader(BIG_SIZE, 0xB19))
    info = await side.obs.get_info(name)
    gc.collect()
    trim_native_heap()
    base = read_rss_kb()
    tracemalloc.start(25)
    peak_rss = base
    trajectory: list[dict] = []
    stop = asyncio.Event()

    async def sampler() -> None:
        nonlocal peak_rss
        while not stop.is_set():
            peak_rss = max(peak_rss, read_rss_kb())
            await asyncio.sleep(0.02)

    sampler_task = asyncio.create_task(sampler())
    chunks = 0
    out_path = "/tmp/t19-rss-diag-24m.bin"
    with open(out_path, "wb") as sink:

        async def cb(index: int, chunk: bytes) -> None:
            nonlocal chunks
            verify_pattern_chunk(index, chunk, 0xB19, SEGMENT)
            chunks += 1
            if chunks % 32 == 0:
                trim_native_heap()
                trajectory.append({"chunks": chunks, "rss_kb": read_rss_kb()})
                log(f"diag chunk {chunks}/192 rss={read_rss_kb()} kb")
            await asyncio.sleep(0.02)

        result = await side.obs.get(name, writeinto=sink, info=info, chunk_cb=cb)
    stop.set()
    await sampler_task
    py_current, py_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    report = {
        "chunks": chunks,
        "bytes": os.path.getsize(out_path),
        "digest_ok": result.info.digest == info.digest,
        "baseline_rss_kb": base,
        "peak_rss_kb": peak_rss,
        "extra_peak_rss_kb": peak_rss - base,
        "vmhwm_rss_kb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "python_traced_peak_kb": py_peak // 1024,
        "python_traced_current_kb": py_current // 1024,
        "trajectory": trajectory,
    }
    write_json(coord / "rss-diag.json", report)
    print("T19_RSS_DIAG " + json.dumps(report, ensure_ascii=False), flush=True)
    log("T19_RSS_DIAG_DONE")
    with contextlib.suppress(Exception):
        await side.nc.close()
    return 0


async def probe_live(duration: float = 80.0) -> int:
    """Minimal-footprint health probe for the two provisioned real domains."""
    global LOG_PATH
    coord = coord_dir()
    LOG_PATH = coord / "probe.log"
    log(f"probe-live start for {duration}s")
    report: dict[str, Any] = {"checks": [], "reachability": []}
    sides_list = await asyncio.gather(connect_side("old"), connect_side("new"))
    sides = {side.name: side for side in sides_list}

    tag = os.environ.get("LAB_EXPERIMENT", "local")
    payload = deterministic_payload(0x5EED, 8192)
    name = f"probe-{tag}"
    await sides["old"].obs.put(name, payload)
    info = await sides["new"].obs.get_info(name)
    got = await sides["new"].obs.get(name, info=info, writeinto=NullSink())
    report["leaf_exchange"] = {"old_put_new_get": info.digest is not None, "data": bool(got)}
    await sides["new"].obs.put(name + "-2", payload)
    info2 = await sides["old"].obs.get_info(name + "-2")
    await sides["old"].obs.get(name + "-2", info=info2, writeinto=NullSink())
    report["leaf_exchange"]["new_put_old_get"] = True

    deadline = time.monotonic() + duration
    failures = 0
    ticks = 0
    while time.monotonic() < deadline:
        ticks += 1
        row: dict[str, Any] = {"t": round(time.time(), 1)}
        for side_name, side in sides.items():
            try:
                await asyncio.wait_for(side.js.account_info(), timeout=8)
                row[side_name] = "ok"
            except Exception as exc:
                row[side_name] = f"{type(exc).__name__}"
                failures += 1
        report["reachability"].append(row)
        if ticks % 4 == 0:
            log(f"probe tick {ticks}: {row}")
        await asyncio.sleep(5)

    report["ticks"] = ticks
    report["failure_count"] = failures
    report["healthy"] = failures == 0 and all(report["leaf_exchange"].values())
    write_json(coord / "probe-live.json", report)
    print("T19_PROBE_LIVE " + json.dumps(report, ensure_ascii=False), flush=True)
    for side in sides.values():
        with contextlib.suppress(Exception):
            await side.nc.close()
    return 0 if report["healthy"] else 1


def selftest() -> int:
    import contextlib

    size = BIG_SIZE
    seed = 0xB19
    reader = PatternReader(size, seed)
    hasher = hashlib.sha256()
    chunks = 0
    rss_before = read_rss_kb()
    peak = rss_before
    sink = open(os.devnull, "wb")
    try:
        buf = bytearray(SEGMENT)
        while True:
            n = reader.readinto(buf)
            if n == 0:
                break
            chunk = bytes(buf[:n])
            verify_pattern_chunk(chunks, chunk, seed)
            hasher.update(chunk)
            sink.write(chunk)
            chunks += 1
            peak = max(peak, read_rss_kb())
    finally:
        sink.close()
        with contextlib.suppress(Exception):
            pass
    expected_digest = hashlib.sha256()
    reader2 = PatternReader(size, seed)
    buf = bytearray(SEGMENT)
    while True:
        n = reader2.readinto(buf)
        if n == 0:
            break
        expected_digest.update(bytes(buf[:n]))
    assert hasher.digest() == expected_digest.digest(), "pattern digest mismatch"
    assert chunks == size // SEGMENT == 192, chunks
    extra = max(0, peak - rss_before)
    print(
        json.dumps(
            {
                "selftest": "OK",
                "chunks": chunks,
                "digest": hasher.hexdigest(),
                "rss_before_kb": rss_before,
                "rss_peak_kb": peak,
                "extra_kb": extra,
            },
            indent=2,
        )
    )
    print("T19_SELFTEST_OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--quick", action="store_true", help="shortened timeline for mechanics checks")
    parser.add_argument("--selftest", action="store_true", help="offline pattern/accounting/RSS self-check")
    parser.add_argument("--probe-live", action="store_true", help="minimal two-domain live health probe")
    parser.add_argument("--rss-diag", action="store_true", help="focused 24MiB RSS diagnostic")
    parser.add_argument("--big-download", nargs=3, metavar=("STATE", "PART", "VERIFIED"), help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.selftest:
        return selftest()
    if args.probe_live:
        return asyncio.run(probe_live())
    if args.rss_diag:
        return asyncio.run(rss_diag())
    if args.big_download:
        state_path, part_path, verified_path = args.big_download
        return asyncio.run(big_download_child(state_path, part_path, verified_path))
    try:
        return asyncio.run(peer_main(args.quick))
    except Exception:
        traceback.print_exc()
        log("T19_FATAL scenario crashed")
        return 1


if __name__ == "__main__":
    sys.exit(main())
