"""Read/write load container role for a lab peer (``LAB_PEER >= 1``).

Every peer container runs the same ``entry`` command; the orchestrator is peer
0 and every other peer is a load generator.  The load workers own a private
GEO key namespace so their concurrent mutations never perturb the deterministic
commit timeline under verification, while still exercising both independent
Redis instances through the same old/new routing and dual-write rules.
"""

from __future__ import annotations

import json
import os
import random
import socket
import time
from pathlib import Path
from typing import Any

from . import redisside as rs
from .geo import Point
from .timeline import CENTER, LOAD_KEY_PREFIX

EVIDENCE_DIR = Path(__file__).resolve().parent / "evidence"
CONTROL_PATH = EVIDENCE_DIR / "control.json"


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def read_control() -> dict[str, Any] | None:
    try:
        return json.loads(CONTROL_PATH.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return None


def wait_for_start(deadline_s: float = 200.0) -> dict[str, Any]:
    expected_run = os.environ.get("LAB_EXPERIMENT")
    started = time.monotonic()
    while time.monotonic() - started < deadline_s:
        control = read_control()
        if control and control.get("start"):
            if not expected_run or control.get("run_id") == expected_run:
                return control
        time.sleep(0.5)
    raise RuntimeError("load peer timed out waiting for orchestrator start control")


def run_load_peer(peer_index: int) -> int:
    peer_name = os.environ.get("LAB_PEER", str(peer_index))
    experiment = os.environ.get("LAB_EXPERIMENT", "local")
    old_host = os.environ.get("LAB_OLD_HOST", "127.0.0.1")
    new_host = os.environ.get("LAB_NEW_HOST", "127.0.0.1")
    old_port = os.environ.get("LAB_OLD_PORT", "6379")
    new_port = os.environ.get("LAB_NEW_PORT", "6379")

    control = wait_for_start()
    run_id = str(control.get("run_id", experiment))
    car_count = int(control.get("load_cars", 120))
    max_seconds = float(control.get("load_max_seconds", 170.0))

    old = rs.make_client(old_host, old_port)
    new = rs.make_client(new_host, new_port)
    rs.ping(old)
    rs.ping(new)

    key = f"{LOAD_KEY_PREFIX}:{run_id}:p{peer_name}"
    stats = rs.WriteStats()
    read_attempts = 0
    read_failures = 0
    read_latencies_ms: list[float] = []

    rnd = random.Random(261208 + int(peer_name) if str(peer_name).isdigit() else 261208)
    positions = {
        i: Point(
            lon=CENTER.lon + rnd.uniform(-0.02, 0.02),
            lat=CENTER.lat + rnd.uniform(-0.015, 0.015),
        )
        for i in range(car_count)
    }
    car_ids = [f"LOAD-p{peer_name}-{i:03d}" for i in range(car_count)]

    hostname = socket.gethostname()
    print(
        f"[load-peer {peer_name}] start host={hostname} key={key} cars={car_count} "
        f"old={old_host}:{old_port} new={new_host}:{new_port}",
        flush=True,
    )

    deadline = time.monotonic() + max_seconds
    cycle = 0
    last_stats_write = 0.0
    current_authority = "old"
    current_dual = True

    while time.monotonic() < deadline:
        control = read_control() or control
        if control.get("stop"):
            break
        current_authority = str(control.get("authority", current_authority))
        current_dual = bool(control.get("dual", current_dual))
        primary = old if current_authority == "old" else new
        mirror = new if current_authority == "old" else old

        cycle += 1
        for index, vid in enumerate(car_ids):
            point = positions[index]
            # Deterministic random walk so every write carries a fresh position.
            point = Point(
                lon=point.lon + rnd.uniform(-0.00008, 0.00008),
                lat=point.lat + rnd.uniform(-0.00006, 0.00006),
            )
            positions[index] = point
            if not rs.confirmed_publish(primary, key, vid, point, stats):
                # confirmed_publish already recorded the failure; keep going so
                # the aggregate zero-failure gate reports the full picture.
                pass
            if current_dual:
                rs.confirmed_publish(mirror, key, vid, point, stats)

        # Sustained circle-read load against the current authority.
        for _ in range(6):
            center = Point(
                lon=CENTER.lon + rnd.uniform(-0.02, 0.02),
                lat=CENTER.lat + rnd.uniform(-0.015, 0.015),
            )
            radius = rnd.choice((150.0, 500.0, 1200.0, 3000.0))
            read_attempts += 1
            try:
                _, elapsed = rs.timed_circle_query(primary, key, center, radius)
                read_latencies_ms.append(elapsed)
            except Exception as exc:  # noqa: BLE001
                read_failures += 1
                stats.failures.append({"vid": f"read:{key}", "error": str(exc)[:200]})

        now = time.monotonic()
        if now - last_stats_write > 2.0:
            last_stats_write = now
            _write_stats(
                EVIDENCE_DIR / f"load-stats-peer{peer_name}.json",
                run_id,
                peer_name,
                hostname,
                key,
                cycle,
                stats,
                read_attempts,
                read_failures,
                read_latencies_ms,
                current_authority,
                current_dual,
            )
        time.sleep(0.01)

    _write_stats(
        EVIDENCE_DIR / f"load-stats-peer{peer_name}.json",
        run_id,
        peer_name,
        hostname,
        key,
        cycle,
        stats,
        read_attempts,
        read_failures,
        read_latencies_ms,
        current_authority,
        current_dual,
        final=True,
    )
    write_summary = stats.to_dict()
    read_latencies_ms.sort()
    read_p99 = 0.0
    if read_latencies_ms:
        read_p99 = round(
            read_latencies_ms[
                min(
                    len(read_latencies_ms) - 1,
                    int(round(0.99 * len(read_latencies_ms))) - 1,
                )
            ],
            3,
        )
    print(
        f"[load-peer {peer_name}] done cycles={cycle} writes={write_summary['confirmed']} "
        f"write_failures={stats.failed} reads={read_attempts} read_failures={read_failures} "
        f"read_p99_ms={read_p99}",
        flush=True,
    )
    return 0 if stats.failed == 0 and read_failures == 0 else 4


def _write_stats(
    path: Path,
    run_id: str,
    peer: str,
    hostname: str,
    key: str,
    cycle: int,
    stats: rs.WriteStats,
    read_attempts: int,
    read_failures: int,
    read_latencies: list[float],
    authority: str,
    dual: bool,
    final: bool = False,
) -> None:
    payload = {
        "run_id": run_id,
        "peer": peer,
        "hostname": hostname,
        "key": key,
        "cycle": cycle,
        "final": final,
        "authority": authority,
        "dual": dual,
        "writes": stats.to_dict(),
        "reads": {
            "attempts": read_attempts,
            "failures": read_failures,
            "p99_ms": (
                round(
                    sorted(read_latencies)[
                        min(
                            len(read_latencies) - 1,
                            int(round(0.99 * len(read_latencies))) - 1,
                        )
                    ],
                    3,
                )
                if read_latencies
                else 0.0
            ),
        },
        "updated_ts": time.time(),
    }
    _atomic_json(path, payload)
