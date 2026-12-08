"""Container entry point.

Usage inside a lab client container (or docker-compose service):

* ``python -m cutover_verify.entry smoke`` -- fast connectivity/shape probe.
* ``python -m cutover_verify.entry`` -- full verification; the container with
  ``LAB_PEER=0`` runs the orchestrator, every other ``LAB_PEER`` runs a load
  generator.  All peers are launched from the same command by the fixture.
"""

from __future__ import annotations

import os
import sys
import time


def _clients():
    from . import redisside as rs

    old = rs.make_client(
        os.environ.get("LAB_OLD_HOST", "127.0.0.1"),
        os.environ.get("LAB_OLD_PORT", "6379"),
    )
    new = rs.make_client(
        os.environ.get("LAB_NEW_HOST", "127.0.0.1"),
        os.environ.get("LAB_NEW_PORT", "6379"),
    )
    return rs, old, new


def smoke() -> int:
    from .geo import Point

    rs, old, new = _clients()
    peer = os.environ.get("LAB_PEER", "0")
    experiment = os.environ.get("LAB_EXPERIMENT", "local")
    for label, client in (("old", old), ("new", new)):
        last_error: Exception | None = None
        for attempt in range(30):
            try:
                print(
                    f"SMOKE {label} ping={rs.ping(client)} "
                    f"redis={rs.redis_version(client)}",
                    flush=True,
                )
                last_error = None
                break
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                time.sleep(0.5)
        if last_error is not None:
            print(f"SMOKE {label} CONNECT_FAILED {last_error}", flush=True)
            return 2

    stats = rs.WriteStats()
    probe_point = Point(116.397428, 39.909230)
    key = f"cv:smoke:{experiment}:p{peer}"
    for label, client in (("old", old), ("new", new)):
        client.delete(key)
        confirmed = rs.confirmed_publish(client, key, "SMOKE-CAR", probe_point, stats)
        hits = rs.circle_query(client, key, probe_point, 50.0)
        print(
            f"SMOKE {label} geoadd_confirmed={confirmed} hits="
            f"{[(hit.vid, hit.distance_m) for hit in hits]} "
            f"coord={[(hit.lon, hit.lat) for hit in hits]}",
            flush=True,
        )
        client.delete(key)
    print("LAB_ENTRY_SMOKE_OK", flush=True)
    return 0 if stats.failed == 0 else 1


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "full"
    if mode == "smoke":
        return smoke()
    peer = int(os.environ.get("LAB_PEER", "0") or "0")
    if peer == 0:
        from .orchestrator import run_orchestrator

        return run_orchestrator()
    from .loadpeer import run_load_peer

    return run_load_peer(peer)


if __name__ == "__main__":
    raise SystemExit(main())
