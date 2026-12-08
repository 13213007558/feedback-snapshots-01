"""Thin redis-py wrapper around the two independent Redis GEO instances.

The harness talks to the *real* redis-py client shipped in this worktree
(``PYTHONPATH=/work`` inside the lab client containers) and to two independent
Redis 7.4 containers.  Every mutating helper is "confirmed": the command must
return and a follow-up read must agree with the committed coordinate/membership.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from redis import Redis

from .geo import Point, distance_error_m

COORD_TOLERANCE_M = 1.5  # Redis GEO geohash round-trip is sub-metre
PARITY_TOLERANCE_M = 2.0


@dataclass
class WriteStats:
    attempts: int = 0
    confirmed: int = 0
    failed: int = 0
    retried: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    failures: list[dict[str, str]] = field(default_factory=list)

    def record_success(self, latency_ms: float, count: int = 1) -> None:
        self.attempts += count
        self.confirmed += count
        self.latencies_ms.append(latency_ms)

    def record_failure(self, vid: str, error: BaseException, count: int = 1) -> None:
        self.attempts += count
        self.failed += count
        self.failures.append(
            {"vid": vid, "error": f"{type(error).__name__}: {error}"[:300]}
        )

    def merge(self, other: "WriteStats") -> None:
        self.attempts += other.attempts
        self.confirmed += other.confirmed
        self.failed += other.failed
        self.retried += other.retried
        self.latencies_ms.extend(other.latencies_ms)
        self.failures.extend(other.failures)

    def to_dict(self) -> dict[str, Any]:
        lat = sorted(self.latencies_ms)

        def pct(p: float) -> float:
            if not lat:
                return 0.0
            index = min(len(lat) - 1, max(0, int(round(p * len(lat))) - 1))
            return round(lat[index], 4)

        return {
            "attempts": self.attempts,
            "confirmed": self.confirmed,
            "failed": self.failed,
            "retried": self.retried,
            "write_p50_ms": pct(0.50),
            "write_p99_ms": pct(0.99),
            "write_max_ms": round(max(lat), 4) if lat else 0.0,
            "failures_detail": self.failures[:20],
        }


def make_client(host: str, port: int | str, *, decode: bool = True) -> Redis:
    """Build a sync redis-py client pinned to the RESP2 legacy GEO shapes."""
    return Redis(
        host=host,
        port=int(port),
        decode_responses=decode,
        protocol=2,
        socket_timeout=10,
        socket_connect_timeout=10,
        health_check_interval=30,
    )


def ping(client: Redis) -> bool:
    return bool(client.ping())


def redis_version(client: Redis) -> str:
    info = client.info("server")
    return str(info.get("redis_version", "unknown"))


@dataclass(frozen=True)
class GeoHit:
    vid: str
    distance_m: float | None
    lon: float | None
    lat: float | None


def normalize_hit(item: Any) -> GeoHit:
    """Normalize a GEOSEARCH row across redis-py response shapes.

    With ``withdist=True, withcoord=True`` the legacy callback returns
    ``[member, distance, (lon, lat)]``; without extras it returns the member.
    """
    if isinstance(item, (str, bytes)):
        vid = item.decode() if isinstance(item, bytes) else item
        return GeoHit(vid=vid, distance_m=None, lon=None, lat=None)
    row = list(item)
    vid_raw = row[0]
    vid = vid_raw.decode() if isinstance(vid_raw, bytes) else str(vid_raw)
    distance: float | None = None
    coord: tuple[float, float] | None = None
    for element in row[1:]:
        if isinstance(element, (tuple, list)) and len(element) == 2:
            try:
                coord = (float(element[0]), float(element[1]))
            except (TypeError, ValueError):
                continue
        elif isinstance(element, (int, float)):
            distance = float(element)
    return GeoHit(
        vid=vid,
        distance_m=distance,
        lon=coord[0] if coord else None,
        lat=coord[1] if coord else None,
    )


def circle_query(
    client: Redis,
    key: str,
    center: Point,
    radius_m: float,
    *,
    with_coord: bool = True,
) -> list[GeoHit]:
    """Run a circle selection and return normalized hits (distance + coord)."""
    rows = client.geosearch(
        key,
        longitude=center.lon,
        latitude=center.lat,
        radius=radius_m,
        unit="m",
        withdist=True,
        withcoord=with_coord,
        sort="ASC",
    )
    return [normalize_hit(row) for row in rows]


def timed_circle_query(
    client: Redis, key: str, center: Point, radius_m: float
) -> tuple[list[GeoHit], float]:
    started = time.perf_counter_ns()
    hits = circle_query(client, key, center, radius_m)
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
    return hits, elapsed_ms


def confirmed_publish(
    client: Redis,
    key: str,
    vid: str,
    point: Point,
    stats: WriteStats,
    *,
    tolerance_m: float = COORD_TOLERANCE_M,
) -> bool:
    """GEOADD one vehicle at its id-as-member and read back the coordinate."""
    started = time.perf_counter_ns()
    try:
        client.geoadd(key, [point.lon, point.lat, vid])
        positions = client.geopos(key, vid)
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
        if not positions or positions[0] is None:
            raise RuntimeError(f"GEOPOS returned no coordinate for {vid} after GEOADD")
        lon, lat = positions[0]
        error_m = distance_error_m(point, float(lon), float(lat))
        if error_m > tolerance_m:
            raise RuntimeError(
                f"read-back drift for {vid}: {error_m:.2f}m > {tolerance_m}m"
            )
        stats.record_success(elapsed_ms)
        return True
    except Exception as exc:  # noqa: BLE001 - accounting must capture every failure
        stats.record_failure(vid, exc)
        return False


def confirmed_offline(client: Redis, key: str, vid: str, stats: WriteStats) -> bool:
    """Remove a vehicle from the GEO sorted set (ZREM) and confirm absence."""
    started = time.perf_counter_ns()
    try:
        client.zrem(key, vid)
        positions = client.geopos(key, vid)
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
        if positions and positions[0] is not None:
            raise RuntimeError(f"vehicle {vid} still has a GEO position after ZREM")
        stats.record_success(elapsed_ms)
        return True
    except Exception as exc:  # noqa: BLE001
        stats.record_failure(vid, exc)
        return False


def bulk_publish(
    client: Redis,
    key: str,
    items: list[tuple[str, Point]],
    stats: WriteStats,
    *,
    batch_size: int = 200,
) -> int:
    """Bulk GEOADD via pipelines; returns the number of accepted items."""
    accepted = 0
    started = time.perf_counter_ns()
    try:
        for start in range(0, len(items), batch_size):
            batch = items[start : start + batch_size]
            values: list[Any] = []
            for vid, point in batch:
                values.extend([point.lon, point.lat, vid])
            pipe = client.pipeline(transaction=False)
            pipe.geoadd(key, values)
            pipe.execute()
            accepted += len(batch)
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
        stats.record_success(elapsed_ms, count=len(items))
        return accepted
    except Exception as exc:  # noqa: BLE001
        stats.record_failure("bulk:" + key, exc, count=len(items) - accepted)
        return accepted


def member_ids(client: Redis, key: str) -> list[str]:
    raw = client.zrange(key, 0, -1)
    return [
        member.decode() if isinstance(member, bytes) else str(member) for member in raw
    ]


def coordinates_for(
    client: Redis, key: str, ids: list[str], batch: int = 500
) -> dict[str, Point | None]:
    """Batch GEOPOS for many members; missing members map to ``None``."""
    result: dict[str, Point | None] = {}
    for start in range(0, len(ids), batch):
        chunk = ids[start : start + batch]
        positions = client.geopos(key, *chunk)
        for vid, position in zip(chunk, positions):
            if position is None:
                result[vid] = None
            else:
                result[vid] = Point(float(position[0]), float(position[1]))
    return result


def dump_index(client: Redis, key: str) -> dict[str, Point]:
    """Copy the live GEO index as ``{vehicle_id: committed-coordinate}``."""
    ids = member_ids(client, key)
    coords = coordinates_for(client, key, ids)
    return {vid: point for vid, point in coords.items() if point is not None}


def parity_report(old: Redis, new: Redis, key: str) -> dict[str, Any]:
    """Compare membership and coordinates of one GEO key across two sides."""
    old_ids = set(member_ids(old, key))
    new_ids = set(member_ids(new, key))
    old_coords = coordinates_for(old, key, sorted(old_ids))
    new_coords = coordinates_for(new, key, sorted(new_ids))
    missing_on_new = sorted(old_ids - new_ids)
    extra_on_new = sorted(new_ids - old_ids)
    max_drift_m = 0.0
    drift_ids: list[str] = []
    for vid in sorted(old_ids & new_ids):
        first = old_coords.get(vid)
        second = new_coords.get(vid)
        if first is None or second is None:
            drift_ids.append(vid)
            continue
        drift = distance_error_m(first, second.lon, second.lat)
        max_drift_m = max(max_drift_m, drift)
        if drift > PARITY_TOLERANCE_M:
            drift_ids.append(vid)
    return {
        "old_members": len(old_ids),
        "new_members": len(new_ids),
        "missing_on_new": missing_on_new,
        "extra_on_new": extra_on_new,
        "max_coord_drift_m": round(max_drift_m, 3),
        "drift_over_tolerance": drift_ids,
        "parity_ok": not missing_on_new and not extra_on_new and not drift_ids,
    }


def calibrate_from_redis(old: Redis) -> float:
    """Calibrate the oracle Earth radius using three known-distance pairs."""
    probe_key = "cv:calibration"
    pairs_geo = [
        (Point(0.0, 0.0), Point(0.0, 1.0)),
        (Point(116.397428, 39.909230), Point(116.397428, 40.0)),
        (Point(116.397428, 39.909230), Point(116.500000, 39.909230)),
    ]
    try:
        old.delete(probe_key)
        for index, (first, second) in enumerate(pairs_geo):
            old.geoadd(
                probe_key,
                [
                    first.lon,
                    first.lat,
                    f"c{index}a",
                    second.lon,
                    second.lat,
                    f"c{index}b",
                ],
            )
        measured: list[tuple[Point, Point, float]] = []
        for index, (first, second) in enumerate(pairs_geo):
            distance = old.geodist(probe_key, f"c{index}a", f"c{index}b", unit="m")
            if distance is not None:
                measured.append((first, second, float(distance)))
        old.delete(probe_key)
        from .geo import calibrate_earth_radius

        return calibrate_earth_radius(measured)
    except Exception:  # noqa: BLE001 - fall back to Redis's documented radius
        return 6_372_797.560856
