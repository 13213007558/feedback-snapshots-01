"""Commit timeline and independent expected-state oracle for the cutover.

The verification drives a scripted sequence of *confirmed* publications and
offline removals.  Every commit is appended to a :class:`Timeline` only after
the corresponding Redis write is acknowledged and read back.  The oracle then
reconstructs, purely from that ledger, which vehicles a circle query *must*
return at every checkpoint.  This is the "地点在提交时间线上独立核出" rule:
query results are judged against the committed history, never against the
wall clock or against the Redis index under test.
"""

from __future__ import annotations

import json
import random
import threading
from dataclasses import asdict, dataclass
from pathlib import Path

from .geo import DEFAULT_EARTH_RADIUS_M, Point, destination, haversine_m

# ---------------------------------------------------------------------------
# Scenario geography
# ---------------------------------------------------------------------------

CENTER = Point(lon=116.397428, lat=39.909230)
AREA_RADIUS_M = 1000.0
EDGE_BEARING_DEG = 90.0  # due east from the area centre
EDGE = destination(CENTER, EDGE_BEARING_DEG, AREA_RADIUS_M)

TWIN_POINT = destination(CENTER, bearing_deg=30.0, distance_m=420.0)
ROLLBACK_POINT = destination(CENTER, bearing_deg=200.0, distance_m=980.0)
LEAVE_OLD_POINT = destination(CENTER, bearing_deg=200.0, distance_m=600.0)
LEAVE_NEW_POINT = destination(CENTER, bearing_deg=200.0, distance_m=7000.0)
PRE_SWITCH_POINT = destination(CENTER, bearing_deg=10.0, distance_m=700.0)
POST_SWITCH_POINT = destination(CENTER, bearing_deg=150.0, distance_m=760.0)


def east_radial(rho_m: float) -> Point:
    """Point ``rho_m`` east of the area centre (the boundary crossing line)."""
    return destination(CENTER, EDGE_BEARING_DEG, rho_m)


EDGE_CROSSER_1_A = east_radial(950.0)  # 50 m inside the boundary edge
EDGE_CROSSER_1_B = east_radial(1180.0)  # 180 m beyond the edge query radius
EDGE_CROSSER_2_A = east_radial(1120.0)  # 120 m outside the area, in edge q
EDGE_CROSSER_2_B = east_radial(880.0)  # 120 m inside the area, in edge q
EDGE_HUGGER = east_radial(1000.0)  # exactly on the area boundary


@dataclass(frozen=True)
class QuerySpec:
    name: str
    center: Point
    radius_m: float
    purpose: str

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "center": asdict(self.center),
            "radius_m": self.radius_m,
            "purpose": self.purpose,
        }


# The three mandated query shapes, plus focused probes for the failure modes.
QUERIES: dict[str, QuerySpec] = {
    "broad-5km": QuerySpec(
        "broad-5km",
        CENTER,
        5000.0,
        "宽查询: whole operational view of the area and surroundings",
    ),
    "edge-hug-150m": QuerySpec(
        "edge-hug-150m",
        EDGE,
        150.0,
        "贴边小查询: tiny circle straddling the migrated region boundary",
    ),
    "twin-60m": QuerySpec(
        "twin-60m",
        TWIN_POINT,
        60.0,
        "two distinct vehicle ids sharing one exact coordinate",
    ),
    "rollback-120m": QuerySpec(
        "rollback-120m",
        ROLLBACK_POINT,
        120.0,
        "offline event overlapping the switch-back",
    ),
    "leave-old-250m": QuerySpec(
        "leave-old-250m",
        LEAVE_OLD_POINT,
        250.0,
        "small query around a position a vehicle has since left",
    ),
}

REGION_KEY = "cv:region:vehicles"
STRESS_KEY = "cv:stress:fleet500"
LOAD_KEY_PREFIX = "cv:load"
MUTATION_KEY_PREFIX = "cv:mutation"

FLEET_SIZE = 500
FLEET_SEED = 2_612_008
TWIN_ID_A = "CAR-TWIN-A"
TWIN_ID_B = "CAR-TWIN-B"

SPECIAL_IDS = (
    "W-PRE",  # confirmed publish before the switch
    "W-POST",  # confirmed publish after the switch
    "W-E1",  # crosses the edge query outward (stale-position trap)
    "W-E2",  # crosses the edge query inward
    "W-E3",  # hugs the exact boundary
    "W-LEAVE",  # moves far away from its old small query / broad area
    "W-RB",  # goes offline during the rollback overlap
    TWIN_ID_A,
    TWIN_ID_B,
)


def generate_fleet(
    size: int = FLEET_SIZE, seed: int = FLEET_SEED
) -> list[tuple[str, Point]]:
    """Deterministic 500-car fleet spread across the broad query area."""
    rnd = random.Random(seed)
    fleet: list[tuple[str, Point]] = []
    for index in range(1, size + 1):
        point = Point(
            lon=CENTER.lon + rnd.uniform(-0.026, 0.026),
            lat=CENTER.lat + rnd.uniform(-0.020, 0.020),
        )
        fleet.append((f"F-{index:04d}", point))
    return fleet


# ---------------------------------------------------------------------------
# Commit ledger
# ---------------------------------------------------------------------------


@dataclass
class Commit:
    seq: int
    vid: str
    kind: str  # "publish" | "offline"
    lon: float | None
    lat: float | None
    ts_ms: int
    phase: str
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class Timeline:
    """Append-only confirmed-commit ledger with an independent state oracle."""

    def __init__(self) -> None:
        self._commits: list[Commit] = []
        self._lock = threading.Lock()

    def publish(
        self, vid: str, point: Point, phase: str, ts_ms: int, note: str = ""
    ) -> Commit:
        with self._lock:
            commit = Commit(
                seq=len(self._commits) + 1,
                vid=vid,
                kind="publish",
                lon=point.lon,
                lat=point.lat,
                ts_ms=ts_ms,
                phase=phase,
                note=note,
            )
            self._commits.append(commit)
            return commit

    def offline(self, vid: str, phase: str, ts_ms: int, note: str = "") -> Commit:
        with self._lock:
            commit = Commit(
                seq=len(self._commits) + 1,
                vid=vid,
                kind="offline",
                lon=None,
                lat=None,
                ts_ms=ts_ms,
                phase=phase,
                note=note,
            )
            self._commits.append(commit)
            return commit

    @property
    def commits(self) -> list[Commit]:
        with self._lock:
            return list(self._commits)

    @property
    def head_seq(self) -> int:
        return len(self._commits)

    def state_at(self, seq: int | None = None) -> dict[str, Point | None]:
        """Latest committed location per vehicle; ``None`` means offline/removed."""
        state: dict[str, Point | None] = {}
        for commit in self._commits:
            if seq is not None and commit.seq > seq:
                break
            if (
                commit.kind == "publish"
                and commit.lon is not None
                and commit.lat is not None
            ):
                state[commit.vid] = Point(commit.lon, commit.lat)
            elif commit.kind == "offline":
                state[commit.vid] = None
        return state

    def expected_hits(
        self,
        query: QuerySpec,
        seq: int | None = None,
        earth_radius_m: float = DEFAULT_EARTH_RADIUS_M,
        epsilon_m: float = 0.0,
    ) -> dict[str, Point]:
        """Vehicle ids and committed points that must be inside ``query``."""
        expected: dict[str, Point] = {}
        for vid, point in self.state_at(seq).items():
            if point is None:
                continue
            if (
                haversine_m(point, query.center, earth_radius_m)
                <= query.radius_m + epsilon_m
            ):
                expected[vid] = point
        return expected

    def save_jsonl(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as handle:
            for commit in self.commits:
                handle.write(json.dumps(commit.to_dict(), ensure_ascii=False) + "\n")

    def save_snapshot(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = [commit.to_dict() for commit in self.commits]
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(
            json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        tmp.replace(path)
