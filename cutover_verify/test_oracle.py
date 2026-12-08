"""Deterministic local checks for the independent oracle and timeline.

Runs without Redis:  ``python -m cutover_verify.test_oracle``.
"""

from __future__ import annotations

import math

from .geo import (
    DEFAULT_EARTH_RADIUS_M,
    Point,
    calibrate_earth_radius,
    destination,
    haversine_m,
    within_circle,
)
from .timeline import (
    CENTER,
    EDGE,
    EDGE_CROSSER_1_A,
    EDGE_CROSSER_1_B,
    EDGE_CROSSER_2_A,
    EDGE_CROSSER_2_B,
    QUERIES,
    TWIN_ID_A,
    TWIN_ID_B,
    TWIN_POINT,
    Timeline,
    generate_fleet,
)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    print(f"ok - {message}")


def main() -> int:
    one_degree_lat = haversine_m(Point(0.0, 0.0), Point(0.0, 1.0))
    check(
        abs(one_degree_lat - math.pi / 180 * DEFAULT_EARTH_RADIUS_M) < 1e-6,
        f"haversine 1 degree latitude = {one_degree_lat:.1f} m",
    )

    edge_distance = haversine_m(CENTER, EDGE)
    check(
        abs(edge_distance - 1000.0) < 0.5,
        f"boundary edge point is 1000 m out ({edge_distance:.2f})",
    )

    round_trip = destination(CENTER, 47.0, 1234.5)
    check(
        abs(haversine_m(CENTER, round_trip) - 1234.5) < 0.01,
        "destination round-trip distance",
    )

    q_edge = QUERIES["edge-hug-150m"]
    check(
        within_circle(EDGE_CROSSER_1_A, q_edge.center, q_edge.radius_m),
        "W-E1 at rho950 is inside the 150 m edge query",
    )
    check(
        not within_circle(EDGE_CROSSER_1_B, q_edge.center, q_edge.radius_m),
        "W-E1 at rho1180 is outside the 150 m edge query (stale trap)",
    )
    check(
        within_circle(EDGE_CROSSER_2_A, q_edge.center, q_edge.radius_m),
        "W-E2 at rho1120 is inside the edge query",
    )
    check(
        within_circle(EDGE_CROSSER_2_B, q_edge.center, q_edge.radius_m),
        "W-E2 at rho880 is inside the edge query",
    )
    check(
        haversine_m(EDGE_CROSSER_1_B, EDGE) > 150.0,
        "W-E1-B distance to edge centre > 150 m margin",
    )

    check(TWIN_ID_A != TWIN_ID_B, "twin ids are distinct")
    check(
        TWIN_POINT == TWIN_POINT and isinstance(TWIN_POINT.lon, float),
        "twin coordinate defined",
    )
    q_twin = QUERIES["twin-60m"]
    check(
        within_circle(TWIN_POINT, q_twin.center, q_twin.radius_m),
        "twin point inside twin query",
    )

    fleet = generate_fleet()
    check(
        len(fleet) == 500 and len({vid for vid, _ in fleet}) == 500,
        "fleet has 500 unique ids",
    )
    check(
        all(haversine_m(point, CENTER) < 5000.0 for _, point in fleet),
        "all seeded fleet cars lie inside the broad 5 km query",
    )

    timeline = Timeline()
    ts = 1_700_000_000_000
    timeline.publish("CAR-X", CENTER, "seed", ts)
    timeline.publish(TWIN_ID_A, TWIN_POINT, "seed", ts + 1)
    timeline.publish(TWIN_ID_B, TWIN_POINT, "seed", ts + 1)
    timeline.publish("CAR-MOVE", Point(CENTER.lon + 0.001, CENTER.lat), "pre", ts + 2)
    moved_far = destination(CENTER, 200.0, 7000.0)
    timeline.publish("CAR-MOVE", moved_far, "dual", ts + 3)
    timeline.offline("CAR-X", "rollback", ts + 4)

    broad = timeline.expected_hits(QUERIES["broad-5km"])
    check("CAR-X" not in broad, "offline car excluded from oracle broad results")
    check("CAR-MOVE" not in broad, "car moved 7 km away excluded from broad results")
    check(
        TWIN_ID_A in broad and TWIN_ID_B in broad,
        "both same-coordinate distinct ids expected in broad results",
    )
    twin_hits = timeline.expected_hits(q_twin)
    check(
        set(twin_hits) == {TWIN_ID_A, TWIN_ID_B},
        f"twin small query expects exactly the two ids, got {sorted(twin_hits)}",
    )

    pre_move = timeline.expected_hits(QUERIES["broad-5km"], seq=4)
    check(
        "CAR-MOVE" in pre_move, "historical prefix reconstructs the pre-move location"
    )
    post_move_prefix = timeline.expected_hits(QUERIES["broad-5km"], seq=5)
    check(
        "CAR-MOVE" not in post_move_prefix,
        "historical prefix after the move excludes the far point",
    )

    calibrated = calibrate_earth_radius(
        [
            (Point(0.0, 0.0), Point(0.0, 1.0), 111_195.0),
            (Point(0.0, 0.0), Point(1.0, 0.0), 111_319.0),
        ]
    )
    check(
        6_300_000 < calibrated < 6_400_000,
        f"radius calibration sane ({calibrated:.0f} m)",
    )

    print("ORACLE_SELFTEST_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
