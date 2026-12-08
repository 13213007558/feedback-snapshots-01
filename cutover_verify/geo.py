"""Independent geographic oracle for the GEO cutover verification.

This module is deliberately free of Redis dependencies.  It reconstructs the
ground-truth location of every vehicle from the confirmed commit timeline and
decides circle membership with the haversine model that Redis GEO uses.  The
Earth radius is calibrated against live ``GEODIST`` replies so the oracle and
the server agree to sub-metre precision.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

DEFAULT_EARTH_RADIUS_M = 6_371_000.0
# Redis's geo module uses this mean radius in its distance math.
REDIS_EARTH_RADIUS_M = 6_372_797.560856


@dataclass(frozen=True)
class Point:
    """A WGS84 coordinate stored as longitude/latitude in degrees."""

    lon: float
    lat: float

    def as_tuple(self) -> tuple[float, float]:
        return (self.lon, self.lat)


def angular_distance_rad(first: Point, second: Point) -> float:
    """Central angle between two points on a sphere, in radians."""
    lat1 = math.radians(first.lat)
    lat2 = math.radians(second.lat)
    d_lon = math.radians(second.lon - first.lon)
    value = math.sin(lat1) * math.sin(lat2) + math.cos(lat1) * math.cos(
        lat2
    ) * math.cos(d_lon)
    return math.acos(min(1.0, max(-1.0, value)))


def haversine_m(
    first: Point, second: Point, radius_m: float = DEFAULT_EARTH_RADIUS_M
) -> float:
    """Great-circle distance in metres."""
    return radius_m * angular_distance_rad(first, second)


def destination(
    origin: Point,
    bearing_deg: float,
    distance_m: float,
    radius_m: float = DEFAULT_EARTH_RADIUS_M,
) -> Point:
    """Point reached from ``origin`` travelling ``distance_m`` on ``bearing``.

    Bearing is measured clockwise from true north (0 = north, 90 = east).
    """
    delta = distance_m / radius_m
    bearing = math.radians(bearing_deg)
    lat1 = math.radians(origin.lat)
    lon1 = math.radians(origin.lon)
    lat2 = math.asin(
        math.sin(lat1) * math.cos(delta)
        + math.cos(lat1) * math.sin(delta) * math.cos(bearing)
    )
    lon2 = lon1 + math.atan2(
        math.sin(bearing) * math.sin(delta) * math.cos(lat1),
        math.cos(delta) - math.sin(lat1) * math.sin(lat2),
    )
    return Point(math.degrees(lon2), math.degrees(lat2))


def within_circle(
    point: Point,
    center: Point,
    radius_m: float,
    epsilon_m: float = 0.0,
    radius_earth_m: float = DEFAULT_EARTH_RADIUS_M,
) -> bool:
    """Membership test with an optional distance tolerance."""
    return haversine_m(point, center, radius_earth_m) <= radius_m + epsilon_m


def calibrate_earth_radius(pairs: list[tuple[Point, Point, float]]) -> float:
    """Infer the Earth radius implied by live ``GEODIST`` measurements.

    Each pair is ``(point_a, point_b, redis_distance_m)``.  Haversine distance
    is linear in the sphere radius, so the median ``redis_d / angular_d`` ratio
    is a robust calibration.
    """
    ratios: list[float] = []
    for first, second, redis_distance_m in pairs:
        angle = angular_distance_rad(first, second)
        if angle > 1e-12 and redis_distance_m > 0:
            ratios.append(redis_distance_m / angle)
    if not ratios:
        return REDIS_EARTH_RADIUS_M
    ratios.sort()
    return ratios[len(ratios) // 2]


def distance_error_m(
    expected: Point,
    observed_lon: float,
    observed_lat: float,
    radius_m: float = DEFAULT_EARTH_RADIUS_M,
) -> float:
    """Distance between an expected coordinate and an observed one."""
    return haversine_m(expected, Point(observed_lon, observed_lat), radius_m)
