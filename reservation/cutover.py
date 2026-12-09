"""Database cutover support.

During a cutover the reservation writer may have live data in both the old and
the new database. This module keeps routing deterministic so every reservation
number still gets exactly one terminal state:

* new reservation numbers are written to the current (new) store;
* lookups consult the current store first and fall back to the legacy store;
* recovery scans pending rows in both stores;
* the receipt category is always attached to the reservation number, never to a
  database connection, so old and new feedback cannot be confused.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .database import ReservationGateway, ReservationRow


@dataclass(frozen=True, slots=True)
class CutoverTopology:
    current: ReservationGateway
    legacy: Optional[ReservationGateway] = None

    @property
    def has_legacy(self) -> bool:
        return self.legacy is not None


class CutoverRouter:
    """Routes reads/writes across the old and new reservation stores."""

    def __init__(self, topology: CutoverTopology):
        self._topology = topology

    @property
    def write_store(self) -> ReservationGateway:
        # All new writes land in the current database once cutover begins.
        return self._topology.current

    async def locate(
        self, reservation_id: str
    ) -> tuple[Optional[ReservationRow], Optional[ReservationGateway]]:
        row = await self._topology.current.get(reservation_id)
        if row is not None:
            return row, self._topology.current
        if self._topology.legacy is not None:
            legacy_row = await self._topology.legacy.get(reservation_id)
            if legacy_row is not None:
                return legacy_row, self._topology.legacy
        return None, None

    def stores(self) -> list[ReservationGateway]:
        if self._topology.legacy is None:
            return [self._topology.current]
        return [self._topology.current, self._topology.legacy]
