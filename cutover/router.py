"""Authority routing state shared by controller and writer containers.

The controller atomically replaces ``state/authority.json``; every writer
re-reads it once per event.  The file is the control plane only: all event
traffic goes to the broker/domain named by the current authority.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .model import AUTHORITY_OLD, atomic_write_json, read_json


@dataclass(slots=True)
class AuthorityState:
    authority: str = AUTHORITY_OLD
    phase: str = "initial"
    generation: int = 0
    updated_ms: int = 0
    cutover_ms: Optional[int] = None

    @classmethod
    def from_dict(cls, value: dict) -> "AuthorityState":
        return cls(
            authority=value.get("authority", AUTHORITY_OLD),
            phase=value.get("phase", "initial"),
            generation=int(value.get("generation", 0)),
            updated_ms=int(value.get("updated_ms", 0)),
            cutover_ms=value.get("cutover_ms"),
        )

    def to_dict(self) -> dict:
        return {
            "authority": self.authority,
            "phase": self.phase,
            "generation": self.generation,
            "updated_ms": self.updated_ms,
            "cutover_ms": self.cutover_ms,
        }


class AuthorityRouter:
    """File-backed authority view with a tiny mtime cache."""

    def __init__(self, state_path: Path):
        self.state_path = state_path
        self._cached: Optional[AuthorityState] = None
        self._cached_mtime: float = -1.0

    def read(self, force: bool = False) -> AuthorityState:
        try:
            mtime = self.state_path.stat().st_mtime
        except FileNotFoundError:
            return AuthorityState()
        if not force and self._cached is not None and mtime == self._cached_mtime:
            return self._cached
        value = read_json(self.state_path, default=None)
        if value is None:
            return AuthorityState()
        state = AuthorityState.from_dict(value)
        self._cached = state
        self._cached_mtime = mtime
        return state

    def authority(self) -> str:
        return self.read().authority

    def transitioned(self, last_authority: Optional[str]) -> bool:
        current = self.authority()
        return last_authority is not None and current != last_authority


def write_authority(state_path: Path, authority: str, phase: str, generation: int) -> AuthorityState:
    state = AuthorityState(
        authority=authority,
        phase=phase,
        generation=generation,
        updated_ms=int(time.time() * 1000),
        cutover_ms=int(time.time() * 1000) if generation > 1 else None,
    )
    atomic_write_json(state_path, state.to_dict())
    return state
