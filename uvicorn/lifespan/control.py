from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, TextIO

logger = logging.getLogger("uvicorn.error")

#: Operator verbs accepted in a lifespan control file.
SWITCH = "switch"
ROLLBACK = "rollback"


def parse_lifespan_command(raw: str | bytes) -> dict[str, Any] | None:
    """Parse one control-file directive.

    Two forms are accepted:

    * ``rollback``, ``withdraw`` or ``undo`` -> withdraw the latest switch;
    * ``switch <json-object>`` (or a bare JSON object) -> publish a new
      generation with those state values. ``switch {"keep": 1, "state":
      {...}}`` additionally sets the retention bound.

    Returns ``None`` for an empty/comment-only file so the last command is not
    replayed. Raises ``ValueError`` for malformed input; the caller keeps the
    previous state and logs once per distinct bad value.
    """
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    text = raw.strip()
    if not text or text.startswith("#"):
        return None

    verb, _, rest = text.partition(" ")
    verb = verb.strip().lower()
    if verb in ("rollback", "withdraw", "undo"):
        return {"action": ROLLBACK, "generation": _optional_int(rest.strip())}
    if verb in ("switch", "apply", "publish"):
        payload = _load_payload(rest)
        return _switch_command(payload)
    if text.startswith("{"):
        return _switch_command(_load_payload(text))
    raise ValueError(f"unknown lifespan control command: {text!r}")


def _optional_int(text: str) -> int | None:
    if not text:
        return None
    try:
        return int(text, 10)
    except ValueError as exc:
        raise ValueError(f"generation must be an integer, got {text!r}") from exc


def _load_payload(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"lifespan switch payload is not valid JSON: {exc}") from exc


def _switch_command(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("lifespan switch payload must be a JSON object")
    if "state" in payload:
        values = payload["state"]
        keep = payload.get("keep")
        replace = bool(payload.get("replace", False))
    else:
        values = payload
        keep = None
        replace = False
    if not isinstance(values, dict):
        raise ValueError("lifespan switch state must be a JSON object")
    if keep is not None and (isinstance(keep, bool) or not isinstance(keep, int) or keep < 0):
        raise ValueError("lifespan keep must be a non-negative integer")
    return {"action": SWITCH, "state": values, "keep": keep, "replace": replace}


class LifespanStateControl:
    """Reads operator directives and appends generation samples.

    The control file is tiny and local; the server polls it every 0.2 s. It is
    read with a plain ``read_text`` so the read is visible in strace, and the
    operator is expected to replace it atomically (write a temp file, rename)
    so a poll never sees a half-written directive.
    """

    def __init__(
        self,
        *,
        control_path: Path | None,
        status_path: Path | None,
        sample_interval: float = 0.5,
        poll_interval: float = 0.2,
    ) -> None:
        self.control_path = control_path
        self.status_path = status_path
        self.sample_interval = sample_interval
        self.poll_interval = poll_interval
        self._status_file: TextIO | None = None

    def open(self) -> None:
        if self.status_path is not None:
            self.status_path.parent.mkdir(parents=True, exist_ok=True)
            self._status_file = self.status_path.open("a", encoding="utf-8")

    def close(self) -> None:
        if self._status_file is not None:
            try:
                self._status_file.close()
            finally:
                self._status_file = None

    def read(self) -> str | None:
        if self.control_path is None:
            return None
        try:
            return self.control_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except OSError as exc:  # pragma: no cover - environment dependent
            logger.warning("Cannot read lifespan control file %s: %s", self.control_path, exc)
            return None

    def sample(self, snapshot: dict[str, Any]) -> None:
        if self._status_file is not None:
            snapshot = dict(snapshot)
            snapshot["pid"] = os.getpid()
            self._status_file.write(json.dumps(snapshot, ensure_ascii=False, default=str) + "\n")
            self._status_file.flush()
