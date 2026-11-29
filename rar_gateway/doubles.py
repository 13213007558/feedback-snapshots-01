"""Record-only stand-ins for the external unpacker process.

These doubles let the whole approval flow run fully offline: no real
``unrar``/``bsdtar`` binary is ever started.  A :class:`FakePopen` mimics the
small slice of :class:`subprocess.Popen` that rarfile touches (``stdout``,
``communicate``, ``returncode``, ``wait``).

The :class:`RecordingPopenFactory` is handed to :class:`~rar_gateway.policy.ToolGate`;
it serves different canned output for probes versus extraction launches and
keeps its own call log independent of the per-job policy events.
"""

from __future__ import annotations

import io
from dataclasses import dataclass, field


@dataclass
class PopenCall:
    purpose: str  # "probe" | "spawn"
    tool: str
    cmd: tuple[str, ...]
    payload: bytes


class FakePopen:
    """Minimal Popen replacement backed by an in-memory byte stream."""

    def __init__(self, cmd, payload: bytes, returncode: int = 0):
        self._cmd = tuple(cmd)
        self._stream = io.BytesIO(payload)
        self.stdout = self._stream
        self.stderr = None
        self.stdin = None
        self.returncode = None
        self._exit_code = returncode
        self._closed = False

    def communicate(self, input=None, timeout=None):  # noqa: A002 - match Popen API
        data = self._stream.read()
        self._mark_done()
        return data, b""

    def wait(self, timeout=None):
        self._mark_done()
        return self._exit_code

    def poll(self):
        return self._exit_code if self._closed else None

    def _mark_done(self) -> None:
        if not self._closed:
            self._closed = True
            self.returncode = self._exit_code

    def close_fds(self) -> None:
        self._stream.close()


@dataclass
class RecordingPopenFactory:
    """Produces FakePopen instances and logs every requested launch.

    ``probe_output`` maps a tool to the version banner its probe should print.
    ``extraction_payload`` is the bytes a (gate-approved) extraction returns.
    The gate itself decides whether a call reaches this factory; an unapproved
    spawn is rejected before this object is ever asked for a process.
    """

    probe_output: dict[str, bytes] = field(default_factory=dict)
    extraction_payload: bytes = b"FAKED-EXTRACTED-BYTES\n"
    calls: list[PopenCall] = field(default_factory=list)

    def for_probe(self, tool: str, cmd: tuple[str, ...]) -> FakePopen:
        banner = self.probe_output.get(
            tool, f"{tool} version 1.0 (stub)".encode()
        )
        self.calls.append(PopenCall("probe", tool, cmd, banner))
        return FakePopen(cmd, banner, returncode=0)

    def for_spawn(self, tool: str, cmd: tuple[str, ...]) -> FakePopen:
        payload = self.extraction_payload
        self.calls.append(PopenCall("spawn", tool, cmd, payload))
        return FakePopen(cmd, payload, returncode=0)

    def call_count(self, purpose: str | None = None) -> int:
        if purpose is None:
            return len(self.calls)
        return sum(1 for c in self.calls if c.purpose == purpose)
