"""Usage grants bundled with the real ``as_file`` path, scoped to one holder.

The rule enforced here:

* An :class:`ApprovalBoard` only issues a :class:`Grant` to a call that was
  explicitly approved for the named resource.  Denial happens *before*
  ``importlib_resources.as_file`` is entered, so an unapproved call can never
  trigger extraction of a temporary copy.
* :func:`approved_hold` is the single bridge to ``importlib_resources.as_file``.
  It yields a :class:`HeldResource` that carries the grant and the concrete
  filesystem path together.  The processor receives only that handle.
* The handle is closed when the scope exits; any later read/path use raises
  :class:`ScopeClosedError`, so a holder can only keep using the resource
  inside its own scope.  Each scope owns its ``as_file`` context, hence in a
  zip backend every overlapping holder gets an independent extracted file and
  exiting one only removes its own copy.
"""

from __future__ import annotations

import contextlib
import dataclasses
import pathlib
from collections.abc import Iterator
from typing import Any

import importlib_resources

from .backend import RESOURCE_NAME
from .observe import Recorder


class AccessDenied(PermissionError):
    """Raised when a call has no valid approval for the requested resource."""


class ScopeClosedError(RuntimeError):
    """Raised when a processor uses a holder after its scope has exited."""


class ProcessingFailure(RuntimeError):
    """A processor failure injected mid-processing in the recorded scenarios."""


@dataclasses.dataclass(frozen=True)
class Grant:
    """The approved usage right for one holder scope."""

    call_id: str
    resource: str
    grant_id: str


class ApprovalBoard:
    """Issues grants from an explicit allow-list of ``call_id -> resource``."""

    def __init__(self, approved: dict[str, str]) -> None:
        self._approved = dict(approved)
        self.issued: list[Grant] = []

    def authorize(self, call_id: str, resource: str = RESOURCE_NAME) -> Grant:
        expected = self._approved.get(call_id)
        if expected is None:
            raise AccessDenied(
                f"call {call_id!r} is not approved for resource {resource!r}"
            )
        if expected != resource:
            raise AccessDenied(
                f"call {call_id!r} is approved for {expected!r}, not {resource!r}"
            )
        grant = Grant(
            call_id=call_id,
            resource=resource,
            grant_id=f"GRANT-{len(self.issued) + 1:03d}",
        )
        self.issued.append(grant)
        return grant


class HeldResource:
    """The bundle handed to a processor: one grant + one concrete path."""

    def __init__(self, grant: Grant, path: pathlib.Path) -> None:
        self.grant = grant
        self._path = path
        self.location = str(path)
        self.closed = False
        self.read_count = 0

    @property
    def path(self) -> pathlib.Path:
        if self.closed:
            raise ScopeClosedError(
                f"holder {self.grant.call_id} scope has exited; path use is no longer allowed"
            )
        return self._path

    def _require_open(self) -> None:
        if self.closed:
            raise ScopeClosedError(
                f"holder {self.grant.call_id} scope has exited; "
                "the resource can only be used inside its own scope"
            )

    def read_bytes(self) -> bytes:
        self._require_open()
        data = self._path.read_bytes()
        self.read_count += 1
        return data

    def read_text(self, encoding: str = "utf-8") -> str:
        return self.read_bytes().decode(encoding)

    def close(self) -> None:
        self.closed = True


@contextlib.contextmanager
def approved_hold(
    board: ApprovalBoard,
    *,
    call_id: str,
    scenario: str,
    recorder: Recorder,
    package: str,
    resource: str = RESOURCE_NAME,
) -> Iterator[HeldResource]:
    """Open one approved holder scope.

    Lifecycle events are recorded around the ``as_file`` context so that the
    post-exit filesystem state is captured after the library has performed
    its own cleanup.
    """
    grant = board.authorize(call_id, resource)
    recorder.event(
        "grant_issued",
        scenario=scenario,
        call_id=call_id,
        grant_id=grant.grant_id,
        resource=resource,
    )

    traversable = importlib_resources.files(package).joinpath(resource)
    recorder.event(
        "traversable_resolved",
        scenario=scenario,
        call_id=call_id,
        traversable_type=f"{type(traversable).__module__}.{type(traversable).__name__}",
        traversable=str(traversable),
    )

    fs_path: pathlib.Path | None = None
    try:
        with importlib_resources.as_file(traversable) as extracted:
            fs_path = extracted
            holder = HeldResource(grant, extracted)
            recorder.event(
                "grant_and_path_handed",
                scenario=scenario,
                call_id=call_id,
                grant_id=grant.grant_id,
                path=str(extracted),
                path_rel=_rel(extracted),
                holder_reads=0,
            )
            recorder.event(
                "hold_acquired",
                scenario=scenario,
                call_id=call_id,
                grant_id=grant.grant_id,
                path=str(extracted),
                path_rel=_rel(extracted),
                file_state=recorder.snapshot_path(extracted),
                temp_entries=recorder.temp_entries(),
            )
            try:
                yield holder
            except BaseException as exc:  # recorded, then the scope unwinds
                recorder.event(
                    "processor_raised",
                    scenario=scenario,
                    call_id=call_id,
                    error_type=type(exc).__name__,
                    error=str(exc),
                )
                raise
            finally:
                holder.close()
                recorder.event(
                    "scope_closed",
                    scenario=scenario,
                    call_id=call_id,
                    read_count=holder.read_count,
                )
    finally:
        if fs_path is not None:
            recorder.event(
                "holder_exited",
                scenario=scenario,
                call_id=call_id,
                path=str(fs_path),
                path_rel=_rel(fs_path),
                file_state_after_exit=recorder.snapshot_path(fs_path),
                temp_entries=recorder.temp_entries(),
            )


def _rel(path: pathlib.Path) -> str:
    from .backend import LAB_ROOT

    try:
        return path.resolve().relative_to(LAB_ROOT.resolve()).as_posix()
    except (ValueError, OSError):
        return str(path)
