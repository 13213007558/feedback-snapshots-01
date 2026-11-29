"""Opt-in diagnostics for archive reads.

The trace records the channel that was actually attempted for each
phase of a read.  It never stores passwords, member names or payloads:
only the phase, the channel, the member category and the public error
class are kept.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal

__all__ = (
    "ReadAttempt",
    "ReadChannel",
    "ReadEntryKind",
    "ReadFailureScope",
    "ReadStage",
    "ReadTrace",
)


#: How the data was reached.
#:
#: ``listing``
#:     The archive index/headers were parsed by pure Python.
#: ``direct``
#:     Stored member bytes were read directly from the archive file.
#: ``subprocess``
#:     An external tool was executed to produce the member data.
#: ``inline``
#:     Data came from an in-memory record (for example a symlink target).
#: ``none``
#:     No data channel was entered (precondition or directory failure).
ReadChannel = Literal["listing", "direct", "subprocess", "inline", "none"]

#: Phase that was attempted.
ReadStage = Literal["parse", "list", "open", "read", "close"]

#: Category of the object being handled, without its name.
ReadEntryKind = Literal["archive", "file", "dir", "symlink", "other"]

#: Coarse public classification of a failure.
#:
#: ``archive``
#:     The archive directory/index could not be opened or listed.
#: ``directory``
#:     A directory member was asked for content.
#: ``member``
#:     A member was found but its body could not be opened or read.
ReadFailureScope = Literal["archive", "directory", "member"]

ReadOutcome = Literal["ok", "error"]


@dataclass(frozen=True, kw_only=True)
class ReadAttempt:
    """One attempted read phase.

    The record intentionally contains no filename, password or payload.
    ``password_used`` only says whether a password was supplied for this
    attempt; its value is never retained.
    """

    stage: ReadStage
    channel: ReadChannel
    entry_kind: ReadEntryKind = "archive"
    outcome: ReadOutcome = "ok"
    error: str | None = None
    password_used: bool = False
    scope: ReadFailureScope | None = None

    @property
    def failure_scope(self) -> ReadFailureScope | None:
        """Coarse classification for a failed attempt."""
        if self.outcome != "error":
            return None
        if self.scope is not None:
            return self.scope
        if self.stage in ("parse", "list"):
            return "archive"
        if self.entry_kind == "dir":
            return "directory"
        return "member"

    def as_public_dict(self) -> dict[str, object]:
        """Return a redacted mapping suitable for logs."""
        return {
            "stage": self.stage,
            "channel": self.channel,
            "entry_kind": self.entry_kind,
            "outcome": self.outcome,
            "error": self.error,
            "password_used": self.password_used,
            "failure_scope": self.failure_scope,
        }


class ReadTrace:
    """Collector for :class:`ReadAttempt` records.

    A trace is attached to a single :class:`~rarfile.RarFile` instance, so
    concurrent archives and open handles do not share state.
    """

    __slots__ = ("_attempts",)

    def __init__(self) -> None:
        self._attempts: list[ReadAttempt] = []

    def __len__(self) -> int:
        return len(self._attempts)

    def __iter__(self) -> Iterator[ReadAttempt]:
        return iter(self._attempts)

    @property
    def attempts(self) -> list[ReadAttempt]:
        """Recorded attempts in the order they happened."""
        return list(self._attempts)

    def clear(self) -> None:
        """Drop all recorded attempts."""
        self._attempts.clear()

    def record(self, *,
               stage: ReadStage,
               channel: ReadChannel,
               entry_kind: ReadEntryKind = "archive",
               outcome: ReadOutcome = "ok",
               error: str | None = None,
               password_used: bool = False,
               scope: ReadFailureScope | None = None) -> ReadAttempt:
        """Append one attempt and return it."""
        item = ReadAttempt(
            stage=stage,
            channel=channel,
            entry_kind=entry_kind,
            outcome=outcome,
            error=error,
            password_used=password_used,
            scope=scope,
        )
        self._attempts.append(item)
        return item

    @property
    def failures(self) -> list[ReadAttempt]:
        """Only failed attempts."""
        return [a for a in self._attempts if a.outcome == "error"]

    @property
    def channels(self) -> tuple[ReadChannel, ...]:
        """Channels actually attempted, in first-use order."""
        seen: list[ReadChannel] = []
        for item in self._attempts:
            if item.channel not in seen:
                seen.append(item.channel)
        return tuple(seen)

    def summary(self) -> list[dict[str, object]]:
        """Redacted summary suitable for an on-call log."""
        return [item.as_public_dict() for item in self._attempts]

    def last_error(self) -> dict[str, object] | None:
        """Public description of the most recent failure, if any."""
        for item in reversed(self._attempts):
            if item.outcome == "error":
                return item.as_public_dict()
        return None
