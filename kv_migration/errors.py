"""Distinct error types for the migration client.

The acceptance criteria require that a stale compare-and-swap be distinguishable
from a cut-over/switching failure. Both are expected, recoverable conditions but
they trigger different caller behaviour, so they get separate exception
hierarchies rather than a single generic error.
"""

from __future__ import annotations


class MigrationError(Exception):
    """Base class for every error raised by this package."""


class LogicalConflictError(MigrationError):
    """A conditional write failed because the logical version moved.

    This is the cross-domain equivalent of NATS' ``KeyWrongLastSequenceError``.
    It means the *data* changed underneath the caller: the expected logical
    version no longer matches the current one. The correct reaction is to
    re-read, merge if needed, and retry with the fresh version. It is distinct
    from :class:`CutoverError`, which is an infrastructure/switching problem.
    """

    def __init__(self, key: str, expected_version: int, actual_version: int, *, epoch: int) -> None:
        self.key = key
        self.expected_version = expected_version
        self.actual_version = actual_version
        self.epoch = epoch
        super().__init__(
            f"logical conflict on {key!r}: expected version {expected_version}, "
            f"current is {actual_version} (epoch {epoch})"
        )


class CutoverError(MigrationError):
    """The domain switch could not be completed or a write hit a frozen domain.

    Raised when the target/domain topology prevents the operation: writing to a
    domain that has been frozen for cut-over, an unknown/closed epoch, a bucket
    that is unavailable during the switch, or a cut-over whose precondition
    (full catch-up) was not met. Reconnecting/retrying against the *new* domain
    is the appropriate reaction; this is never a data conflict.
    """


class WatcherClosedError(MigrationError):
    """A watcher was stopped and can no longer deliver events."""


class EnvelopeDecodeError(MigrationError):
    """Stored bytes could not be decoded as an envelope."""
