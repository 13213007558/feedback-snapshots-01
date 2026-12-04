"""
Public diagnostics for understanding why a credential lookup failed.

A :class:`LookupReport` records the backends actually consulted during a
single business call (for example :func:`keyring.get_credential`) and the
redacted outcome of each one.  Use the :class:`diagnose` context manager to
capture that report alongside the ordinary call::

    from keyring import diagnose, get_credential

    with diagnose() as report:
        cred = get_credential('service', 'alice')

    print(report)

The report deliberately stores no secrets and no exception objects.  Backends
that simply have no matching entry, backends that fail while reading, and the
backend that finally supplies the credential are all distinguishable, but the
credential objects and raised exceptions themselves are never retained or
rendered.  That keeps the output safe to print or log, including through the
command line.
"""

from __future__ import annotations

import contextlib
import contextvars
import dataclasses
import enum
import typing


class Outcome(str, enum.Enum):
    """Redacted result of asking one backend for a credential."""

    #: The backend answered, but had no matching entry (a normal fallback).
    missing = 'missing'
    #: The backend raised while being read; the original exception propagates.
    failed = 'failed'
    #: The backend returned a credential object, ending the lookup.
    found = 'found'


@dataclasses.dataclass(frozen=True)
class LookupStep:
    """One backend attempt within a lookup.

    Only identifying and status information is kept.  ``backend`` is the
    fully-qualified class name; the backend instance and any credential or
    exception it produced are never stored.
    """

    backend: str
    outcome: Outcome


class LookupReport:
    """
    The redacted trace of a single credential lookup.

    The report follows the lookup as it actually happens: one entry is added
    per backend call, in order.  It never performs a lookup itself, so using
    it cannot trigger an extra read or an extra call into a backend.

    >>> report = LookupReport()
    >>> report.record('demo.Keyring', Outcome.missing)
    >>> report.record('other.Keyring', Outcome.found)
    >>> str(report)
    'demo.Keyring: missing\\nother.Keyring: found'
    """

    def __init__(self) -> None:
        self._steps: list[LookupStep] = []

    @property
    def steps(self) -> tuple[LookupStep, ...]:
        """The recorded backend attempts, in lookup order."""
        return tuple(self._steps)

    def record(self, backend: str, outcome: Outcome) -> None:
        self._steps.append(LookupStep(backend=backend, outcome=outcome))

    @property
    def result(self) -> Outcome | None:
        """How the lookup ended, or ``None`` while it is still running."""
        return self._steps[-1].outcome if self._steps else None

    def __str__(self) -> str:
        return '\n'.join(
            f'{step.backend}: {step.outcome.value}' for step in self._steps
        )


_current_report: contextvars.ContextVar[LookupReport | None] = contextvars.ContextVar(
    'keyring_lookup_report', default=None
)


def _backend_name(backend: object) -> str:
    cls = type(backend)
    return f'{cls.__module__}.{cls.__name__}'


def record(backend: object, outcome: Outcome) -> None:
    """
    Attach an outcome for ``backend`` to the active report, if any.

    This is a no-op outside of a :class:`diagnose` block, so ordinary lookups
    pay no diagnostic cost.
    """
    report = _current_report.get()
    if report is not None:
        report.record(_backend_name(backend), outcome)


@contextlib.contextmanager
def diagnose() -> typing.Iterator[LookupReport]:
    """
    Capture a :class:`LookupReport` for the credential lookup made within.

    The manager only observes; it does not call any backend itself, and it
    never suppresses an exception.  A backend that raises still propagates its
    original exception to the caller while its failure is redacted into the
    report::

        with diagnose() as report:
            credential = get_credential('service', 'alice')
    """
    report = LookupReport()
    token = _current_report.set(report)
    try:
        yield report
    finally:
        _current_report.reset(token)
