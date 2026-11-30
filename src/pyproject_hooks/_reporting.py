"""Sanitised failure reporting for build backend hook calls.

Two independent channels are provided:

* a **public channel**, which only receives :class:`BuildFailureEvent` objects
  carrying a fixed allow-list of safe fields (hook name, a stable stage, an
  approved diagnostic code, an optional process exit code and the names of
  fields that were withheld);
* a **local channel**, which receives the full :class:`FailureRecord` with the
  original exception, traceback and captured output for on-site debugging.

The public channel never contains free-form text, so local paths, credentials
or redaction placeholders cannot leak into a public event or any exception
attached to it.
"""

from dataclasses import dataclass, field
from enum import Enum
import re
import traceback
from typing import Any, Callable, List, Optional, Tuple

#: Placeholder used by :func:`scrub_sensitive` when redacting free-form text.
#: It is deliberately never used when building a public event.
REDACTION_PLACEHOLDER = "[REDACTED]"


class Stage(str, Enum):
    """Stable identifiers for the stage at which a hook call failed."""

    #: Failure while invoking the subprocess runner (including the runner
    #: itself raising, or the subprocess exiting with a non-zero status).
    SUBPROCESS = "subprocess"
    #: Failure reported through the structured output of the hook process
    #: (a missing hook, an unavailable backend or an unsupported operation).
    BACKEND = "backend"


class DiagnosticCode(str, Enum):
    """The closed set of diagnostic codes allowed on a public event."""

    HOOK_MISSING = "hook_missing"
    BACKEND_UNAVAILABLE = "backend_unavailable"
    UNSUPPORTED_OPERATION = "unsupported_operation"
    SUBPROCESS_FAILED = "subprocess_failed"
    RUNNER_ERROR = "runner_error"
    BUILD_ERROR = "build_error"


# Credential assignments such as ``token=abc123`` or ``password: hunter2``.
_CREDENTIAL_RE = re.compile(
    r"(?i:(?:token|password|passwd|secret|api[_-]?key|credentials?))"
    r"\s*[:=]\s*\S+"
)
# Credentials embedded in a URL userinfo, e.g. https://user:pass@example.com/.
_URL_CREDENTIAL_RE = re.compile(r"[a-z][a-z0-9+.\-]*://[^\s/'\"]+@[^\s'\"]+")
# Local loopback (or other IPv4) addresses, optionally with a port.
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
# POSIX absolute paths.
_POSIX_PATH_RE = re.compile(
    r"(?:^|[\s'\"=(])(/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+)"
)
# Windows drive paths.
_WINDOWS_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s'\"]+")

_SENSITIVE_PATTERNS = (
    _CREDENTIAL_RE,
    _URL_CREDENTIAL_RE,
    _IPV4_RE,
    _POSIX_PATH_RE,
    _WINDOWS_PATH_RE,
)

#: Fields of a failure record which may carry local or secret information.
WITHHELD_FIELDS: Tuple[str, ...] = (
    "exception_message",
    "traceback",
    "stdout",
    "stderr",
)


def scrub_sensitive(text: str, placeholder: str = REDACTION_PLACEHOLDER) -> str:
    """Redact credentials and local addresses from free-form text.

    This is intended for frontends that need to publish textual diagnostics
    through their own channels. The structured :class:`BuildFailureEvent`
    channel does not use it: events omit sensitive fields entirely rather than
    carrying placeholders.
    """
    redacted = text
    for pattern in _SENSITIVE_PATTERNS:
        redacted = pattern.sub(placeholder, redacted)
    return redacted


def contains_sensitive(text: str) -> bool:
    """Return whether *text* matches any known secret or local-address pattern."""
    if not text:
        return False
    return any(pattern.search(text) for pattern in _SENSITIVE_PATTERNS)


def _to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


@dataclass(frozen=True)
class BuildFailureEvent:
    """A JSON-safe summary safe to send through an external channel.

    Every field is a primitive type (or a tuple of strings): there are no
    exception objects, messages, tracebacks or process outputs, so nested
    exceptions and redaction placeholders can never reach a public observer.
    """

    hook_name: str
    stage: Stage
    diagnostic_code: DiagnosticCode
    exit_code: Optional[int]
    withheld: Tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "hook_name": self.hook_name,
            "stage": self.stage.value,
            "diagnostic_code": self.diagnostic_code.value,
            "exit_code": self.exit_code,
            "withheld": list(self.withheld),
        }


@dataclass(frozen=True)
class FailureRecord:
    """The full, local-only picture of a failed hook call."""

    hook_name: str
    stage: Stage
    diagnostic_code: DiagnosticCode
    exception_type: str
    exception_message: str
    traceback: str
    exit_code: Optional[int]
    stdout: str
    stderr: str
    withheld: Tuple[str, ...]
    raw_exception: BaseException = field(compare=False)

    def to_event(self) -> BuildFailureEvent:
        return BuildFailureEvent(
            hook_name=self.hook_name,
            stage=self.stage,
            diagnostic_code=self.diagnostic_code,
            exit_code=self.exit_code,
            withheld=self.withheld,
        )

    def to_dict(self) -> dict:
        return {
            "hook_name": self.hook_name,
            "stage": self.stage.value,
            "diagnostic_code": self.diagnostic_code.value,
            "exception_type": self.exception_type,
            "exception_message": self.exception_message,
            "traceback": self.traceback,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "withheld": list(self.withheld),
        }


PublicSink = Callable[[BuildFailureEvent], None]
LocalSink = Callable[[FailureRecord], None]


def _withheld_fields(
    message: str, tb: str, stdout: str, stderr: str
) -> Tuple[str, ...]:
    candidates = {
        "exception_message": message,
        "traceback": tb,
        "stdout": stdout,
        "stderr": stderr,
    }
    return tuple(
        name for name in WITHHELD_FIELDS if contains_sensitive(candidates[name])
    )


class FailureReporter:
    """Dispatches hook failures to independent public and local channels.

    :param public_sink: Callable invoked with a sanitised
        :class:`BuildFailureEvent`. When omitted, events are appended to
        :attr:`public_events`.
    :param local_sink: Callable invoked with the full
        :class:`FailureRecord`. When omitted, records are appended to
        :attr:`local_records`.

    Sink errors never mask the original build failure: they are captured on
    :attr:`public_errors` / :attr:`local_errors` and the original exception is
    re-raised by the hook caller unchanged.
    """

    def __init__(
        self,
        public_sink: Optional[PublicSink] = None,
        local_sink: Optional[LocalSink] = None,
    ) -> None:
        self._public_sink = public_sink
        self._local_sink = local_sink
        self.public_events: List[BuildFailureEvent] = []
        self.local_records: List[FailureRecord] = []
        self.public_errors: List[BaseException] = []
        self.local_errors: List[BaseException] = []

    def report(
        self,
        hook_name: str,
        stage: Stage,
        exc: BaseException,
        exit_code: Optional[int] = None,
        stdout: Any = None,
        stderr: Any = None,
    ) -> None:
        """Build the record/event pair and dispatch it to both channels."""
        stdout_text = _to_text(stdout)
        stderr_text = _to_text(stderr)
        message = _to_text(exc)
        tb = "".join(
            traceback.format_exception(type(exc), exc, exc.__traceback__)
        )
        _, diagnostic_code, _ = classify(exc, stage)
        record = FailureRecord(
            hook_name=hook_name,
            stage=stage,
            diagnostic_code=diagnostic_code,
            exception_type=type(exc).__name__,
            exception_message=message,
            traceback=tb,
            exit_code=exit_code,
            stdout=stdout_text,
            stderr=stderr_text,
            withheld=_withheld_fields(message, tb, stdout_text, stderr_text),
            raw_exception=exc,
        )
        event = record.to_event()

        if self._local_sink is not None:
            try:
                self._local_sink(record)
            except Exception as sink_exc:
                self.local_errors.append(sink_exc)
        else:
            self.local_records.append(record)

        if self._public_sink is not None:
            try:
                self._public_sink(event)
            except Exception as sink_exc:
                self.public_errors.append(sink_exc)
        else:
            self.public_events.append(event)


def classify(
    exc: BaseException, stage: Stage
) -> Tuple[Stage, DiagnosticCode, Optional[int]]:
    """Map an exception and the stage it occurred at to approved diagnostics."""
    from subprocess import CalledProcessError

    from ._impl import BackendUnavailable, HookMissing, UnsupportedOperation

    if isinstance(exc, HookMissing):
        return Stage.BACKEND, DiagnosticCode.HOOK_MISSING, None
    if isinstance(exc, BackendUnavailable):
        return Stage.BACKEND, DiagnosticCode.BACKEND_UNAVAILABLE, None
    if isinstance(exc, UnsupportedOperation):
        return Stage.BACKEND, DiagnosticCode.UNSUPPORTED_OPERATION, None

    if isinstance(exc, CalledProcessError):
        return (
            Stage.SUBPROCESS,
            DiagnosticCode.SUBPROCESS_FAILED,
            exc.returncode,
        )

    if stage == Stage.SUBPROCESS:
        return Stage.SUBPROCESS, DiagnosticCode.RUNNER_ERROR, None
    return Stage.BACKEND, DiagnosticCode.BUILD_ERROR, None
