"""Wrappers to call pyproject.toml-based build backend hooks.
"""

from typing import TYPE_CHECKING

from ._impl import (
    BuildBackendWarning,
    BackendUnavailable,
    BuildBackendHookCaller,
    HookMissing,
    UnsupportedOperation,
    default_subprocess_runner,
    quiet_subprocess_runner,
)
from ._reporting import (
    REDACTION_PLACEHOLDER,
    BuildFailureEvent,
    DiagnosticCode,
    FailureRecord,
    FailureReporter,
    Stage,
    contains_sensitive,
    scrub_sensitive,
)

__version__ = "1.3.3"
__all__ = [
    "BuildBackendWarning",
    "BackendUnavailable",
    "BackendInvalid",
    "HookMissing",
    "UnsupportedOperation",
    "default_subprocess_runner",
    "quiet_subprocess_runner",
    "BuildBackendHookCaller",
    "FailureReporter",
    "BuildFailureEvent",
    "FailureRecord",
    "Stage",
    "DiagnosticCode",
    "REDACTION_PLACEHOLDER",
    "scrub_sensitive",
    "contains_sensitive",
]

BackendInvalid = BackendUnavailable  # Deprecated alias, previously a separate exception

if TYPE_CHECKING:
    from ._impl import SubprocessRunner

    __all__ += ["SubprocessRunner"]
