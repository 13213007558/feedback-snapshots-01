# coding: utf-8

# Copyright 2026 IBM All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Unified refresh diagnostics and attribution for the managed-identity entries
(:class:`~ibm_cloud_sdk_core.authenticators.ContainerAuthenticator` and
:class:`~ibm_cloud_sdk_core.authenticators.VPCInstanceAuthenticator`).

When several callers authenticate concurrently while a cached credential is
being refreshed, the token manager runs a single-flight refresh epoch.  Every
caller receives a :class:`RefreshDiagnostic` that attributes the outcome of
*its* request to one of three caller-visible results:

* :data:`RefreshOutcome.CACHED` -- the cached credential generation was still
  valid and the request was authenticated with it.  A refresh that failed in
  the proactive window is reported on the same record via ``epoch_outcome``
  and the phase/error fields, and the still-valid old credential is used.
* :data:`RefreshOutcome.REFRESH_FAILED` -- this caller owned a refresh that
  entered a phase and failed with no usable credential remaining, so a
  :class:`TokenRefreshError` carrying the diagnostic is raised.
* :data:`RefreshOutcome.NOT_ATTEMPTED` -- this caller was coalesced onto the
  single-flight epoch owned by another caller and never entered the token
  exchange itself.  The record carries the epoch result and the credential
  generation actually attached to the request.

A successful refresh is reported as :data:`RefreshOutcome.REFRESHED`.

Diagnostic records never contain tokens, compute-resource tokens, instance
identity tokens, client secrets or credential headers.  They only carry
generation numbers, stable outcome/phase/category codes, optional HTTP status
codes and short SDK-generated safe descriptions.
"""

import re
from collections import deque
from dataclasses import dataclass, field
from threading import Lock
from typing import Any, Callable, Deque, Dict, List, Optional

import jwt
import requests

from .api_exception import ApiException
from .logger import LoggingFilter, get_logger

logger = get_logger()


class RefreshOutcome:  # pylint: disable=too-few-public-methods
    """Stable per-call attribution codes (string constants, not an Enum)."""

    #: The request used a cached credential generation that was still valid.
    CACHED = 'cached'
    #: A refresh exchange completed and a new credential generation was adopted.
    REFRESHED = 'refreshed'
    #: The refresh entered a phase and failed with no usable credential left.
    REFRESH_FAILED = 'refresh_failed'
    #: The caller was coalesced onto another caller's refresh epoch and never
    #: invoked the token exchange itself.
    NOT_ATTEMPTED = 'not_attempted'


class RefreshPhase:  # pylint: disable=too-few-public-methods
    """The phases of a managed-identity token acquisition."""

    #: No exchange phase (pure cache hit).
    CACHE = 'cache'
    #: Obtaining the local identity material (the container CR token file or
    #: the VPC instance identity token from the local metadata service).
    METADATA = 'metadata'
    #: Exchanging the local identity material for an IAM access token.
    EXCHANGE = 'exchange'


class ErrorCategory:  # pylint: disable=too-few-public-methods
    """Confirmed, secret-free error categories used in diagnostic records."""

    METADATA_UNAVAILABLE = 'metadata_unavailable'
    EXCHANGE_REJECTED = 'exchange_rejected'
    EXCHANGE_FAILED = 'exchange_failed'
    NETWORK_ERROR = 'network_error'
    TIMEOUT = 'timeout'
    INVALID_TOKEN_RESPONSE = 'invalid_token_response'
    UNKNOWN = 'unknown_error'


# Role of a caller within a refresh epoch.
ROLE_CACHE = 'cache'
ROLE_LEADER = 'leader'
ROLE_WAITER = 'waiter'

# Epoch settlement states.
EPOCH_ACTIVE = 'active'
EPOCH_SUCCEEDED = 'succeeded'
EPOCH_FAILED = 'failed'

# Maximum number of lifecycle events retained per token manager.
MAX_RECORDED_EVENTS = 64

# Maximum length of a sanitized free-text description carried by a record.
MAX_SAFE_MESSAGE_LENGTH = 200

_JWT_PATTERN = re.compile(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')
_BEARER_PATTERN = re.compile(r'(?i)bearer\s+[A-Za-z0-9._\-]+')


def sanitize_diagnostic_text(text: Optional[str]) -> Optional[str]:
    """Redacts credential material from a free-text diagnostic string.

    The SDK logger's redaction rules handle ``token=...`` properties and JSON
    token fields; additionally JWT-shaped strings and ``Bearer ...`` values
    are replaced with a placeholder.  The result is truncated.
    """
    if text is None:
        return None
    redacted = LoggingFilter.redact_secrets(str(text))
    redacted = _JWT_PATTERN.sub('[redacted-token]', redacted)
    redacted = _BEARER_PATTERN.sub('Bearer [redacted]', redacted)
    if len(redacted) > MAX_SAFE_MESSAGE_LENGTH:
        redacted = redacted[:MAX_SAFE_MESSAGE_LENGTH] + '…'
    return redacted


@dataclass(frozen=True)
class PhaseFailure:
    """Secret-free description of a failed refresh phase."""

    phase: str
    category: str
    status_code: Optional[int] = None
    error_code: Optional[str] = None
    message: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Returns a JSON-serializable representation of the phase failure."""
        return {
            'phase': self.phase,
            'category': self.category,
            'error_code': self.error_code,
            'status_code': self.status_code,
            'message': self.message,
        }


@dataclass(frozen=True)
class RefreshDiagnostic:
    """Attribution of one authentication call.

    All fields are safe to log or return to callers; no token or identity
    material is ever stored here.
    """

    outcome: str
    generation: int = 0
    epoch_id: Optional[int] = None
    role: str = ROLE_CACHE
    entered_exchange: bool = False
    epoch_outcome: Optional[str] = None
    phase: Optional[str] = None
    error_category: Optional[str] = None
    error_code: Optional[str] = None
    status_code: Optional[int] = None
    error_message: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def refresh_failed(self) -> bool:
        """True iff the refresh epoch associated with this call failed."""
        return self.outcome == RefreshOutcome.REFRESH_FAILED or self.epoch_outcome == EPOCH_FAILED

    def to_dict(self) -> Dict[str, Any]:
        """Returns a JSON-serializable, secret-free representation."""
        result: Dict[str, Any] = {
            'outcome': self.outcome,
            'generation': self.generation,
            'epoch_id': self.epoch_id,
            'role': self.role,
            'entered_exchange': self.entered_exchange,
            'epoch_outcome': self.epoch_outcome,
            'phase': self.phase,
            'error_category': self.error_category,
            'error_code': self.error_code,
            'status_code': self.status_code,
            'error_message': self.error_message,
        }
        if self.extra:
            result['extra'] = dict(self.extra)
        return result

    def safe_summary(self) -> str:
        """A one-line, secret-free summary suitable for log messages/exceptions."""
        parts = ['auth refresh', f'outcome={self.outcome}', f'generation={self.generation}']
        if self.epoch_id is not None:
            parts.append(f'epoch={self.epoch_id}')
        parts.append(f'role={self.role}')
        if self.phase:
            parts.append(f'phase={self.phase}')
        if self.error_category:
            parts.append(f'category={self.error_category}')
        if self.error_code:
            parts.append(f'code={self.error_code}')
        if self.status_code is not None:
            parts.append(f'status={self.status_code}')
        if self.epoch_outcome:
            parts.append(f'epoch_outcome={self.epoch_outcome}')
        return ' '.join(parts)

    def __str__(self) -> str:
        return self.safe_summary()


@dataclass(frozen=True)
class TokenAcquisition:
    """The token selected for a call together with its attribution record."""

    token: str
    diagnostic: RefreshDiagnostic


class TokenRefreshError(ApiException):
    """Raised when an authentication call cannot obtain a usable credential.

    The :attr:`diagnostic` carries the unified, secret-free attribution for the
    failing call (which may be a ``refresh_failed`` leader record or a
    ``not_attempted`` coalesced waiter record).  The original exception is
    preserved as ``__cause__`` for debugging but is not rendered into the
    diagnostic message.  This is an
    :class:`~ibm_cloud_sdk_core.api_exception.ApiException` subclass so existing
    ``except ApiException`` handling keeps working.
    """

    def __init__(self, diagnostic: RefreshDiagnostic, *, cause: Optional[BaseException] = None) -> None:
        self.diagnostic = diagnostic
        status_code = diagnostic.status_code or 502
        super().__init__(status_code, message=diagnostic.safe_summary())
        if cause is not None:
            self.__cause__ = cause


class RefreshEventRecorder:
    """Thread-safe bounded stream of secret-free refresh lifecycle events.

    The token manager records one terminal event per single-flight refresh
    epoch (``refreshed`` or ``refresh_failed``).  Callers may inspect
    :attr:`events` or register a listener invoked for every new event.
    """

    def __init__(self, max_events: int = MAX_RECORDED_EVENTS) -> None:
        self._events: Deque[RefreshDiagnostic] = deque(maxlen=max_events)
        self._listeners: List[Callable[[RefreshDiagnostic], None]] = []
        self._lock = Lock()

    def record(self, event: RefreshDiagnostic) -> None:
        """Appends a lifecycle event to the bounded stream and fans it out."""
        with self._lock:
            self._events.append(event)
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(event)
            except Exception:  # pylint: disable=broad-except
                logger.debug('Refresh diagnostic listener raised', exc_info=True)

    def add_listener(self, listener: Callable[[RefreshDiagnostic], None]) -> None:
        """Registers a callback invoked with each new lifecycle event."""
        with self._lock:
            self._listeners.append(listener)

    @property
    def events(self) -> List[RefreshDiagnostic]:
        """Returns a snapshot of recorded lifecycle events (oldest first)."""
        with self._lock:
            return list(self._events)

    def clear(self) -> None:
        """Removes all recorded lifecycle events."""
        with self._lock:
            self._events.clear()


def make_error_code(phase: str, category: str, status_code: Optional[int] = None) -> str:
    """Builds the stable, secret-free event code (the 'code' in the design)."""
    code = f'{phase.upper()}_{category.upper()}'
    if status_code is not None:
        code = f'{code}_{status_code}'
    return code


def classify_refresh_error(error: BaseException, phase: str) -> PhaseFailure:
    """Classifies a refresh failure into a confirmed safe category.

    The upstream error message/response body is intentionally not copied into
    the returned description; only the phase, category, HTTP status and a
    stable code are retained.
    """
    status_code: Optional[int] = None
    if isinstance(error, ApiException):
        status_code = getattr(error, 'status_code', None)
    elif isinstance(error, requests.HTTPError):
        response = getattr(error, 'response', None)
        status_code = getattr(response, 'status_code', None)

    if isinstance(error, (requests.Timeout, TimeoutError)):
        category = ErrorCategory.TIMEOUT
    elif isinstance(error, requests.ConnectionError):
        category = ErrorCategory.NETWORK_ERROR
    elif isinstance(error, (jwt.PyJWTError, ValueError, KeyError, TypeError)):
        # The exchange answered but the token payload could not be decoded/saved.
        category = ErrorCategory.INVALID_TOKEN_RESPONSE
    elif phase == RefreshPhase.METADATA:
        # Any failure while obtaining the local identity material (file read,
        # metadata HTTP error, connection problem) is a metadata-phase failure.
        category = ErrorCategory.METADATA_UNAVAILABLE
    elif isinstance(error, ApiException) and status_code is not None and 400 <= status_code < 500:
        category = ErrorCategory.EXCHANGE_REJECTED
    elif phase == RefreshPhase.EXCHANGE:
        category = ErrorCategory.EXCHANGE_FAILED
    else:
        category = ErrorCategory.UNKNOWN

    error_code = make_error_code(phase, category, status_code)
    if status_code is not None:
        message = f'{phase} phase failed: {category} (HTTP {status_code})'
    else:
        message = f'{phase} phase failed: {category}'
    return PhaseFailure(
        phase=phase,
        category=category,
        status_code=status_code,
        error_code=error_code,
        message=sanitize_diagnostic_text(message),
    )


def build_failure_diagnostic(
    *,
    outcome: str,
    generation: int,
    epoch_id: Optional[int],
    role: str,
    entered_exchange: bool,
    failure: PhaseFailure,
    epoch_outcome: str = EPOCH_FAILED,
) -> RefreshDiagnostic:
    """Constructs a :class:`RefreshDiagnostic` from a classified phase failure."""
    return RefreshDiagnostic(
        outcome=outcome,
        generation=generation,
        epoch_id=epoch_id,
        role=role,
        entered_exchange=entered_exchange,
        epoch_outcome=epoch_outcome,
        phase=failure.phase,
        error_category=failure.category,
        error_code=failure.error_code,
        status_code=failure.status_code,
        error_message=failure.message,
    )
