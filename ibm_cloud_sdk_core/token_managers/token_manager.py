# coding: utf-8

# Copyright 2020, 2024 IBM All Rights Reserved.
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


import time
from abc import ABC, abstractmethod
from contextlib import contextmanager
from itertools import count
from threading import Event, Lock, get_ident
from typing import Optional

import requests

from ibm_cloud_sdk_core.logger import get_logger
from ..api_exception import ApiException
from ..refresh_diagnostics import (
    EPOCH_ACTIVE,
    EPOCH_FAILED,
    EPOCH_SUCCEEDED,
    ROLE_CACHE,
    ROLE_LEADER,
    ROLE_WAITER,
    PhaseFailure,
    RefreshDiagnostic,
    RefreshEventRecorder,
    RefreshOutcome,
    RefreshPhase,
    TokenAcquisition,
    TokenRefreshError,
    build_failure_diagnostic,
    classify_refresh_error,
)

logger = get_logger()

# Maximum time a coalesced caller waits for the leader's refresh epoch to settle.
# The token requests themselves carry a 60s timeout, so two exchange phases can
# take at most roughly two minutes in the worst case.
EPOCH_WAIT_TIMEOUT_SECONDS = 180


class _RefreshEpoch:  # pylint: disable=too-many-instance-attributes,too-few-public-methods
    """A single in-flight refresh shared by concurrent callers."""

    def __init__(self, epoch_id: int, base_generation: int, created_at: int) -> None:
        self.epoch_id = epoch_id
        self.base_generation = base_generation
        self.created_at = created_at
        self.leader_thread_id = get_ident()
        self.event = Event()
        self.status = EPOCH_ACTIVE
        self.phase: Optional[str] = None
        self.failure = None
        self.new_generation: Optional[int] = None
        self.waiter_count = 0


# pylint: disable=too-many-instance-attributes
class TokenManager(ABC):
    """An abstract class to contain functionality for parsing, storing, and requesting tokens.

    get_token will retrieve a new token from the url in case the that there is no existing token,
    or the previous token has expired. Child classes will implement request_token, which will do
    the actual acquisition of a new token.

    Args:
        url: The url to request tokens from.

    Keyword Args:
        disable_ssl_verification: A flag that indicates whether verification of
            the server's SSL certificate should be disabled or not. Defaults to False.

    Attributes:
        url (str): The url to request tokens from.
        disable_ssl_verification (bool): A flag that indicates whether verification of
        the server's SSL certificate should be disabled or not.
        expire_time (int): The time in epoch seconds when the current stored token will expire.
        refresh_time (int): The time in epoch seconds when the current stored token should be refreshed.
        request_time (int): The time the last outstanding token request was issued
        lock (Lock): Lock variable to serialize access to refresh/request times
        http_config (dict): A dictionary containing values that control the timeout, proxies, and etc of HTTP requests.
        access_token (str): The latest stored access token
        user_agent (str): The User-Agent header value to be included in each outbound token request
    """

    def __init__(self, url: str, *, disable_ssl_verification: bool = False):
        self.url = url
        self.disable_ssl_verification = disable_ssl_verification
        self.expire_time = 0
        self.refresh_time = 0
        self.request_time = 0
        self.lock = Lock()
        self.http_config = {}
        self.access_token = None
        self.user_agent = None
        # Monotonic credential generation: incremented only when a refresh
        # response is committed to the cached state.  The diagnostic records
        # carry this number so callers can prove which generation a request used.
        self._credential_generation = 0
        # Single-flight refresh epoch shared by the diagnostic attribution path.
        self._refresh_epoch: Optional[_RefreshEpoch] = None
        self._epoch_ids = count(1)
        # Secret-free lifecycle event stream (one terminal event per epoch).
        self.refresh_recorder = RefreshEventRecorder()
        # Phase currently executing on the leader thread (authoritative phase
        # is also recorded on the epoch under `self.lock`).
        self._active_phase: Optional[str] = None

    def get_token(self) -> str:
        """Get a token to be used for authentication.

        The source of the token is determined by the following logic:
        1.  a) If the current token is expired (or never fetched), make a request for one
            b) If the current token should be refreshed, issue a refresh request
        2. After any requests initiated above complete, return the stored token

        Returns:
            str: A valid access token
        """
        if self._is_token_expired():
            logger.debug('Performing synchronous token fetch')
            self.paced_request_token()

        if self._token_needs_refresh():
            logger.debug('Performing background asynchronous token fetch')
            token_response = self.request_token()
            self._save_token_info(token_response)
        else:
            logger.debug('Using cached access token')

        return self.access_token

    def get_token_with_diagnostics(self) -> TokenAcquisition:
        """Get a token together with a unified refresh attribution record.

        This is the diagnostic-aware entry point used by the managed-identity
        authenticators' ``authenticate_with_diagnostics`` method.  Concurrent
        callers are coalesced onto a single refresh epoch so that exactly one
        exchange is performed per refresh, and every caller receives a
        :class:`~ibm_cloud_sdk_core.refresh_diagnostics.RefreshDiagnostic`
        describing whether its request used the still-valid cached generation,
        owned a failed refresh phase, or never entered the exchange itself.

        The legacy :meth:`get_token` orchestration is intentionally unchanged
        for backward compatibility; both paths share the same cached token
        state and credential generation counter.

        Returns:
            TokenAcquisition: the token to attach to the request and the
                secret-free attribution record for this call.

        Raises:
            TokenRefreshError: when no usable credential can be returned and
                the refresh failed (or the coalesced epoch failed while the
                cached credential was already expired).  The exception carries
                the per-call diagnostic.
        """
        current_time = self._get_current_time()

        with self.lock:
            active_epoch = self._refresh_epoch
            if active_epoch is not None and active_epoch.status != EPOCH_ACTIVE:
                active_epoch = None

            if active_epoch is not None:
                epoch = active_epoch
                epoch.waiter_count += 1
                is_waiter = True
            elif self._has_usable_cached_token(current_time):
                diagnostic = RefreshDiagnostic(
                    outcome=RefreshOutcome.CACHED,
                    generation=self._credential_generation,
                    role=ROLE_CACHE,
                    entered_exchange=False,
                )
                return TokenAcquisition(self.access_token, diagnostic)
            else:
                epoch = _RefreshEpoch(
                    epoch_id=next(self._epoch_ids),
                    base_generation=self._credential_generation,
                    created_at=current_time,
                )
                self._refresh_epoch = epoch
                is_waiter = False

        if is_waiter:
            return self._join_refresh_epoch(epoch)
        return self._lead_refresh_epoch(epoch)

    def _has_usable_cached_token(self, current_time: int) -> bool:
        """True iff a cached token exists, is not expired and is not due for refresh.

        This is a lock-free predicate: it reads integer state that is updated
        under ``self.lock``, and it is invoked while the caller already holds
        ``self.lock`` during the epoch decision.
        """
        if not self.access_token:
            return False
        if self._is_token_expired():
            return False
        return self.refresh_time >= current_time

    def _commit_token_response(self, token_response: dict) -> int:
        """Stores a refresh response and advances the credential generation."""
        self._save_token_info(token_response)
        self._credential_generation += 1
        return self._credential_generation

    @contextmanager
    def _refresh_phase_context(self, phase: str):
        """Attributes the wrapped exchange step to ``phase`` on the active epoch.

        The phase is recorded on the single-flight epoch so that a failure in
        the local-identity step (``metadata``) is never confused with a failure
        in the token exchange step (``exchange``).  Exceptions are re-raised
        unchanged; only the attribution state is updated.
        """
        epoch = self._refresh_epoch
        # Only the thread that owns the epoch exchange may attribute phases to
        # it; concurrent legacy-path calls on the same manager stay isolated.
        epoch_is_leader = epoch is not None and epoch.leader_thread_id == get_ident()
        previous_phase = self._active_phase
        self._active_phase = phase
        if epoch_is_leader:
            with self.lock:
                epoch.phase = phase
        try:
            yield
        except Exception as error:  # pylint: disable=broad-except
            failure = classify_refresh_error(error, phase)
            if epoch_is_leader:
                with self.lock:
                    epoch.phase = phase
                    epoch.failure = failure
            raise
        finally:
            self._active_phase = previous_phase

    def _run_refresh_phase(self, phase: str, operation):
        """Runs ``operation`` inside a phase attribution context."""
        with self._refresh_phase_context(phase):
            return operation()

    def _lead_refresh_epoch(self, epoch: _RefreshEpoch) -> TokenAcquisition:
        """Executes the single exchange owned by this caller and settles the epoch."""
        try:
            token_response = self.request_token()
        except Exception as error:  # pylint: disable=broad-except
            return self._settle_leader_failure(epoch, error, epoch.failure)

        try:
            new_generation = self._commit_token_response(token_response)
        except Exception as error:  # pylint: disable=broad-except
            # The exchange answered but its response could not be committed
            # (e.g. an undecodable JWT); attribute this to the exchange phase.
            commit_failure = classify_refresh_error(error, RefreshPhase.EXCHANGE)
            return self._settle_leader_failure(epoch, error, commit_failure)

        with self.lock:
            epoch.status = EPOCH_SUCCEEDED
            epoch.new_generation = new_generation
            attached_generation = self._credential_generation
        epoch.event.set()

        lifecycle_event = RefreshDiagnostic(
            outcome=RefreshOutcome.REFRESHED,
            generation=attached_generation,
            epoch_id=epoch.epoch_id,
            role=ROLE_LEADER,
            entered_exchange=True,
            epoch_outcome=EPOCH_SUCCEEDED,
        )
        self.refresh_recorder.record(lifecycle_event)
        return TokenAcquisition(self.access_token, lifecycle_event)

    def _settle_leader_failure(
        self,
        epoch: _RefreshEpoch,
        error: BaseException,
        failure: Optional[PhaseFailure],
    ) -> TokenAcquisition:
        """Records the failed epoch and either falls back to the valid old token or raises."""
        resolved_failure = failure or classify_refresh_error(error, epoch.phase or RefreshPhase.EXCHANGE)
        with self.lock:
            epoch.status = EPOCH_FAILED
            epoch.failure = resolved_failure
            current_generation = self._credential_generation
        epoch.event.set()

        lifecycle_event = build_failure_diagnostic(
            outcome=RefreshOutcome.REFRESH_FAILED,
            generation=current_generation,
            epoch_id=epoch.epoch_id,
            role=ROLE_LEADER,
            entered_exchange=True,
            failure=resolved_failure,
        )
        self.refresh_recorder.record(lifecycle_event)
        logger.warning('Managed identity refresh failed: %s', lifecycle_event.safe_summary())

        # In the proactive refresh window the cached credential is still
        # legally usable; the request proceeds with the old generation and the
        # failed refresh stays attached to the attribution record.
        if self.access_token is not None and not self._is_token_expired():
            fallback_diagnostic = build_failure_diagnostic(
                outcome=RefreshOutcome.CACHED,
                generation=current_generation,
                epoch_id=epoch.epoch_id,
                role=ROLE_LEADER,
                entered_exchange=True,
                failure=resolved_failure,
            )
            return TokenAcquisition(self.access_token, fallback_diagnostic)

        raise TokenRefreshError(lifecycle_event, cause=error) from error

    def _join_refresh_epoch(self, epoch: _RefreshEpoch) -> TokenAcquisition:
        """Waits for the leader's epoch and attributes this caller as coalesced."""
        settled = epoch.event.wait(timeout=EPOCH_WAIT_TIMEOUT_SECONDS)
        if not settled:
            timeout_failure = classify_refresh_error(
                TimeoutError('timed out waiting for the shared refresh epoch'),
                epoch.phase or RefreshPhase.EXCHANGE,
            )
            diagnostic = build_failure_diagnostic(
                outcome=RefreshOutcome.NOT_ATTEMPTED,
                generation=self._credential_generation,
                epoch_id=epoch.epoch_id,
                role=ROLE_WAITER,
                entered_exchange=False,
                failure=timeout_failure,
            )
            self.refresh_recorder.record(diagnostic)
            raise TokenRefreshError(diagnostic)

        with self.lock:
            status = epoch.status
            attached_generation = self._credential_generation
            failure = epoch.failure

        if status == EPOCH_SUCCEEDED:
            diagnostic = RefreshDiagnostic(
                outcome=RefreshOutcome.NOT_ATTEMPTED,
                generation=attached_generation,
                epoch_id=epoch.epoch_id,
                role=ROLE_WAITER,
                entered_exchange=False,
                epoch_outcome=EPOCH_SUCCEEDED,
            )
            return TokenAcquisition(self.access_token, diagnostic)

        assert failure is not None  # the leader always records a failure
        if self.access_token is not None and not self._is_token_expired():
            diagnostic = build_failure_diagnostic(
                outcome=RefreshOutcome.NOT_ATTEMPTED,
                generation=attached_generation,
                epoch_id=epoch.epoch_id,
                role=ROLE_WAITER,
                entered_exchange=False,
                failure=failure,
            )
            return TokenAcquisition(self.access_token, diagnostic)

        diagnostic = build_failure_diagnostic(
            outcome=RefreshOutcome.NOT_ATTEMPTED,
            generation=attached_generation,
            epoch_id=epoch.epoch_id,
            role=ROLE_WAITER,
            entered_exchange=False,
            failure=failure,
        )
        raise TokenRefreshError(diagnostic)

    @property
    def refresh_events(self):
        """Snapshot of secret-free refresh lifecycle events recorded so far."""
        return self.refresh_recorder.events

    def add_refresh_diagnostic_listener(self, listener) -> None:
        """Registers a callback invoked with each refresh lifecycle event."""
        self.refresh_recorder.add_listener(listener)

    def set_disable_ssl_verification(self, status: bool = False) -> None:
        """Sets the ssl verification to enabled or disabled.

        Args:
            status: the flag to be used for determining status.

        Raises:
            TypeError: The `status` is not a bool.
        """
        if isinstance(status, bool):
            self.disable_ssl_verification = status
        else:
            raise TypeError('status must be a bool')

    def _set_user_agent(self, user_agent: str = None) -> None:
        self.user_agent = user_agent

    def _get_user_agent(self) -> str:
        return self.user_agent

    def paced_request_token(self) -> None:
        """
        Paces requests to request_token.

        This method pseudo-serializes requests for an access_token
        when the current token is expired (or has never been fetched).
        The first caller into this method records its `request_time` and
        then issues the token request. Subsequent callers will check the
        `request_time` to see if a request is active (has been issued within
        the past 60 seconds), and if so will sleep for a short time interval
        (currently 0.5 seconds) before checking again. The check for an active
        request and update of `request_time` are serailized by the `lock`
        variable so that only one caller can become the active requester
        with a 60 second interval.

        Threads that sleep waiting for the active request to complete will
        eventually find a newly valid token and return, or 60 seconds will
        elapse and a new thread will assume the role of the active request.
        """
        while self._is_token_expired():
            current_time = self._get_current_time()

            with self.lock:
                request_active = self.request_time > (current_time - 60)
                if not request_active:
                    self.request_time = current_time

            if not request_active:
                token_response = self.request_token()
                self._save_token_info(token_response)
                self.request_time = 0
                return

            # Sleep for 0.5 seconds before checking token again
            time.sleep(0.5)

    @abstractmethod  # pragma: no cover
    def request_token(self) -> None:
        """Should be overridden by child classes."""
        pass

    @staticmethod
    def _get_current_time() -> int:
        return int(time.time())

    def _is_token_expired(self) -> bool:
        """
        Check if currently stored token is expired.

        Returns
        -------
        bool
            True if token is expired; False otherwise
        """
        current_time = self._get_current_time()
        return self.expire_time < current_time

    def _token_needs_refresh(self) -> bool:
        """
        Check if currently stored token needs refresh.

        Returns
        -------
        bool
            True if token needs refresh; False otherwise
        """
        current_time = self._get_current_time()

        with self.lock:
            needs_refresh = self.refresh_time < current_time
            if needs_refresh:
                self.refresh_time = current_time + 60

        return needs_refresh

    @abstractmethod
    def _save_token_info(self, token_response: dict) -> None:  # pragma: no cover
        """
        Decode the access token and save the response from the service to the object's state

        Refresh time is set to approximately 80% of the token's TTL to ensure that
        the token refresh completes before the current token expires.

        Parameters
        ----------
        token_response : dict
            Response from token service
        """
        pass

    def _request(self, method, url, *, headers=None, params=None, data=None, auth_tuple=None, **kwargs):
        kwargs = dict({"timeout": 60}, **kwargs)
        kwargs = dict(kwargs, **self.http_config)

        if self.disable_ssl_verification:
            kwargs['verify'] = False

        response = requests.request(
            method=method, url=url, headers=headers, params=params, data=data, auth=auth_tuple, **kwargs
        )
        if 200 <= response.status_code <= 299:
            return response

        raise ApiException(response.status_code, http_response=response)
