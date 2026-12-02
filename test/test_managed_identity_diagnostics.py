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

# DISCLAIMER: The JWT strings generated in this file are for testing purposes
# only. They are not valid tokens and cannot authenticate with any real service.

"""Acceptance scenario for unified managed-identity refresh diagnostics.

Two local scripted transports (the local identity/metadata plane and the token
exchange plane) plus a controllable clock drive two caller threads that
interleave inside one single-flight refresh:

* just before the cached generation reaches its effective expiry the metadata
  phase fails (container CR-token provider / VPC instance-identity endpoint); the
  still-valid old generation keeps serving both callers and the failure is
  reported as a ``metadata`` phase diagnostic without a second exchange;
* just after the old generation is effectively expired the exchange phase
  fails after the local identity was obtained (VPC ``iam_token`` / container
  IAM ``identity/token``); the leader gets a ``refresh_failed`` attribution and
  the coalesced waiter gets a ``not_attempted`` attribution;
* after the transports recover, a new call adopts credential generation 2 and
  a following cached call performs no additional exchange.

The tests verify the real prepared requests recorded by the local transports,
the credential generation actually attached to each outbound request (and to a
downstream service call), the two distinct phase diagnostics, recovery, and
that no diagnostic/log surface ever contains identity material or tokens.
"""

# pylint: disable=missing-docstring,protected-access,redefined-outer-name,broad-except
# pylint: disable=too-many-locals,too-many-statements

import json
import logging
import threading
import time
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
import requests
import responses

from ibm_cloud_sdk_core import ApiException, RefreshOutcome, TokenRefreshError
from ibm_cloud_sdk_core.authenticators import ContainerAuthenticator, VPCInstanceAuthenticator
from ibm_cloud_sdk_core.logger import get_logger
from ibm_cloud_sdk_core.refresh_diagnostics import (
    RefreshDiagnostic,
    RefreshEventRecorder,
    sanitize_diagnostic_text,
)
from ibm_cloud_sdk_core.token_managers.token_manager import TokenManager

T0 = 1_800_000_000
TOKEN_TTL = 300
# Signature verification is disabled by the SDK when decoding cached JWTs, so the
# test signing key is the same placeholder used by the repository's other JWT tests.
JWT_TEST_SIGNING_KEY = 'secret'

IDENTITY_BASE = 'http://managed-identity.local'
IAM_BASE = 'https://iam.cloud.ibm.com'
IAM_TOKEN_URL = IAM_BASE + '/identity/token'
VPC_METADATA_PATH = '/instance_identity/v1/token'
VPC_EXCHANGE_PATH = '/instance_identity/v1/iam_token'
SERVICE_URL = 'http://service-under-test.local/operations/example'

# Secret markers that must never appear on any diagnostic or log surface.
CR_SECRET = 'cr-compute-resource-secret-MARKER-57086'
II_SECRET = 'vpc-instance-identity-secret-MARKER-57086'
META_ERROR_MARKER = 'metadata-error-body-secret-MARKER-57086'
EXCHANGE_ERROR_MARKER = 'exchange-error-body-secret-MARKER-57086'


def make_credential_jwt(generation, iat, ttl=TOKEN_TTL):
    return jwt.encode(
        {
            'iat': iat,
            'exp': iat + ttl,
            'generation': generation,
            'sub': 'managed-identity-credential-generation-{0}'.format(generation),
        },
        JWT_TEST_SIGNING_KEY,
        algorithm='HS256',
    )


JWT_GENERATION_1 = make_credential_jwt(1, T0, TOKEN_TTL)
JWT_GENERATION_2 = make_credential_jwt(2, T0 + 295, TOKEN_TTL)


class ControlledClock:
    """Mutable stand-in for ``TokenManager._get_current_time``."""

    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def controlled_clock(monkeypatch):
    clock = ControlledClock()
    monkeypatch.setattr(TokenManager, '_get_current_time', staticmethod(clock))
    return clock


class LogCapture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))


@pytest.fixture
def captured_sdk_logs():
    sdk_logger = get_logger()
    handler = LogCapture()
    sdk_logger.addHandler(handler)
    previous_level = sdk_logger.level
    sdk_logger.setLevel(logging.DEBUG)
    try:
        yield handler
    finally:
        sdk_logger.removeHandler(handler)
        sdk_logger.setLevel(previous_level)


class Gate:
    """Interleaving gate: the transport signals entry and blocks on release."""

    def __init__(self, name):
        self.name = name
        self.entered = threading.Event()
        self.release = threading.Event()

    def wait_for_entry(self, timeout=5):
        assert self.entered.wait(timeout), 'transport {0} never entered'.format(self.name)

    def open(self):
        self.release.set()

    def block(self, timeout=10):
        self.entered.set()
        if not self.release.wait(timeout):
            raise RuntimeError('test gate {0} was not released'.format(self.name))


class LocalTransport:
    """Scripted local transport with a real-request call log.

    It doubles as a ``responses`` callback (receives the real PreparedRequest
    and returns a response tuple) and as a zero-argument callable replacement
    for the container CR-token metadata provider.  Every invocation records the
    request shape; scripts may block on a :class:`Gate` to interleave callers.
    """

    def __init__(self, name, order_log=None):
        self.name = name
        self.order_log = order_log if order_log is not None else []
        self.calls = []
        self.scripts = []
        self._lock = threading.Lock()
        self._sequence = 0

    def add(self, **script):
        self.scripts.append(script)
        return self

    def _next_script(self):
        with self._lock:
            self._sequence += 1
            index = self._sequence
        if not self.scripts:
            return {}
        return self.scripts[min(index - 1, len(self.scripts) - 1)]

    def _record(self, request):
        with self._lock:
            index = len(self.calls) + 1
            if request is None:
                record = {'kind': 'local-metadata', 'label': self.name}
            else:
                record = {
                    'kind': 'http',
                    'method': request.method,
                    'url': request.url,
                    'headers': dict(request.headers),
                    'body': request.body if isinstance(request.body, str) else request.body,
                }
            self.calls.append(record)
            self.order_log.append('{0}#{1}'.format(self.name, index))
        return record

    def __call__(self, request=None):
        self._record(request)
        script = self._next_script()

        gate = script.get('gate')
        if gate is not None:
            gate.block()

        if script.get('raise_error') is not None:
            raise script['raise_error']

        status = script.get('status', 200)
        payload = script.get('payload')

        if request is None:
            # Direct metadata-provider replacement: return the identity material.
            return payload

        body = json.dumps(payload) if payload is not None else ''
        return status, {'Content-Type': 'application/json'}, body


class CallRunner:
    """Runs one authenticator call on a thread and captures its attribution."""

    def __init__(self, authenticator, request):
        self.authenticator = authenticator
        self.request = request
        self.diagnostic = None
        self.error = None
        self.thread = None

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        return self

    def _run(self):
        try:
            self.diagnostic = self.authenticator.authenticate_with_diagnostics(self.request)
        except Exception as error:  # captured for assertion by the main thread
            self.error = error

    def join(self, timeout=15):
        self.thread.join(timeout)
        assert not self.thread.is_alive(), 'caller thread did not finish within {0}s'.format(timeout)
        return self


def wait_for_waiter(token_manager, expected=1, timeout=5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with token_manager.lock:
            epoch = token_manager._refresh_epoch
            count = epoch.waiter_count if epoch is not None else 0
        if count >= expected:
            return
        time.sleep(0.01)
    raise AssertionError('coalesced waiter did not join the refresh epoch')


def header_value(record_or_headers, name):
    headers = (
        record_or_headers.get('headers', record_or_headers)
        if isinstance(record_or_headers, dict)
        else record_or_headers
    )
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def assert_no_secret_leak(surfaces, secrets):
    blob = '\n'.join(surface for surface in surfaces if surface is not None)
    for secret in secrets:
        assert secret not in blob, 'identity material/token leaked into a diagnostic or log surface: {0}'.format(
            secret[:16]
        )


def diagnostic_surfaces(runners, token_manager, log_capture):
    surfaces = ['\n'.join(log_capture.lines)]
    for runner in runners:
        if runner.diagnostic is not None:
            surfaces.append(json.dumps(runner.diagnostic.to_dict(), sort_keys=True))
            surfaces.append(str(runner.diagnostic))
        if runner.error is not None:
            surfaces.append(str(runner.error))
            diagnostic = getattr(runner.error, 'diagnostic', None)
            if diagnostic is not None:
                surfaces.append(json.dumps(diagnostic.to_dict(), sort_keys=True))
                surfaces.append(str(diagnostic))
    surfaces.append(json.dumps([event.to_dict() for event in token_manager.refresh_events], sort_keys=True))
    return surfaces


def _transport_snapshot(metadata_transport, exchange_transport, order_log):
    return {
        'metadata_calls': len(metadata_transport.calls),
        'exchange_calls': len(exchange_transport.calls),
        'order': list(order_log),
    }


def run_two_episode_interleaving(
    authenticator,
    token_manager,
    clock,
    metadata_transport,
    exchange_transport,
    metadata_gate_before_expiry,
    exchange_gate_after_expiry,
):
    """Drives the shared two-callers / two-phase-failure / recovery choreography."""
    # Generation 1 is acquired cleanly at T0.
    seed_request = {'headers': {}}
    seed_diagnostic = authenticator.authenticate_with_diagnostics(seed_request)
    seed_counts = _transport_snapshot(metadata_transport, exchange_transport, metadata_transport.order_log)

    # Episode 1: clock is inside the proactive refresh window but before the
    # effective expiry (exp - 10s). The metadata phase fails; the old generation
    # is still legal and serves both interleaved callers.
    clock.now = T0 + 285
    request_a = {'headers': {}}
    request_b = {'headers': {}}
    leader_a = CallRunner(authenticator, request_a).start()
    metadata_gate_before_expiry.wait_for_entry()
    waiter_b = CallRunner(authenticator, request_b).start()
    wait_for_waiter(token_manager)
    metadata_gate_before_expiry.open()
    leader_a.join()
    waiter_b.join()
    episode1_counts = _transport_snapshot(metadata_transport, exchange_transport, metadata_transport.order_log)

    # Episode 2: clock is just past the effective expiry. Metadata succeeds and
    # the local identity is obtained; the exchange phase then fails.
    clock.now = T0 + 295
    request_c = {'headers': {}}
    request_d = {'headers': {}}
    leader_c = CallRunner(authenticator, request_c).start()
    exchange_gate_after_expiry.wait_for_entry()
    waiter_d = CallRunner(authenticator, request_d).start()
    wait_for_waiter(token_manager)
    exchange_gate_after_expiry.open()
    leader_c.join()
    waiter_d.join()
    episode2_counts = _transport_snapshot(metadata_transport, exchange_transport, metadata_transport.order_log)

    # Recovery: transports are healthy again; a new call adopts generation 2.
    recovery_request = {'headers': {}}
    recovery_diagnostic = authenticator.authenticate_with_diagnostics(recovery_request)

    # A follow-up call at the same clock must be served from the new cache with
    # no additional exchange.
    cached_request = {'headers': {}}
    cached_diagnostic = authenticator.authenticate_with_diagnostics(cached_request)
    final_counts = _transport_snapshot(metadata_transport, exchange_transport, metadata_transport.order_log)

    return {
        'seed_diagnostic': seed_diagnostic,
        'seed_request': seed_request,
        'counts': {
            'seed': seed_counts,
            'episode1': episode1_counts,
            'episode2': episode2_counts,
            'final': final_counts,
        },
        'episode1': {'leader': leader_a, 'waiter': waiter_b, 'leader_request': request_a, 'waiter_request': request_b},
        'episode2': {'leader': leader_c, 'waiter': waiter_d, 'leader_request': request_c, 'waiter_request': request_d},
        'recovery_diagnostic': recovery_diagnostic,
        'recovery_request': recovery_request,
        'cached_diagnostic': cached_diagnostic,
        'cached_request': cached_request,
    }


def register_service_boundary(rsps):
    service_requests = []

    def service_callback(request):
        service_requests.append(dict(request.headers))
        return 200, {'Content-Type': 'application/json'}, json.dumps({'ok': True})

    rsps.add(
        responses.CallbackResponse(
            method=responses.GET,
            url=SERVICE_URL,
            callback=service_callback,
        )
    )
    return service_requests


def assert_service_presents_generation(service_requests, request_headers, expected_jwt):
    response = requests.get(SERVICE_URL, headers=request_headers, timeout=5)
    assert response.status_code == 200
    assert service_requests, 'downstream service never received the authenticated request'
    presented = header_value(service_requests[-1], 'Authorization')
    assert presented == 'Bearer {0}'.format(expected_jwt)


def test_vpc_entry_two_callers_phase_diagnostics_and_recovery(controlled_clock, captured_sdk_logs):
    """VPC entry: metadata-phase error before expiry, exchange-phase error after."""
    order = []
    metadata_gate = Gate('vpc-metadata')
    exchange_gate = Gate('vpc-exchange')
    metadata_transport = LocalTransport('ims-metadata', order)
    exchange_transport = LocalTransport('ims-exchange', order)

    metadata_transport.add(payload={'access_token': II_SECRET + '-gen1'})
    metadata_transport.add(
        gate=metadata_gate,
        status=500,
        payload={'errors': [{'message': 'instance metadata brief failure ' + META_ERROR_MARKER}]},
    )
    metadata_transport.add(payload={'access_token': II_SECRET + '-episode2'})
    metadata_transport.add(payload={'access_token': II_SECRET + '-recovery'})

    exchange_transport.add(payload={'access_token': JWT_GENERATION_1})
    exchange_transport.add(
        gate=exchange_gate,
        status=400,
        payload={'error': 'iam token exchange rejected ' + EXCHANGE_ERROR_MARKER},
    )
    exchange_transport.add(payload={'access_token': JWT_GENERATION_2})

    authenticator = VPCInstanceAuthenticator(iam_profile_name='default-profile', url=IDENTITY_BASE)
    token_manager = authenticator.token_manager

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.CallbackResponse(
                method=responses.PUT, url=IDENTITY_BASE + VPC_METADATA_PATH, callback=metadata_transport
            )
        )
        rsps.add(
            responses.CallbackResponse(
                method=responses.POST, url=IDENTITY_BASE + VPC_EXCHANGE_PATH, callback=exchange_transport
            )
        )
        service_requests = register_service_boundary(rsps)

        result = run_two_episode_interleaving(
            authenticator,
            token_manager,
            controlled_clock,
            metadata_transport,
            exchange_transport,
            metadata_gate,
            exchange_gate,
        )

        # --- Seed: generation 1 acquired through both real local transports. ---
        assert result['seed_diagnostic'].outcome == RefreshOutcome.REFRESHED
        assert result['seed_diagnostic'].generation == 1
        assert result['seed_request']['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_1

        # --- Episode 1: metadata phase fails just before expiry. ---
        ep1_leader = result['episode1']['leader']
        ep1_waiter = result['episode1']['waiter']
        assert ep1_leader.error is None, ep1_leader.error
        assert ep1_waiter.error is None, ep1_waiter.error
        leader_diag = ep1_leader.diagnostic
        waiter_diag = ep1_waiter.diagnostic

        # The leader owned the failed metadata refresh but falls back to the
        # still-valid generation 1 (the caller-visible 'old token still valid').
        assert leader_diag.outcome == RefreshOutcome.CACHED
        assert leader_diag.role == 'leader'
        assert leader_diag.entered_exchange is True
        assert leader_diag.epoch_outcome == 'failed'
        assert leader_diag.generation == 1
        assert leader_diag.phase == 'metadata'
        assert leader_diag.error_category == 'metadata_unavailable'
        assert leader_diag.status_code == 500

        # The interleaved second caller never entered the exchange itself.
        assert waiter_diag.outcome == RefreshOutcome.NOT_ATTEMPTED
        assert waiter_diag.role == 'waiter'
        assert waiter_diag.entered_exchange is False
        assert waiter_diag.epoch_outcome == 'failed'
        assert waiter_diag.phase == 'metadata'
        assert waiter_diag.error_category == 'metadata_unavailable'
        assert waiter_diag.generation == 1

        # Both requests actually carried the old generation-1 credential.
        assert result['episode1']['leader_request']['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_1
        assert result['episode1']['waiter_request']['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_1

        # Real requests at the episode-1 checkpoint: exactly one metadata call
        # for the failed epoch and no exchange call after the metadata rejection
        # (a metadata rejection must not construct the second exchange).
        ep1_counts = result['counts']['episode1']
        assert ep1_counts['metadata_calls'] == 2
        assert ep1_counts['exchange_calls'] == 1
        assert ep1_counts['order'] == ['ims-metadata#1', 'ims-exchange#1', 'ims-metadata#2']
        failed_meta_call = metadata_transport.calls[1]
        assert failed_meta_call['method'] == 'PUT'
        assert failed_meta_call['url'].split('?')[0] == IDENTITY_BASE + VPC_METADATA_PATH
        assert parse_qs(urlparse(failed_meta_call['url']).query)['version'] == ['2022-03-01']
        assert header_value(failed_meta_call, 'Metadata-Flavor') == 'ibm'

        # --- Episode 2: exchange phase fails just after expiry. ---
        ep2_leader = result['episode2']['leader']
        ep2_waiter = result['episode2']['waiter']
        assert isinstance(ep2_leader.error, TokenRefreshError)
        assert isinstance(ep2_leader.error, ApiException)
        assert ep2_leader.error.status_code == 400
        leader_fail = ep2_leader.error.diagnostic
        assert leader_fail.outcome == RefreshOutcome.REFRESH_FAILED
        assert leader_fail.role == 'leader'
        assert leader_fail.entered_exchange is True
        assert leader_fail.phase == 'exchange'
        assert leader_fail.error_category == 'exchange_rejected'
        assert leader_fail.status_code == 400
        assert leader_fail.generation == 1

        assert isinstance(ep2_waiter.error, TokenRefreshError)
        waiter_fail = ep2_waiter.error.diagnostic
        assert waiter_fail.outcome == RefreshOutcome.NOT_ATTEMPTED
        assert waiter_fail.role == 'waiter'
        assert waiter_fail.entered_exchange is False
        assert waiter_fail.epoch_outcome == 'failed'
        assert waiter_fail.phase == 'exchange'
        assert waiter_fail.error_category == 'exchange_rejected'
        assert waiter_fail.status_code == 400

        # Fatal failure must not attach an Authorization header.
        assert 'Authorization' not in result['episode2']['leader_request']['headers']
        assert 'Authorization' not in result['episode2']['waiter_request']['headers']

        # Real requests at the episode-2 checkpoint: metadata succeeded (local
        # identity obtained), then exactly one exchange attempt failed; the
        # coalesced waiter did not retry the exchange.
        ep2_counts = result['counts']['episode2']
        assert ep2_counts['metadata_calls'] == 3
        assert ep2_counts['exchange_calls'] == 2
        assert ep2_counts['order'][-2:] == ['ims-metadata#3', 'ims-exchange#2']
        exchange_failed_call = exchange_transport.calls[1]
        assert exchange_failed_call['method'] == 'POST'
        assert exchange_failed_call['url'].split('?')[0] == IDENTITY_BASE + VPC_EXCHANGE_PATH
        # VPC-specific shape: the local instance identity token was presented to
        # the exchange even though that exchange failed.
        assert header_value(exchange_failed_call, 'Authorization') == 'Bearer ' + II_SECRET + '-episode2'
        assert header_value(exchange_failed_call, 'Metadata-Flavor') == 'ibm'

        # --- Two distinct phase diagnostics in the lifecycle event stream. ---
        failure_events = [
            event for event in token_manager.refresh_events if event.outcome == RefreshOutcome.REFRESH_FAILED
        ]
        assert len(failure_events) == 2
        assert [event.phase for event in failure_events] == ['metadata', 'exchange']
        assert [event.error_category for event in failure_events] == [
            'metadata_unavailable',
            'exchange_rejected',
        ]

        # --- Recovery: generation 2 adopted; cached follow-up adds no exchange. ---
        assert result['recovery_diagnostic'].outcome == RefreshOutcome.REFRESHED
        assert result['recovery_diagnostic'].generation == 2
        assert result['recovery_request']['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_2
        assert result['cached_diagnostic'].outcome == RefreshOutcome.CACHED
        assert result['cached_diagnostic'].generation == 2
        assert result['cached_request']['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_2
        final_counts = result['counts']['final']
        assert final_counts['metadata_calls'] == 4
        assert final_counts['exchange_calls'] == 3
        # The cached follow-up must not have triggered any additional exchange.
        assert result['counts']['seed']['exchange_calls'] == 1
        assert result['counts']['final']['exchange_calls'] == 3

        # The recovered credential is the one a real downstream request presents.
        assert_service_presents_generation(service_requests, result['recovery_request']['headers'], JWT_GENERATION_2)
        assert_service_presents_generation(service_requests, result['cached_request']['headers'], JWT_GENERATION_2)

    # --- No identity material or token may reach diagnostics or logs. ---
    surfaces = diagnostic_surfaces([ep1_leader, ep1_waiter, ep2_leader, ep2_waiter], token_manager, captured_sdk_logs)
    assert_no_secret_leak(
        surfaces,
        [CR_SECRET, II_SECRET, META_ERROR_MARKER, EXCHANGE_ERROR_MARKER, JWT_GENERATION_1, JWT_GENERATION_2],
    )


def test_container_entry_two_callers_phase_diagnostics_and_recovery(controlled_clock, captured_sdk_logs):
    """Container entry: CR-token metadata phase error before expiry; IAM exchange after."""
    order = []
    metadata_gate = Gate('container-cr-metadata')
    exchange_gate = Gate('container-iam-exchange')
    # The container metadata phase is the local CR-token provider (a file read in
    # production); the scripted transport stands in for that local material plane.
    metadata_transport = LocalTransport('cr-metadata', order)
    exchange_transport = LocalTransport('iam-exchange', order)

    metadata_transport.add(payload=CR_SECRET + '-gen1')
    metadata_transport.add(
        gate=metadata_gate,
        raise_error=Exception('Unable to retrieve the CR token: simulated metadata failure ' + META_ERROR_MARKER),
    )
    metadata_transport.add(payload=CR_SECRET + '-episode2')
    metadata_transport.add(payload=CR_SECRET + '-recovery')

    exchange_transport.add(payload={'access_token': JWT_GENERATION_1})
    exchange_transport.add(
        gate=exchange_gate,
        status=400,
        payload={'errors': [{'message': 'IAM exchange rejected ' + EXCHANGE_ERROR_MARKER}]},
    )
    exchange_transport.add(payload={'access_token': JWT_GENERATION_2})

    authenticator = ContainerAuthenticator(iam_profile_name='iam-profile-57086', url=IAM_BASE)
    token_manager = authenticator.token_manager
    # Inject the scripted local metadata transport at the CR-token boundary.
    token_manager.retrieve_cr_token = metadata_transport

    with responses.RequestsMock() as rsps:
        rsps.add(responses.CallbackResponse(method=responses.POST, url=IAM_TOKEN_URL, callback=exchange_transport))
        service_requests = register_service_boundary(rsps)

        result = run_two_episode_interleaving(
            authenticator,
            token_manager,
            controlled_clock,
            metadata_transport,
            exchange_transport,
            metadata_gate,
            exchange_gate,
        )

        assert result['seed_diagnostic'].outcome == RefreshOutcome.REFRESHED
        assert result['seed_diagnostic'].generation == 1
        assert result['seed_request']['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_1

        ep1_leader = result['episode1']['leader']
        ep1_waiter = result['episode1']['waiter']
        assert ep1_leader.error is None, ep1_leader.error
        assert ep1_waiter.error is None, ep1_waiter.error
        assert ep1_leader.diagnostic.outcome == RefreshOutcome.CACHED
        assert ep1_leader.diagnostic.generation == 1
        assert ep1_leader.diagnostic.phase == 'metadata'
        assert ep1_leader.diagnostic.error_category == 'metadata_unavailable'
        assert ep1_waiter.diagnostic.outcome == RefreshOutcome.NOT_ATTEMPTED
        assert ep1_waiter.diagnostic.entered_exchange is False
        assert ep1_waiter.diagnostic.phase == 'metadata'
        assert result['episode1']['leader_request']['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_1
        assert result['episode1']['waiter_request']['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_1

        # Metadata rejection produced no IAM exchange request in episode 1.
        ep1_counts = result['counts']['episode1']
        assert ep1_counts['metadata_calls'] == 2
        assert ep1_counts['exchange_calls'] == 1
        assert ep1_counts['order'] == ['cr-metadata#1', 'iam-exchange#1', 'cr-metadata#2']

        # The seed IAM request is the real form-encoded CR-token exchange.
        seed_exchange = exchange_transport.calls[0]
        assert seed_exchange['method'] == 'POST'
        form = parse_qs(seed_exchange['body'])
        assert form['grant_type'][0] == 'urn:ibm:params:oauth:grant-type:cr-token'
        assert form['profile_name'][0] == 'iam-profile-57086'
        assert form['cr_token'][0] == CR_SECRET + '-gen1'

        ep2_leader = result['episode2']['leader']
        ep2_waiter = result['episode2']['waiter']
        assert isinstance(ep2_leader.error, TokenRefreshError)
        assert ep2_leader.error.diagnostic.phase == 'exchange'
        assert ep2_leader.error.diagnostic.error_category == 'exchange_rejected'
        assert ep2_leader.error.status_code == 400
        assert isinstance(ep2_waiter.error, TokenRefreshError)
        assert ep2_waiter.error.diagnostic.outcome == RefreshOutcome.NOT_ATTEMPTED
        assert ep2_waiter.error.diagnostic.phase == 'exchange'

        # Episode 2 obtained a fresh CR token and still attempted the IAM exchange.
        ep2_counts = result['counts']['episode2']
        assert ep2_counts['metadata_calls'] == 3
        assert ep2_counts['exchange_calls'] == 2
        failed_exchange = exchange_transport.calls[1]
        failed_form = parse_qs(failed_exchange['body'])
        assert failed_form['cr_token'][0] == CR_SECRET + '-episode2'

        failure_events = [
            event for event in token_manager.refresh_events if event.outcome == RefreshOutcome.REFRESH_FAILED
        ]
        assert [event.phase for event in failure_events] == ['metadata', 'exchange']

        assert result['recovery_diagnostic'].outcome == RefreshOutcome.REFRESHED
        assert result['recovery_diagnostic'].generation == 2
        assert result['recovery_request']['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_2
        assert result['cached_diagnostic'].outcome == RefreshOutcome.CACHED
        final_counts = result['counts']['final']
        assert final_counts['metadata_calls'] == 4
        assert final_counts['exchange_calls'] == 3

        assert_service_presents_generation(service_requests, result['recovery_request']['headers'], JWT_GENERATION_2)

    surfaces = diagnostic_surfaces([ep1_leader, ep1_waiter, ep2_leader, ep2_waiter], token_manager, captured_sdk_logs)
    assert_no_secret_leak(
        surfaces,
        [CR_SECRET, II_SECRET, META_ERROR_MARKER, EXCHANGE_ERROR_MARKER, JWT_GENERATION_1, JWT_GENERATION_2],
    )


def test_single_flight_success_two_callers_perform_one_exchange(controlled_clock):
    """Two interleaved callers on a healthy refresh share exactly one exchange."""
    controlled_clock.now = T0
    order = []
    exchange_gate = Gate('success-exchange')
    metadata_transport = LocalTransport('ims-metadata', order)
    exchange_transport = LocalTransport('ims-exchange', order)
    metadata_transport.add(payload={'access_token': II_SECRET + '-single'})
    exchange_transport.add(gate=exchange_gate, payload={'access_token': JWT_GENERATION_1})

    authenticator = VPCInstanceAuthenticator(iam_profile_name='profile', url=IDENTITY_BASE)
    token_manager = authenticator.token_manager

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.CallbackResponse(
                method=responses.PUT, url=IDENTITY_BASE + VPC_METADATA_PATH, callback=metadata_transport
            )
        )
        rsps.add(
            responses.CallbackResponse(
                method=responses.POST, url=IDENTITY_BASE + VPC_EXCHANGE_PATH, callback=exchange_transport
            )
        )

        request_leader = {'headers': {}}
        request_waiter = {'headers': {}}
        leader = CallRunner(authenticator, request_leader).start()
        exchange_gate.wait_for_entry()
        waiter = CallRunner(authenticator, request_waiter).start()
        wait_for_waiter(token_manager)
        exchange_gate.open()
        leader.join()
        waiter.join()

    assert leader.error is None, leader.error
    assert waiter.error is None, waiter.error
    assert leader.diagnostic.outcome == RefreshOutcome.REFRESHED
    assert leader.diagnostic.role == 'leader'
    assert leader.diagnostic.entered_exchange is True
    assert leader.diagnostic.generation == 1
    assert waiter.diagnostic.outcome == RefreshOutcome.NOT_ATTEMPTED
    assert waiter.diagnostic.role == 'waiter'
    assert waiter.diagnostic.entered_exchange is False
    assert waiter.diagnostic.epoch_outcome == 'succeeded'
    assert waiter.diagnostic.generation == 1
    assert request_leader['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_1
    assert request_waiter['headers']['Authorization'] == 'Bearer ' + JWT_GENERATION_1
    assert len(metadata_transport.calls) == 1
    assert len(exchange_transport.calls) == 1
    assert order == ['ims-metadata#1', 'ims-exchange#1']
    assert [event.outcome for event in token_manager.refresh_events] == [RefreshOutcome.REFRESHED]


def test_diagnostic_records_are_safe_serializable_and_recorder_fans_out():
    leaky = 'refresh failed token=supersecret-value and jwt=eyJabcdef.ghijkl.mnopqr and Bearer abcd.efgh'
    safe = sanitize_diagnostic_text(leaky)
    assert 'supersecret-value' not in safe
    assert 'eyJabcdef.ghijkl.mnopqr' not in safe
    assert 'abcd.efgh' not in safe

    recorder = RefreshEventRecorder()
    received = []
    recorder.add_listener(received.append)
    diagnostic = RefreshDiagnostic(
        outcome=RefreshOutcome.REFRESH_FAILED,
        generation=7,
        phase='exchange',
        error_category='exchange_rejected',
        status_code=403,
        error_code='EXCHANGE.EXCHANGE_REJECTED_403',
    )
    recorder.record(diagnostic)
    assert recorder.events == [diagnostic]
    assert received == [diagnostic]

    payload = json.loads(json.dumps(diagnostic.to_dict()))
    assert payload['outcome'] == 'refresh_failed'
    assert payload['generation'] == 7
    assert payload['phase'] == 'exchange'
    assert payload['status_code'] == 403
    # The record shape has no field capable of carrying a token or identity material.
    assert set(payload) == {
        'outcome',
        'generation',
        'epoch_id',
        'role',
        'entered_exchange',
        'epoch_outcome',
        'phase',
        'error_category',
        'error_code',
        'status_code',
        'error_message',
    }

    error = TokenRefreshError(diagnostic)
    assert isinstance(error, ApiException)
    assert error.status_code == 403
    assert error.diagnostic is diagnostic
    assert 'phase=exchange' in str(error)
