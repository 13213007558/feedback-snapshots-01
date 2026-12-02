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

# DISCLAIMER: The JWT strings and API keys below are synthetic fixtures for local
# tests only. They cannot authenticate against any real service.

"""Acceptance coverage for IAM "assume" delegation target pre-approval.

An in-memory IAM broker stands in for the IAM token service and records:

* every source-token (``apikey`` grant) request, the apikey it saw, and the source
  token generation it issued;
* every actual exchange (``assume`` grant) request it received, including the source
  token generation presented and the real target parameters parsed from the form;
* the delegated token it returned for that request.

The scenario exercises the three independently checkable moments:

1. source credential update -- broker source request #2 and the source generation
   carried by the next exchange;
2. target exchange -- the exact target params received by the broker, the approval's
   expiry, and the delegated token returned to the client;
3. application use of the token -- the Authorization header of a real downstream
   business request issued through ``BaseService``.

Two approvals share the old source credential; the source is refreshed once and the
two valid exchanges complete in reverse order.  A third approval expires after the
request was prepared but before the exchange was sent; the broker must receive no
exchange for it.  A still-valid control target proves the same source credential still
serves another job.
"""

# pylint: disable=missing-docstring,protected-access,too-many-locals,too-many-statements
# pylint: disable=redefined-outer-name,too-many-arguments,too-few-public-methods
# pylint: disable=broad-exception-caught,unused-argument

import json
import threading
from urllib.parse import parse_qs

import jwt
import pytest
import requests
import responses

from ibm_cloud_sdk_core import BaseService
from ibm_cloud_sdk_core.authenticators import IAMAssumeAuthenticator
from ibm_cloud_sdk_core.delegation_approval import DelegationApproval, DelegationApprovalError
from ibm_cloud_sdk_core.token_managers.iam_assume_token_manager import IAMAssumeTokenManager
from ibm_cloud_sdk_core.token_managers.token_manager import TokenManager

T0 = 1_800_000_000
SOURCE_TTL = 3600
SYNTHETIC_SIGNING_KEY = 'delegation-acceptance-signing-key-57087'
SOURCE_APIKEY = 'source-apikey-MARKER-57087'
IAM_URL = 'https://iam.cloud.ibm.com/identity/token'
SERVICE_URL = 'https://service-under-test.local/operations/example'

JOB_A = 'job-a-57087'
JOB_B = 'job-b-57087'
JOB_EXPIRING = 'job-expiring-57087'
JOB_CONTROL = 'job-control-57087'
PROFILE_A = 'TrustedProfile-A'
PROFILE_B = 'TrustedProfile-B'
PROFILE_EXPIRING = 'TrustedProfile-Expiring'
PROFILE_CONTROL = 'TrustedProfile-Control'


def make_jwt(subject: str, issued_at: int, ttl: int, *, source_generation=None) -> str:
    payload = {'sub': subject, 'iat': issued_at, 'exp': issued_at + ttl, 'iss': 'local-broker'}
    if source_generation is not None:
        payload['source_generation'] = source_generation
    return jwt.encode(payload, SYNTHETIC_SIGNING_KEY, algorithm='HS256')


def decode_jwt(token: str) -> dict:
    return jwt.decode(token, options={'verify_signature': False})


class ControlledClock:
    """Mutable stand-in for ``TokenManager._get_current_time``."""

    def __init__(self, now: int = T0) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now

    def set(self, value: int) -> None:
        self.now = value


@pytest.fixture
def clock(monkeypatch):
    controlled = ControlledClock()
    # TokenManager is the base class of the IAM delegate as well, so this controls both
    # the source-token clock and the delegation exchange clock.
    monkeypatch.setattr(TokenManager, '_get_current_time', staticmethod(controlled))
    return controlled


class Gate:
    """Interleaving gate: a broker handler signals entry and blocks until released."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.entered = threading.Event()
        self.release = threading.Event()

    def wait_for_entry(self, timeout: int = 20) -> None:
        assert self.entered.wait(timeout), 'broker handler "{0}" never entered'.format(self.name)

    def open(self) -> None:
        self.release.set()

    def block(self, timeout: int = 30) -> None:
        self.entered.set()
        if not self.release.wait(timeout):
            raise RuntimeError('broker gate "{0}" was not released'.format(self.name))


class InMemoryIamBroker:
    """Records every source-token and exchange request that actually reaches IAM."""

    def __init__(self, clock: ControlledClock) -> None:
        self.clock = clock
        self.lock = threading.Lock()
        self.source_requests = []
        self.exchange_requests = []
        self.source_generations = {}
        self._source_sequence = 0
        self._exchange_scripts = {}

    def script_exchange(self, profile_id, *, gate=None, approval=None) -> None:
        with self.lock:
            self._exchange_scripts[profile_id] = {'gate': gate, 'approval': approval}

    def __call__(self, request):
        body = request.body if isinstance(request.body, str) else request.body.decode('utf-8')
        form = parse_qs(body)
        grant_type = form.get('grant_type', [''])[0]
        if grant_type == 'urn:ibm:params:oauth:grant-type:apikey':
            return self._handle_source(form)
        if grant_type == 'urn:ibm:params:oauth:grant-type:assume':
            return self._handle_exchange(form)
        raise AssertionError('unexpected grant type: {0}'.format(grant_type))

    def _handle_source(self, form):
        with self.lock:
            self._source_sequence += 1
            generation = self._source_sequence
            record = {
                'sequence': len(self.source_requests) + 1,
                'generation': generation,
                'apikey': form.get('apikey', [''])[0],
                'clock': self.clock.now,
            }
            self.source_requests.append(record)
            # The source token is issued at this generation's acquisition time, so the SDK's
            # refresh window is measured from now (as it is with a real IAM response).
            token = make_jwt('source-identity', self.clock.now, SOURCE_TTL, source_generation=generation)
            self.source_generations[token] = generation
            response_json = json.dumps(
                {
                    'access_token': token,
                    'token_type': 'Bearer',
                    'expires_in': SOURCE_TTL,
                    'expiration': self.clock.now + SOURCE_TTL,
                    'refresh_token': 'local-broker-refresh-{0}'.format(generation),
                }
            )
        return 200, {'Content-Type': 'application/json'}, response_json

    def _handle_exchange(self, form):
        profile_id = form.get('profile_id', [''])[0]
        source_token = form.get('access_token', [''])[0]
        with self.lock:
            script = dict(self._exchange_scripts.get(profile_id, {}))
            record = {
                'sequence': len(self.exchange_requests) + 1,
                'profile_id': profile_id,
                'target': (
                    ('profile_id', profile_id)
                    if profile_id
                    else (
                        ('profile_crn', form.get('profile_crn', [None])[0])
                        if form.get('profile_crn')
                        else ('profile_name', form.get('account', [''])[0], form.get('profile_name', [''])[0])
                    )
                ),
                'source_generation': self.source_generations.get(source_token),
                'source_token': source_token,
                'clock_at_delivery': self.clock.now,
                'approved_expiry': script['approval'].expires_at if script.get('approval') else None,
            }
            self.exchange_requests.append(record)
            gate = script.get('gate')

        if gate is not None:
            gate.block()

        # A delegation that is not approved at the moment IAM receives it is a violation.
        # The record is written before the gate so the violation is detectable even if a
        # blocked handler later delivers a token.
        record['delivered_after_expiry'] = bool(
            record['approved_expiry'] is not None and self.clock.now >= record['approved_expiry']
        )

        token = make_jwt(profile_id, self.clock.now, 3600, source_generation=record['source_generation'])
        with self.lock:
            record['delegated_token'] = token
        response_json = json.dumps(
            {
                'access_token': token,
                'token_type': 'Bearer',
                'expires_in': 3600,
                'expiration': self.clock.now + 3600,
                'refresh_token': None,
            }
        )
        return 200, {'Content-Type': 'application/json'}, response_json


@pytest.fixture
def broker(clock):
    return InMemoryIamBroker(clock)


@pytest.fixture
def business_transport():
    """Records the Authorization header actually presented to the business service."""
    return []


@pytest.fixture
def transport(broker, business_transport):
    """One responses mock for both the IAM broker and the downstream business service.

    Nesting two independent ``RequestsMock`` instances would let the inner one intercept
    everything, so the IAM and business endpoints share a single mock.
    """
    with responses.RequestsMock(assert_all_requests_are_fired=False) as mocked:

        def business_callback(request):
            business_transport.append({'method': request.method, 'Authorization': request.headers.get('Authorization')})
            return 200, {'Content-Type': 'application/json'}, json.dumps({'ok': True})

        mocked.add_callback(responses.POST, IAM_URL, callback=broker)
        mocked.add_callback(responses.GET, SERVICE_URL, callback=business_callback)
        yield mocked


def make_approval(job_id, profile_id, expiry, clock):
    return DelegationApproval(
        subject_job_id=job_id,
        target_profile_id=profile_id,
        expires_at=expiry,
        clock=clock,
    )


def make_authenticator(job_id, profile_id, approval):
    return IAMAssumeAuthenticator(
        SOURCE_APIKEY,
        iam_profile_id=profile_id,
        subject_job_id=job_id,
        approval=approval,
    )


def seed_source_token(authenticator_or_manager, token, *, expire_at=None, refresh_at=None):
    """Share a source token with a job and record it as an adopted source revision.

    The test shares one broker-issued source credential across both delegations rather
    than letting each IAM delegate fetch its own copy. Adopting the token through the
    manager keeps its locally observed ``source_generation`` in sync with the credential
    actually in use.
    """
    manager = getattr(authenticator_or_manager, 'token_manager', authenticator_or_manager)
    delegate = manager.iam_delegate
    delegate.access_token = token
    delegate.expire_time = T0 + SOURCE_TTL if expire_at is None else expire_at
    delegate.refresh_time = T0 + int(SOURCE_TTL * 0.8) if refresh_at is None else refresh_at
    delegate.request_time = 0
    manager._adopt_source_token(token)


def authenticate(authenticator):
    request = {'headers': {}}
    authenticator.authenticate(request)
    return request['headers']['Authorization']


def bearer_token(authorization):
    assert authorization.startswith('Bearer ')
    return authorization[len('Bearer ') :]


class CallRunner:
    """Runs one delegation call on a thread and captures its result or error."""

    def __init__(self, callable_) -> None:
        self.callable = callable_
        self.result = None
        self.error = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            self.result = self.callable()
        except Exception as error:  # captured for assertions on the main thread
            self.error = error

    def start(self):
        self.thread.start()
        return self

    def join(self, timeout: int = 20):
        self.thread.join(timeout)
        assert not self.thread.is_alive(), 'caller thread did not finish within {0}s'.format(timeout)
        return self


def test_two_delegations_share_old_source_then_refresh_and_complete_in_reverse(
    broker, clock, transport, business_transport
):
    # Approvals are granted while the source credential is "old" (no I/O during approval),
    # with expiries that stay valid through the source refresh below.
    approval_a = make_approval(JOB_A, PROFILE_A, T0 + 3300, clock)
    approval_b = make_approval(JOB_B, PROFILE_B, T0 + 3600, clock)
    assert broker.source_requests == []

    # Source credential update #1: acquire the shared old source token through job A.
    auth_a = make_authenticator(JOB_A, PROFILE_A, approval_a)
    auth_b = make_authenticator(JOB_B, PROFILE_B, approval_b)
    old_source = auth_a.token_manager.iam_delegate.get_token()
    assert broker.source_requests[-1]['generation'] == 1
    assert broker.source_requests[-1]['apikey'] == SOURCE_APIKEY
    assert broker.source_generations[old_source] == 1

    # Both approvals now operate against the same old source credential.
    seed_source_token(auth_a, old_source)
    seed_source_token(auth_b, old_source)

    gates = {}
    for job_id, profile_id in ((JOB_A, PROFILE_A), (JOB_B, PROFILE_B)):
        gates[job_id] = Gate('exchange-{0}'.format(job_id))
    broker.script_exchange(PROFILE_A, gate=gates[JOB_A], approval=approval_a)
    broker.script_exchange(PROFILE_B, gate=gates[JOB_B], approval=approval_b)

    response_a = {}
    response_b = {}

    def run_a():
        response_a['authorization'] = authenticate(auth_a)

    def run_b():
        response_b['authorization'] = authenticate(auth_b)

    # Source credential update #2: refresh once, while both approvals are still the old
    # ones. The refreshed source token must be used by both pending exchanges. Move just
    # inside the source's proactive refresh window (80% of its 3600s TTL is T0+2880).
    clock.set(T0 + 2900)
    # Force the proactive refresh window without stretching the token's TTL (which is what
    # a real IAM response does via expires_in / iat / exp).
    delegate_a = auth_a.token_manager.iam_delegate
    delegate_a.refresh_time = clock.now - 1
    refreshed_source = delegate_a.get_token()
    assert broker.source_requests[-1]['generation'] == 2
    assert broker.source_generations[refreshed_source] == 2
    # Keep B's delegate on the same refreshed generation without triggering another source
    # request (job B shares the credential rather than fetching its own copy).
    seed_source_token(
        auth_b,
        refreshed_source,
        expire_at=T0 + 2900 + SOURCE_TTL,
        refresh_at=T0 + 2900 + int(SOURCE_TTL * 0.8),
    )

    # The approvals were issued before the source refresh and are still the same objects
    # after it. Record their issue time to prove the refresh did not extend them.
    assert approval_a.approved_at == T0
    assert approval_b.approved_at == T0

    # Both requests are prepared and reach the broker; completion is forced in reverse:
    # A enters first and is held, B enters and completes, then A completes.
    runner_a = CallRunner(run_a).start()
    gates[JOB_A].wait_for_entry()
    runner_b = CallRunner(run_b).start()
    gates[JOB_B].wait_for_entry()
    gates[JOB_B].open()
    runner_b.join()
    gates[JOB_A].open()
    runner_a.join()

    assert runner_a.error is None, runner_a.error
    assert runner_b.error is None, runner_b.error

    # What the broker actually received: exactly two exchanges, each from the refreshed
    # source generation, each with its own approval's target.
    exchanges = broker.exchange_requests
    assert len(exchanges) == 2
    by_profile = {record['profile_id']: record for record in exchanges}
    assert set(by_profile) == {PROFILE_A, PROFILE_B}
    for profile_id, approval in ((PROFILE_A, approval_a), (PROFILE_B, approval_b)):
        record = by_profile[profile_id]
        assert record['source_generation'] == 2
        assert record['source_token'] == refreshed_source
        assert record['target'] == ('profile_id', profile_id)
        assert record['approved_expiry'] == approval.expires_at
        assert record['delivered_after_expiry'] is False

    # What the client returned: the identity of the target that was actually sent, and an
    # effective lifetime bounded by that job's own approval, not by the other approval.
    for auth, approval, profile_id, response in (
        (auth_a, approval_a, PROFILE_A, response_a),
        (auth_b, approval_b, PROFILE_B, response_b),
    ):
        token = bearer_token(response['authorization'])
        decoded = decode_jwt(token)
        assert decoded['sub'] == profile_id
        assert decoded['source_generation'] == 2
        assert auth.token_manager.expire_time == approval.expires_at
        assert auth.token_manager.expire_time == by_profile[profile_id]['approved_expiry']

    # What the application actually used: a real downstream business request through
    # BaseService presents exactly that delegated token, per job.
    service_a = BaseService(service_url=SERVICE_URL, authenticator=auth_a)
    request_a = service_a.prepare_request('GET', '/operations/example')
    assert request_a['headers']['Authorization'] == response_a['authorization']
    service_b = BaseService(service_url=SERVICE_URL, authenticator=auth_b)
    request_b = service_b.prepare_request('GET', '/operations/example')
    assert request_b['headers']['Authorization'] == response_b['authorization']

    requests.get(SERVICE_URL, headers=request_a['headers'], timeout=5)
    requests.get(SERVICE_URL, headers=request_b['headers'], timeout=5)
    assert [record['Authorization'] for record in business_transport] == [
        response_a['authorization'],
        response_b['authorization'],
    ]

    # No further exchange was performed for the cached delegated identities.
    assert len(broker.exchange_requests) == 2

    # Each approval covered exactly its own job's exchange, which presented the refreshed
    # source generation. This is the client-side counterpart of the broker record above.
    for auth, approval in ((auth_a, approval_a), (auth_b, approval_b)):
        assert approval.consumed_at == T0 + 2900
        assert approval.consumed_by_source_generation == 2
        assert auth.token_manager.source_generation == 2
        # The source refresh at T0+2900 did not move or extend the approval window.
        assert approval.expires_at in (T0 + 3300, T0 + 3600)


def test_approval_expiring_after_preparation_never_reaches_exchange(broker, clock, transport, business_transport):
    expiring = make_approval(JOB_EXPIRING, PROFILE_EXPIRING, T0 + 300, clock)
    control = make_approval(JOB_CONTROL, PROFILE_CONTROL, T0 + 3600, clock)
    expiring_auth = make_authenticator(JOB_EXPIRING, PROFILE_EXPIRING, expiring)
    control_auth = make_authenticator(JOB_CONTROL, PROFILE_CONTROL, control)

    # Both jobs are on the same source credential generation.
    source_token = make_jwt('source-identity', T0, SOURCE_TTL, source_generation=1)
    broker.source_generations[source_token] = 1
    seed_source_token(expiring_auth, source_token)
    seed_source_token(control_auth, source_token)

    broker.script_exchange(PROFILE_CONTROL, approval=control)

    # Test-only probe: the first approval check is the "request prepared" moment. After it
    # succeeds, the clock advances past the approval expiry; the manager's pre-send
    # re-check must therefore reject before any exchange request is sent.
    original_verify = expiring_auth.token_manager._verify_approval
    verify_calls = []

    def preparation_then_expiry(*, now):
        verify_calls.append(now)
        original_verify(now=now)
        if len(verify_calls) == 1:
            clock.set(expiring.expires_at)

    expiring_auth.token_manager._verify_approval = preparation_then_expiry

    with pytest.raises(DelegationApprovalError) as raised:
        authenticate(expiring_auth)

    assert len(verify_calls) == 2, 'approval was not re-checked immediately before the exchange'
    assert raised.value.reason == 'approval_expired'
    assert raised.value.subject_job_id == JOB_EXPIRING
    assert raised.value.target_profile_id == PROFILE_EXPIRING
    assert broker.exchange_requests == [], 'expired approval reached the IAM exchange'
    assert expiring.consumed_at is None

    # Positive control: the still-valid approval on the same source credential completes
    # and is the only exchange the broker sees.
    control_runner = CallRunner(lambda: authenticate(control_auth)).start()
    control_runner.join()
    assert control_runner.error is None, control_runner.error
    exchanges = broker.exchange_requests
    assert len(exchanges) == 1
    assert exchanges[0]['profile_id'] == PROFILE_CONTROL
    assert exchanges[0]['target'] == ('profile_id', PROFILE_CONTROL)
    assert exchanges[0]['source_generation'] == 1
    assert exchanges[0]['delivered_after_expiry'] is False
    assert exchanges[0]['delegated_token'] == bearer_token(control_runner.result)
    assert decode_jwt(bearer_token(control_runner.result))['sub'] == PROFILE_CONTROL

    # The control token is also what a downstream business request uses.
    service = BaseService(service_url=SERVICE_URL, authenticator=control_auth)
    request = service.prepare_request('GET', '/operations/example')
    assert request['headers']['Authorization'] == control_runner.result
    requests.get(SERVICE_URL, headers=request['headers'], timeout=5)
    assert business_transport[-1]['Authorization'] == control_runner.result


def test_cached_delegation_is_not_attributed_to_another_job_or_target(broker, clock, transport):
    approval_a = make_approval(JOB_A, PROFILE_A, T0 + 3600, clock)
    approval_b = make_approval(JOB_B, PROFILE_B, T0 + 3600, clock)
    manager = IAMAssumeTokenManager(SOURCE_APIKEY, iam_profile_id=PROFILE_A, subject_job_id=JOB_A, approval=approval_a)
    source_token = make_jwt('source-identity', T0, SOURCE_TTL, source_generation=1)
    broker.source_generations[source_token] = 1
    seed_source_token(manager, source_token)
    broker.script_exchange(PROFILE_A, approval=approval_a)
    broker.script_exchange(PROFILE_B, approval=approval_b)

    delegated_a = manager.get_token()
    assert decode_jwt(delegated_a)['sub'] == PROFILE_A
    assert len(broker.exchange_requests) == 1
    assert broker.exchange_requests[0]['profile_id'] == PROFILE_A

    # A same-scope call is served from the cache without another exchange.
    assert manager.get_token() == delegated_a
    assert len(broker.exchange_requests) == 1

    # Reconfigure the manager for job B. Job A's cached delegation must never be handed
    # to job B; the broker must see a fresh exchange for B's approved target.
    manager.subject_job_id = JOB_B
    manager.approval = approval_b
    manager.iam_profile_id = PROFILE_B
    delegated_b = manager.get_token()
    assert decode_jwt(delegated_b)['sub'] == PROFILE_B
    assert len(broker.exchange_requests) == 2
    assert broker.exchange_requests[1]['profile_id'] == PROFILE_B
    assert broker.exchange_requests[1]['delegated_token'] == delegated_b

    # Switching back must fetch job A's identity again rather than reuse job B's.
    manager.subject_job_id = JOB_A
    manager.approval = approval_a
    manager.iam_profile_id = PROFILE_A
    delegated_a_again = manager.get_token()
    assert decode_jwt(delegated_a_again)['sub'] == PROFILE_A
    assert delegated_a_again != delegated_b
    assert len(broker.exchange_requests) == 3
    assert broker.exchange_requests[2]['profile_id'] == PROFILE_A


def test_approval_for_another_target_is_rejected_during_configuration(broker, clock):
    approval_for_b = make_approval(JOB_A, PROFILE_B, T0 + 3600, clock)
    with pytest.raises(ValueError) as raised:
        IAMAssumeAuthenticator(SOURCE_APIKEY, iam_profile_id=PROFILE_A, subject_job_id=JOB_A, approval=approval_for_b)
    assert 'does not cover the configured delegated target' in str(raised.value)
    assert broker.exchange_requests == []


def test_cached_delegated_token_is_bounded_by_its_approval(broker, clock, transport):
    approval = make_approval(JOB_A, PROFILE_A, T0 + 120, clock)
    manager = IAMAssumeTokenManager(SOURCE_APIKEY, iam_profile_id=PROFILE_A, subject_job_id=JOB_A, approval=approval)
    source_token = make_jwt('source-identity', T0, SOURCE_TTL, source_generation=1)
    broker.source_generations[source_token] = 1
    seed_source_token(manager, source_token)
    broker.script_exchange(PROFILE_A, approval=approval)

    delegated = manager.get_token()
    assert manager.expire_time == approval.expires_at
    # The broker-issued JWT has a much longer lifetime, but the approval bounds the cache.
    assert decode_jwt(delegated)['exp'] > approval.expires_at

    clock.set(approval.expires_at - 20)
    assert manager.get_token() == delegated
    assert len(broker.exchange_requests) == 1
