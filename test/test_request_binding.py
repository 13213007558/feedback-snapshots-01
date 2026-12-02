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

# pylint: disable=missing-docstring,protected-access,too-few-public-methods

import pytest

from ibm_cloud_sdk_core import BaseService, EndpointRevokedError
from ibm_cloud_sdk_core.authenticators import Authenticator, NoAuthAuthenticator
from ibm_cloud_sdk_core.request_binding import origin_of

from .utils.in_memory import InMemoryEndpoint, patch_adapter


OLD_URL = 'http://blue.endpoint.local'
NEW_URL = 'http://green.endpoint.local'


class CodeAuthenticator(Authenticator):
    """Authenticator that only stamps a code name onto the request."""

    def __init__(self, code: str):
        self.code = code

    def authenticate(self, req: dict) -> None:
        req['headers']['X-Test-Identity'] = self.code

    def validate(self) -> None:
        return None

    def authentication_type(self) -> str:
        return f'code:{self.code}'


class BoundService(BaseService):
    def __init__(self, service_url, authenticator):
        BaseService.__init__(
            self,
            service_url=service_url,
            authenticator=authenticator,
            enable_request_binding=True,
        )

    def call(self, one_shot_url=None):
        request = self.prepare_request('GET', '/v1/resource', one_shot_url=one_shot_url)
        return self.send(request)


def build_endpoints(blue_handler, green_handler):
    blue = InMemoryEndpoint('blue', 'blue.endpoint.local', blue_handler)
    green = InMemoryEndpoint('green', 'green.endpoint.local', green_handler)
    return blue, green, {'blue.endpoint.local': blue, 'green.endpoint.local': green}


def test_legacy_client_keeps_existing_interface(monkeypatch):
    blue, green, endpoints = build_endpoints(lambda n, rec: None, lambda n, rec: None)
    patch_adapter(monkeypatch, endpoints)

    service = BaseService(service_url=OLD_URL, authenticator=NoAuthAuthenticator())
    assert service.get_configuration_diagnostics() == {
        'binding_enabled': False,
        'current_generation_id': None,
        'generations': [],
        'attempts': [],
    }

    with pytest.raises(ValueError, match='one_shot_url requires request binding'):
        service.prepare_request('GET', '/v1/resource', one_shot_url=OLD_URL)
    with pytest.raises(RuntimeError, match='Request binding is not enabled'):
        service.revoke_service_url(OLD_URL)

    request = service.prepare_request('GET', '/v1/resource')
    assert '_request_binding' not in request
    response = service.send(request)
    assert response.status_code == 200
    assert len(blue.attempts) == 1

    # A url switch simply retargets; there is no generation history to consult.
    service.set_service_url(NEW_URL)
    request = service.prepare_request('GET', '/v1/resource')
    service.send(request)
    assert len(green.attempts) == 1
    assert service.get_configuration_diagnostics()['generations'] == []


def test_old_request_replays_on_old_endpoint_across_switch(monkeypatch):
    # Blue fails once with a Retry-After so urllib3 physically retries.
    blue, green, endpoints = build_endpoints(
        blue_handler=lambda n, rec: (
            {'status': 503, 'reason': 'Unavailable', 'headers': {'Retry-After': '0'}}
            if n == 1
            else None
        ),
        green_handler=lambda n, rec: None,
    )
    patch_adapter(monkeypatch, endpoints)

    service = BoundService(OLD_URL, CodeAuthenticator('alpha'))
    initial = service.get_configuration_diagnostics()['generations'][0]
    assert initial['retry_enabled'] is False
    service.enable_retries(max_retries=2, retry_interval=1)

    # Old request prepared while the retry-enabled generation (blue/alpha) is current.
    old_request = service.prepare_request('GET', '/v1/resource')
    old_generation_id = old_request['_request_binding']['generation_id']
    assert old_request['_request_binding'] == {
        'generation_id': old_generation_id,
        'identity': 'code:alpha',
        'one_shot': False,
    }

    # First physical attempt lands on blue, then the blue/green switch happens
    # before the retry decision is made.
    def switch_on_retry(attempt_number, record):
        if attempt_number == 1:
            service.set_service_url(NEW_URL)
            service.set_authenticator(CodeAuthenticator('beta'))
        return (
            {'status': 503, 'reason': 'Unavailable', 'headers': {'Retry-After': '0'}}
            if attempt_number == 1
            else None
        )

    blue.handler = switch_on_retry
    response = service.send(old_request)

    # The old request's initial attempt and retry both stay on blue with alpha.
    assert response.status_code == 200
    assert [(attempt['endpoint'], attempt['identity']) for attempt in blue.attempts] == [
        ('blue', 'alpha'),
        ('blue', 'alpha'),
    ]
    assert green.attempts == []

    # A freshly prepared request belongs to the new generation and hits green/beta.
    new_response = service.call()
    assert new_response.status_code == 200
    assert [(attempt['endpoint'], attempt['identity']) for attempt in green.attempts] == [
        ('green', 'beta')
    ]

    diagnostics = service.get_configuration_diagnostics()
    generation_ids = [generation['generation_id'] for generation in diagnostics['generations']]
    assert generation_ids == [0, old_generation_id, old_generation_id + 1, old_generation_id + 2]
    gen0, retry_gen, url_gen, auth_gen = diagnostics['generations']
    assert (gen0['service_url'], gen0['authenticator'], gen0['max_retries']) == (
        OLD_URL,
        'code:alpha',
        0,
    )
    assert retry_gen['created_reason'] == 'enable_retries'
    assert retry_gen['max_retries'] == 2
    assert url_gen['created_reason'] == 'set_service_url'
    assert (url_gen['service_url'], url_gen['authenticator']) == (NEW_URL, 'code:alpha')
    assert auth_gen['created_reason'] == 'set_authenticator'
    assert (auth_gen['service_url'], auth_gen['authenticator']) == (NEW_URL, 'code:beta')
    # The history is retained rather than overwritten by the latest switch.
    assert all(not generation['revoked'] for generation in diagnostics['generations'])

    phases = [(attempt['phase'], attempt['generation_id'], attempt['blocked']) for attempt in diagnostics['attempts']]
    assert ('prepare', old_generation_id, False) in phases
    assert ('send', old_generation_id, False) in phases
    assert ('retry-decision', old_generation_id, False) in phases
    assert ('prepare', auth_gen['generation_id'], False) in phases
    assert ('send', auth_gen['generation_id'], False) in phases


def test_revoked_old_endpoint_blocks_retry_and_new_sends(monkeypatch):
    blue, green, endpoints = build_endpoints(
        blue_handler=lambda n, rec: {
            'status': 503,
            'reason': 'Unavailable',
            'headers': {'Retry-After': '0'},
        },
        green_handler=lambda n, rec: None,
    )
    patch_adapter(monkeypatch, endpoints)

    service = BoundService(OLD_URL, CodeAuthenticator('alpha'))
    service.enable_retries(max_retries=3, retry_interval=1)

    old_request = service.prepare_request('GET', '/v1/resource')
    old_generation_id = old_request['_request_binding']['generation_id']

    def revoke_on_retry(attempt_number, record):
        if attempt_number == 1:
            service.set_service_url(NEW_URL)
            service.set_authenticator(CodeAuthenticator('beta'))
            revoked_ids = service.revoke_service_url(OLD_URL)
            assert revoked_ids == [0, old_generation_id]
        return {'status': 503, 'reason': 'Unavailable', 'headers': {'Retry-After': '0'}}

    blue.handler = revoke_on_retry

    # Initial attempt reaches blue; the retry is stopped before a second send.
    with pytest.raises(EndpointRevokedError) as exc_info:
        service.send(old_request)
    assert exc_info.value.generation_id == old_generation_id
    assert exc_info.value.service_url == OLD_URL

    assert len(blue.attempts) == 1
    assert blue.attempts[0]['identity'] == 'alpha'
    assert green.attempts == []

    # Another send of the request still bound to the revoked generation is blocked up front.
    with pytest.raises(EndpointRevokedError):
        service.send(old_request)
    assert len(blue.attempts) == 1  # nothing else reached the endpoint

    # New generation requests continue normally against green.
    new_response = service.call()
    assert new_response.status_code == 200
    assert len(green.attempts) == 1
    assert green.attempts[0]['identity'] == 'beta'

    diagnostics = service.get_configuration_diagnostics()
    blue_generations = [
        generation
        for generation in diagnostics['generations']
        if origin_of(generation['service_url']) == origin_of(OLD_URL)
    ]
    assert blue_generations and all(generation['revoked'] for generation in blue_generations)
    blocked = [attempt for attempt in diagnostics['attempts'] if attempt['blocked']]
    assert {attempt['phase'] for attempt in blocked} == {'retry-decision', 'send'}
    phases = {attempt['phase'] for attempt in diagnostics['attempts']}
    assert 'revocation' in phases
    assert all(
        attempt['generation_id'] == old_generation_id
        for attempt in blocked
    )
    # Full ordered history is still available after later switches.
    assert len(diagnostics['generations']) == old_generation_id + 3
    assert [attempt['sequence'] for attempt in diagnostics['attempts']] == list(
        range(len(diagnostics['attempts']))
    )


def test_one_shot_target_is_checked_against_its_own_generation(monkeypatch):
    blue, green, endpoints = build_endpoints(
        blue_handler=lambda n, rec: None,
        green_handler=lambda n, rec: None,
    )
    patch_adapter(monkeypatch, endpoints)

    service = BoundService(OLD_URL, CodeAuthenticator('alpha'))

    # A one-shot target on the same origin is authorized even though the path differs.
    response = service.call(one_shot_url=f'{OLD_URL}/v1/one-shot')
    assert response.status_code == 200
    assert blue.attempts[0]['target'] == f'{OLD_URL}/v1/one-shot'

    # After switching to green, an old-generation request cannot aim at green.
    old_request = service.prepare_request('GET', '/v1/resource')
    service.set_service_url(NEW_URL)
    with pytest.raises(ValueError, match='not authorized for configuration generation'):
        service.send(
            {**old_request, 'url': f'{NEW_URL}/v1/resource'}
        )
    assert green.attempts == []

    # A fresh one-shot request must match the current (green) generation origin.
    with pytest.raises(ValueError, match='does not match the bound endpoint'):
        service.prepare_request('GET', '/v1/resource', one_shot_url=f'{OLD_URL}/v1/escape')

    ok_response = service.call(one_shot_url=f'{NEW_URL}/v1/one-shot')
    assert ok_response.status_code == 200
    assert green.attempts[0]['target'] == f'{NEW_URL}/v1/one-shot'


def test_revoke_generation_by_id_and_unknown_generation(monkeypatch):
    blue, green, endpoints = build_endpoints(
        blue_handler=lambda n, rec: None,
        green_handler=lambda n, rec: None,
    )
    patch_adapter(monkeypatch, endpoints)

    service = BoundService(OLD_URL, CodeAuthenticator('alpha'))
    first_generation_id = service.get_configuration_diagnostics()['current_generation_id']
    service.set_service_url(NEW_URL)

    assert service.revoke_generation(first_generation_id) is True
    # Revoking again is idempotent but still reports the generation as revoked.
    assert service.revoke_generation(first_generation_id) is True
    assert service.revoke_generation(999) is False

    old_request = service.prepare_request('GET', '/v1/resource')
    # Rebuild a request bound to the revoked first generation.
    old_request['_request_binding'] = {
        'generation_id': first_generation_id,
        'identity': 'code:alpha',
        'one_shot': False,
    }
    old_request['url'] = f'{OLD_URL}/v1/resource'
    with pytest.raises(EndpointRevokedError) as exc_info:
        service.send(old_request)
    assert exc_info.value.generation_id == first_generation_id
    assert blue.attempts == []  # blocked before any physical attempt


def test_origin_helper():
    assert origin_of('http://host.local:8080/path?x=1') == 'http://host.local:8080'
    assert origin_of('https://host.local/') == 'https://host.local'
    assert origin_of(None) is None
    assert origin_of('not-a-url') is None
