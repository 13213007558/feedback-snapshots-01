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

"""Optional request binding for blue/green style service-url switches.

When request binding is enabled, every prepared request is pinned to the
configuration generation that was current at preparation time.  The target
service url, the authenticator allowed to sign the request, and the retry
policy that governs its physical retries therefore all come from the same
generation, even if ``set_service_url`` (or the authenticator/retry setters)
advances the client to a newer generation while the request is queued.

A generation can be revoked, which blocks every further transmission attempt
of the requests still bound to it while leaving already-in-flight behavior
intact.  Diagnostics retain the full history of generations and per-attempt
decisions rather than only the most recently read values.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


class EndpointRevokedError(Exception):
    """Raised when a request bound to a revoked generation is about to be sent.

    Attributes:
        generation_id: The id of the revoked configuration generation.
        service_url: The endpoint url of the revoked generation.
    """

    def __init__(self, generation_id: int, service_url: Optional[str]) -> None:
        self.generation_id = generation_id
        self.service_url = service_url
        super().__init__(
            f'Service endpoint generation {generation_id} ({service_url}) has been revoked; '
            'the request was stopped before it was sent.'
        )


def origin_of(url: Optional[str]) -> Optional[str]:
    """Return the scheme/host/port origin of a url, or None when absent."""
    if not url:
        return None
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return None
    port = f':{parsed.port}' if parsed.port else ''
    return f'{parsed.scheme}://{parsed.hostname}{port}'


@dataclass
class ServiceGeneration:
    """An immutable snapshot of the client configuration for one generation.

    Attributes:
        generation_id: Monotonically increasing generation number.
        service_url: The endpoint url captured for this generation.
        authenticator: The authenticator allowed to sign bound requests.
        retry_config: The urllib3 Retry policy governing bound requests, if any.
        revoked: Whether further sends bound to this generation are forbidden.
        created_reason: Why this generation was created.
    """

    generation_id: int
    service_url: Optional[str]
    authenticator: Any
    retry_config: Optional[Retry]
    revoked: bool = False
    created_reason: str = 'initial'

    def snapshot(self) -> Dict[str, Any]:
        """Return a plain-dict diagnostic view that survives later mutation."""
        return {
            'generation_id': self.generation_id,
            'service_url': self.service_url,
            'origin': origin_of(self.service_url),
            'authenticator': _authenticator_label(self.authenticator),
            'retry_enabled': self.retry_config is not None,
            'max_retries': self.retry_config.total if self.retry_config is not None else 0,
            'revoked': self.revoked,
            'created_reason': self.created_reason,
        }


def _authenticator_label(authenticator: Any) -> str:
    method = getattr(authenticator, 'authentication_type', None)
    if callable(method):
        try:
            return str(method())
        except Exception:  # pragma: no cover; defensive only
            pass
    return authenticator.__class__.__name__


class GenerationRetry(Retry):
    """A Retry policy that re-checks the bound generation before each retry.

    urllib3 performs all physical retries inside a single ``urlopen`` call, so
    the BaseService send gate is not revisited between attempts.  Overriding
    ``increment`` keeps the retry decision inside the same generation's
    configuration and blocks further attempts once that generation is revoked.
    """

    def __init__(
        self,
        *args,
        binding: Optional['RequestBinding'] = None,
        generation_id: Optional[int] = None,
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        self.binding = binding
        self.generation_id = generation_id

    def new(self, **kwargs) -> 'GenerationRetry':
        # The base implementation rebuilds via type(self)(**base_params), which
        # cannot carry our extra constructor kwargs, so re-attach the binding
        # after the copy instead of relying on __init__ forwarding.
        retry = super().new(**kwargs)
        retry.binding = self.binding
        retry.generation_id = self.generation_id
        return retry

    def sleep(self, response=None) -> None:
        # Retry pacing is transport timing, not configuration; do not block on
        # Retry-After/backoff while retaining the same retry decisions.
        return None

    def increment(self, method=None, url=None, response=None, error=None, _pool=None, _stacktrace=None):
        if self.binding is not None and self.generation_id is not None:
            self.binding.record_attempt(
                generation_id=self.generation_id,
                url=url,
                phase='retry-decision',
                identity=None,
                blocked=False,
                detail=f'method={method}, status={getattr(response, "status", None) if response else None}',
            )
            generation = self.binding.generation(self.generation_id)
            if generation is not None and generation.revoked:
                self.binding.record_attempt(
                    generation_id=self.generation_id,
                    url=url,
                    phase='retry-decision',
                    identity=None,
                    blocked=True,
                    detail='generation revoked before a further physical attempt',
                )
                # Raising directly (instead of calling super().increment) keeps
                # this from being reported as an exhausted-retry MaxRetryError.
                raise EndpointRevokedError(generation.generation_id, generation.service_url)
        return super().increment(
            method=method, url=url, response=response, error=error, _pool=_pool, _stacktrace=_stacktrace
        )


class GenerationSession(requests.Session):
    """A requests Session that selects adapters by configuration generation.

    Mounting adapters on url prefixes cannot distinguish two generations that
    share (or revisit) an endpoint url, so generation adapters are kept here
    keyed by generation id and resolved per request via request metadata.
    Requests without binding metadata fall back to standard prefix mounting.
    The per-request marker is set by BaseService.send immediately before the
    request and removed again in a finally block, so concurrent requests do not
    observe each other's generation selection.
    """

    def __init__(self) -> None:
        super().__init__()
        self._generation_adapters: Dict[int, HTTPAdapter] = {}
        self._current_request_binding = None

    def register_generation_adapter(self, generation_id: int, adapter: HTTPAdapter) -> None:
        self._generation_adapters[generation_id] = adapter

    def get_adapter(self, url: str):
        binding = getattr(self, '_current_request_binding', None)
        if binding is not None:
            adapter = self._generation_adapters.get(binding['generation_id'])
            if adapter is not None:
                return adapter
        return super().get_adapter(url)

    def close(self) -> None:
        for adapter in self._generation_adapters.values():
            adapter.close()
        super().close()


@dataclass
class RequestBinding:
    """Holds the generation history, revocation state, and send diagnostics."""

    generations: List[ServiceGeneration] = field(default_factory=list)
    attempts: List[Dict[str, Any]] = field(default_factory=list)
    _next_id: int = 0

    def current_generation_id(self) -> Optional[int]:
        return self.generations[-1].generation_id if self.generations else None

    def current(self) -> Optional[ServiceGeneration]:
        return self.generations[-1] if self.generations else None

    def generation(self, generation_id: int) -> Optional[ServiceGeneration]:
        for generation in self.generations:
            if generation.generation_id == generation_id:
                return generation
        return None

    def add_generation(
        self,
        service_url: Optional[str],
        authenticator: Any,
        retry_config: Optional[Retry],
        reason: str,
    ) -> ServiceGeneration:
        generation_id = self._next_id
        self._next_id += 1
        generation = ServiceGeneration(
            generation_id=generation_id,
            service_url=service_url,
            authenticator=authenticator,
            retry_config=retry_config,
            created_reason=reason,
        )
        self.generations.append(generation)
        return generation

    def revoke_generation(self, generation_id: int) -> bool:
        """Mark a generation revoked; return False if no such generation exists."""
        generation = self.generation(generation_id)
        if generation is None:
            return False
        if not generation.revoked:
            generation.revoked = True
            self.record_attempt(
                generation_id=generation_id,
                url=generation.service_url,
                phase='revocation',
                identity=None,
                blocked=False,
                detail='generation revoked',
            )
        return True

    def revoke_service_url(self, service_url: Optional[str]) -> List[int]:
        """Revoke every non-revoked generation whose endpoint matches the url."""
        target_origin = origin_of(service_url)
        revoked_ids = []
        for generation in self.generations:
            if not generation.revoked and origin_of(generation.service_url) == target_origin:
                if self.revoke_generation(generation.generation_id):
                    revoked_ids.append(generation.generation_id)
        return revoked_ids

    def record_attempt(
        self,
        *,
        generation_id: Optional[int],
        url: Optional[str],
        phase: str,
        identity: Optional[str],
        blocked: bool,
        detail: str = '',
    ) -> None:
        self.attempts.append(
            {
                'sequence': len(self.attempts),
                'generation_id': generation_id,
                'url': url,
                'origin': origin_of(url),
                'phase': phase,
                'identity': identity,
                'blocked': blocked,
                'detail': detail,
            }
        )

    def diagnostics(self) -> Dict[str, Any]:
        """Return the complete configuration history and per-attempt log."""
        return {
            'binding_enabled': True,
            'current_generation_id': self.current_generation_id(),
            'generations': [generation.snapshot() for generation in self.generations],
            'attempts': list(self.attempts),
        }
