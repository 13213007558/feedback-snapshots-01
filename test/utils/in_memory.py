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

"""In-memory HTTP transport for request-binding tests.

No real sockets or ports are used: urllib3 connections are handed fake
socket-like objects whose ``makefile`` returns a scripted HTTP response.
This lets the real urllib3 Retry machinery (including Retry-After) run
while every physical attempt is recorded against a named endpoint.
"""

import io
import os
from typing import Callable, Dict, List, Optional
from urllib.parse import urlparse

import requests
from urllib3.connection import HTTPConnection
from urllib3.connectionpool import HTTPConnectionPool

from ibm_cloud_sdk_core.http_adapter import SSLHTTPAdapter


class InMemoryEndpoint:
    """A named endpoint that scripts responses and records every attempt."""

    def __init__(self, name: str, host: str, handler: Callable[[int, dict], Optional[dict]]):
        self.name = name
        self.host = host
        self.handler = handler
        self.attempts: List[dict] = []
        self._counter = 0

    def handle(self, request_text: bytes) -> bytes:
        self._counter += 1
        attempt_number = self._counter
        head = request_text.split(b'\r\n\r\n', 1)[0].decode('utf-8', errors='replace')
        request_line = head.split('\r\n', 1)[0]
        method, target = request_line.split(' ')[:2]
        headers = {}
        for line in head.split('\r\n')[1:]:
            if ':' in line:
                key, value = line.split(':', 1)
                headers[key.strip().lower()] = value.strip()
        record = {
            'endpoint': self.name,
            'host': self.host,
            'attempt': attempt_number,
            'method': method,
            'target': target,
            'identity': headers.get('x-test-identity'),
        }
        self.attempts.append(record)

        response = self.handler(attempt_number, record)
        if response is None:
            response = {'status': 200, 'body': {'ok': True, 'endpoint': self.name}}
        status = response.get('status', 200)
        reason = response.get('reason', 'OK')
        extra_headers = response.get('headers', {})
        body = response.get('body', '')
        if not isinstance(body, (str, bytes)):
            import json

            body = json.dumps(body)
        if isinstance(body, str):
            body = body.encode('utf-8')
        header_lines = [f'HTTP/1.1 {status} {reason}', 'Content-Length: ' + str(len(body))]
        for key, value in extra_headers.items():
            header_lines.append(f'{key}: {value}')
        return ('\r\n'.join(header_lines) + '\r\n\r\n').encode('utf-8') + body


class _FakeSocket:
    """Enough of the socket API for urllib3 to read a canned response."""

    def __init__(self, endpoint: InMemoryEndpoint):
        self._endpoint = endpoint
        self._sent = bytearray()
        self._response: Optional[bytes] = None
        # A real, immediately-readable fd satisfies urllib3's zero-timeout
        # backoff poll without opening any network socket or port.
        self._read_fd, self._write_fd = os.pipe()
        os.write(self._write_fd, b'1')

    def sendall(self, data):
        self._sent.extend(data)

    def send(self, data):
        self._sent.extend(data)
        return len(data)

    def makefile(self, mode='r', buffering=None, *args, **kwargs):
        if self._response is None:
            self._response = self._endpoint.handle(bytes(self._sent))
        return io.BytesIO(self._response)

    def fileno(self):
        return self._read_fd

    def settimeout(self, timeout):
        pass

    def gettimeout(self):
        return 0

    def close(self):
        for descriptor in (self._read_fd, self._write_fd):
            try:
                os.close(descriptor)
            except OSError:
                pass


class InMemoryHTTPConnection(HTTPConnection):
    """HTTPConnection whose connect() installs a fake in-memory socket."""

    endpoint: Optional[InMemoryEndpoint] = None

    def connect(self) -> None:
        self.sock = _FakeSocket(self.endpoint)

    def request(self, *args, **kwargs):
        # Never reuse a prior fake socket: every physical attempt (including
        # urllib3 retries) must produce its own scripted response/record.
        self.sock = None
        super().request(*args, **kwargs)


def make_pool_factory(endpoint: InMemoryEndpoint):
    class InMemoryPool(HTTPConnectionPool):
        ConnectionCls = type(
            'BoundInMemoryHTTPConnection',
            (InMemoryHTTPConnection,),
            {'endpoint': endpoint},
        )

    return InMemoryPool


class InMemoryAdapter(SSLHTTPAdapter):
    """HTTP adapter routing hosts to registered in-memory endpoints."""

    def __init__(self, endpoints: Dict[str, InMemoryEndpoint], *args, **kwargs):
        self._endpoints = endpoints
        super().__init__(*args, **kwargs)

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        host = urlparse(request.url).hostname
        endpoint = self._endpoints[host]
        return make_pool_factory(endpoint)(host, urlparse(request.url).port or 80)

    def get_connection(self, url, proxies=None):
        host = urlparse(url).hostname
        endpoint = self._endpoints[host]
        return make_pool_factory(endpoint)(host, urlparse(url).port or 80)

    def cert_verify(self, conn, url, verify, cert):
        # No real TLS happens against the in-memory connection.
        return None

    def send(self, request, *args, **kwargs):
        return requests.adapters.HTTPAdapter.send(self, request, *args, **kwargs)


def patch_adapter(monkeypatch, endpoints: Dict[str, InMemoryEndpoint]) -> None:
    """Force every adapter the service builds to use the in-memory transport."""

    def factory(*args, **kwargs):
        kwargs.pop('_disable_ssl_verification', None)
        return InMemoryAdapter(endpoints, *args, **kwargs)

    monkeypatch.setattr('ibm_cloud_sdk_core.base_service.SSLHTTPAdapter', factory)
