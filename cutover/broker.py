"""RabbitMQ connection and Management HTTP API helpers for the T09 lab run."""
from __future__ import annotations

import base64
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import pika

from .model import QUEUE_NAME


def env_or(name: str, default: str) -> str:
    return os.environ.get(name) or default


def broker_endpoints() -> dict[str, dict[str, Any]]:
    """Resolve the two real broker endpoints from the lab environment."""
    user = os.environ.get('LAB_USER', 'lab')
    password = os.environ.get('LAB_PASSWORD', 'lab')
    mgmt_port = int(os.environ.get('CUTOVER_MGMT_PORT', '15672'))
    endpoints: dict[str, dict[str, Any]] = {}
    for side in ('old', 'new'):
        host = os.environ.get(f'LAB_{side.upper()}_HOST') or os.environ.get(
            f'CUTOVER_{side.upper()}_HOST', '127.0.0.1')
        port = int(os.environ.get(f'LAB_{side.upper()}_PORT') or os.environ.get(
            f'CUTOVER_{side.upper()}_PORT', '5672'))
        endpoints[side] = {'host': host, 'port': port, 'mgmt_port': mgmt_port,
                           'user': user, 'password': password}
    return endpoints


def connect_blocking(endpoint: dict[str, Any], name: str,
                     heartbeat: int = 30, retries: int = 60,
                     retry_delay: float = 0.5) -> pika.BlockingConnection:
    """Connect to a broker, retrying while the fresh container finishes starting."""
    parameters = pika.ConnectionParameters(
        host=endpoint['host'], port=endpoint['port'],
        credentials=pika.PlainCredentials(endpoint['user'], endpoint['password']),
        heartbeat=heartbeat, blocked_connection_timeout=10,
        connection_attempts=1, retry_delay=0)
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            connection = pika.BlockingConnection(parameters)
            connection._cutover_name = name  # type: ignore[attr-defined]
            return connection
        except (pika.exceptions.AMQPConnectionError, OSError, socket.error) as exc:
            last_error = exc
            time.sleep(retry_delay)
    raise RuntimeError(f'cannot connect to {name} {endpoint["host"]}:{endpoint["port"]}: {last_error}')


def declare_queue(channel: pika.adapters.blocking_connection.BlockingChannel) -> None:
    """Declare the same durable queue name on each independent broker."""
    channel.queue_declare(queue=QUEUE_NAME, durable=True, exclusive=False,
                          auto_delete=False)


class ManagementClient:
    """Minimal RabbitMQ Management HTTP API client (stdlib only)."""

    def __init__(self, endpoint: dict[str, Any], timeout: float = 2.0):
        self.base = f'http://{endpoint["host"]}:{endpoint["mgmt_port"]}'
        token = base64.b64encode(
            f'{endpoint["user"]}:{endpoint["password"]}'.encode()).decode()
        self._headers = {'Authorization': f'Basic {token}'}
        self.timeout = timeout

    def get_json(self, path: str) -> Any:
        request = urllib.request.Request(self.base + path, headers=self._headers)
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            return json.loads(response.read().decode('utf-8'))

    def wait_ready(self, attempts: int = 60, delay: float = 0.5) -> dict[str, Any]:
        last_error: Exception | None = None
        for _ in range(attempts):
            try:
                overview = self.get_json('/api/overview')
                if overview.get('rabbitmq_version'):
                    return overview
            except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError,
                    urllib.error.HTTPError) as exc:
                last_error = exc
                time.sleep(delay)
        raise RuntimeError(f'management API not ready at {self.base}: {last_error}')

    def queue_snapshot(self, queue: str = QUEUE_NAME) -> dict[str, Any] | None:
        path = '/api/queues/' + urllib.parse.quote('/', safe='') + '/' + urllib.parse.quote(queue)
        try:
            return self.get_json(path)
        except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError,
                urllib.error.HTTPError):
            return None

    def consumers(self) -> list[dict[str, Any]] | None:
        try:
            return self.get_json('/api/consumers')
        except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError,
                urllib.error.HTTPError):
            return None

    def channels(self) -> list[dict[str, Any]] | None:
        try:
            return self.get_json('/api/channels')
        except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError,
                urllib.error.HTTPError):
            return None


def queue_metric_sample(snapshot: dict[str, Any] | None) -> dict[str, Any]:
    """Extract the counters the rate/unacked analysis needs from a queue JSON."""
    if not snapshot:
        return {'ready': None, 'unacked': None, 'consumers': None,
                'pub': None, 'deliver': None, 'ack': None}
    stats = snapshot.get('message_stats') or {}
    return {
        'ready': int(snapshot.get('messages_ready') or 0),
        'unacked': int(snapshot.get('messages_unacknowledged') or 0),
        'consumers': int(snapshot.get('consumers', snapshot.get('consumer_count')) or 0),
        'pub': int(stats.get('publish') or 0),
        'deliver': int(stats.get('deliver') or 0),
        'ack': int(stats.get('ack') or 0),
    }


class ConfirmedPublisher:
    """One blocking connection + confirm channel per broker side."""

    def __init__(self, endpoint: dict[str, Any], side: str, recorder: Any | None = None):
        self.endpoint = endpoint
        self.side = side
        self.recorder = recorder
        self.connection: pika.BlockingConnection | None = None
        self.channel: pika.adapters.blocking_connection.BlockingChannel | None = None
        self.connect()

    def connect(self) -> None:
        self.close()
        self.connection = connect_blocking(self.endpoint, f'pressure-{self.side}')
        self.channel = self.connection.channel()
        declare_queue(self.channel)
        self.channel.confirm_delivery()

    def close(self) -> None:
        with _suppress():
            if self.channel is not None and self.channel.is_open:
                self.channel.close()
        with _suppress():
            if self.connection is not None and self.connection.is_open:
                self.connection.close()
        self.channel = None
        self.connection = None

    def publish_confirmed(self, body: bytes, message_id: str, headers: dict[str, str]) -> None:
        """Publish one persistent message.

        The channel was put in publisher-confirm mode via ``confirm_delivery``;
        in this pika version the BlockingChannel proxy blocks inside
        ``basic_publish`` until the broker Ack for that message arrives and
        raises ``NackError``/``UnroutableError`` otherwise.
        """
        assert self.channel is not None
        properties = pika.BasicProperties(
            content_type='application/json',
            delivery_mode=2,
            message_id=message_id,
            headers=headers)
        self.channel.basic_publish(exchange='', routing_key=QUEUE_NAME,
                                   body=body, properties=properties)

    def publish_with_retry(self, body: bytes, message_id: str,
                           headers: dict[str, str], attempts: int = 3) -> tuple[bool, str | None]:
        last_error: str | None = None
        for attempt in range(1, attempts + 1):
            try:
                self.publish_confirmed(body, message_id, headers)
                return True, None
            except Exception as exc:  # pika errors and transport errors both retry
                last_error = f'{type(exc).__name__}: {exc}'[:300]
                if self.recorder is not None:
                    self.recorder.write('pressure-publish-error', side=self.side,
                                        attempt=attempt, error=last_error,
                                        message_id=message_id)
                if attempt < attempts:
                    time.sleep(0.2 * attempt)
                    with _suppress():
                        self.connect()
        return False, last_error


class _suppress:
    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return True
