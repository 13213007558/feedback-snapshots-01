"""Topology naming, lab connection parameters and broker channel census."""
from __future__ import annotations

import base64
import json
import os
import urllib.request
from typing import Any, Optional

import pika

TASK_ROUTING_KEY = 'task'
BASELINE_ROUTING_KEY = 'baseline'


def sanitize_experiment(experiment: str) -> str:
    out = ''.join(ch if (ch.isalnum() or ch in '.-_') else '-' for ch in experiment)
    return out.strip('-.') or 't21'


def names(experiment: str, phase: str = 'tasks') -> dict[str, str]:
    exp = sanitize_experiment(experiment)
    prefix = f'fb-t21.{exp}'
    if phase == 'baseline':
        return {'prefix': prefix, 'exchange': f'{prefix}.baseline.direct',
                'queue': f'{prefix}.baseline', 'routing_key': BASELINE_ROUTING_KEY}
    return {'prefix': prefix, 'exchange': f'{prefix}.tasks.direct',
            'queue': f'{prefix}.tasks', 'routing_key': TASK_ROUTING_KEY}


def broker_endpoint(role: str) -> tuple[str, int, str, str]:
    upper = role.upper()
    host = os.environ.get(f'LAB_{upper}_HOST')
    if not host:
        raise RuntimeError(
            f'LAB_{upper}_HOST is not set; run the drill through .feedback/lab.py '
            'with the rabbitmq cutover profile or use --transport sim')
    port = int(os.environ.get(f'LAB_{upper}_PORT', '5672'))
    user = os.environ.get('LAB_USER', 'lab')
    password = os.environ.get('LAB_PASSWORD', 'lab')
    return host, port, user, password


def connection_parameters(role: str) -> pika.ConnectionParameters:
    host, port, user, password = broker_endpoint(role)
    return pika.ConnectionParameters(
        host=host, port=port,
        credentials=pika.PlainCredentials(user, password),
        connection_attempts=4, retry_delay=0.5, socket_timeout=10,
        heartbeat=30, blocked_connection_timeout=10)


def management_base(role: str) -> str:
    host, _port, _user, _password = broker_endpoint(role)
    return f'http://{host}:15672'


def _http_json(url: str, user: str, password: str, timeout: float = 2.0) -> Any:
    token = base64.b64encode(f'{user}:{password}'.encode()).decode()
    request = urllib.request.Request(
        url, headers={'Authorization': f'Basic {token}', 'Accept': 'application/json'})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode('utf-8'))


def channel_census(role: str) -> dict[str, Any]:
    """Return broker-side channel observations via the management API.

    A channel is idle here when it has no unacknowledged deliveries. The
    management plugin ships with rabbitmq:4-management-alpine used by the lab.
    """
    try:
        host, _port, user, password = broker_endpoint(role)
        channels = _http_json(f'{management_base(role)}/api/channels', user, password)
        rows = []
        for channel in channels:
            unacked = int(channel.get('messages_unacknowledged') or 0)
            rows.append({
                'name': channel.get('name'),
                'connection': (channel.get('connection_details') or {}).get('name'),
                'number': channel.get('number'),
                'state': channel.get('state'),
                'unacknowledged': unacked,
                'idle': unacked == 0 and channel.get('state') == 'running',
            })
        return {'available': True, 'host': host, 'channels': rows,
                'idle_channels': sum(1 for row in rows if row['idle']),
                'open_channels': len(rows)}
    except Exception as exc:  # census is corroborating evidence, never fatal
        return {'available': False, 'error': f'{type(exc).__name__}: {exc}',
                'channels': [], 'idle_channels': None, 'open_channels': None}


def queue_stats(role: str, queue: str) -> dict[str, Any]:
    try:
        _host, _port, user, password = broker_endpoint(role)
        import urllib.parse
        encoded = urllib.parse.quote(queue, safe='')
        row = _http_json(f'{management_base(role)}/api/queues/%2F/{encoded}', user, password)
        return {'available': True,
                'messages_ready': int(row.get('messages_ready') or 0),
                'messages_unacknowledged': int(row.get('messages_unacknowledged') or 0),
                'messages': int(row.get('messages') or 0)}
    except Exception as exc:
        return {'available': False, 'error': f'{type(exc).__name__}: {exc}'}
