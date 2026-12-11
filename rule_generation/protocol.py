"""Wire protocol shared by the production and console WebSocket entries.

The service exposes two Falcon ASGI WebSocket routes:

* ``/ws/producer`` (role ``producer``) streams the canonical production state
  using the stable ``standard-v2`` convention.
* ``/ws/console`` (role ``console``) serves operators. A connection pins the
  rule generation that was current at its handshake, so a console session
  established under the withdrawn ``trial-v1`` rule keeps speaking the trial
  convention until it finishes under that same rule.

Every server frame carries a per-connection ``seq`` assigned in send order.
The sequence is contiguous for every frame actually written to the socket,
which lets the terminal trace and the clients cross-check continuity.
"""

from __future__ import annotations

import json
from typing import Any

PROTOCOL_TRIAL = 'trial-v1'
PROTOCOL_STANDARD = 'standard-v2'

ROLE_PRODUCER = 'producer'
ROLE_CONSOLE = 'console'

ENDPOINT_PRODUCER = '/ws/producer'
ENDPOINT_CONSOLE = '/ws/console'

FRAME_HELLO = 'hello'
FRAME_STATE = 'state'
FRAME_TRIAL_STATE = 'trial.state'
FRAME_TRIAL_RETIRED = 'trial.retired'
FRAME_PONG = 'pong'
FRAME_TRIAL_PONG = 'trial.pong'

TRIAL_RULE_ID = 'trial-v1'
STANDARD_RULE_ID = 'standard-v2'

TRIAL_ID = 'trial-2026-12'


class ProtocolError(ValueError):
    """Raised when a WebSocket frame does not match its pinned convention."""


def dumps_frame(frame: dict[str, Any]) -> str:
    """Serialize a frame dict to a compact UTF-8 JSON text payload."""
    return json.dumps(frame, ensure_ascii=False, separators=(',', ':'))


def loads_frame(text: str) -> dict[str, Any]:
    """Parse a JSON text frame and validate its outer shape."""
    try:
        event = json.loads(text)
    except (json.JSONDecodeError, TypeError) as ex:
        raise ProtocolError('frame is not valid JSON') from ex
    if not isinstance(event, dict):
        raise ProtocolError('frame must be a JSON object')
    return event


def utf8_size(text: str) -> int:
    """Return the on-the-wire UTF-8 byte length of a text frame."""
    return len(text.encode('utf-8'))


def trial_phase(tick: int) -> str:
    """Map a canonical tick to the legacy trial rule's phase vocabulary."""
    return 'warmup' if tick % 25 < 5 else 'running'
