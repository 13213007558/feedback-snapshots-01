"""Wire format for terminal notifications.

Two generations of terminals share the same WebSocket endpoint but negotiate a
different subprotocol. Notifications are encoded differently so that a client
can detect a server that picked the wrong generation; this is exactly what the
first message after the handshake is checked against.

Both encodings are JSON objects; the older generation is a compact pair of
keys, the newer generation is a tagged envelope.
"""

from __future__ import annotations

import json
from typing import Any


V1 = "terminal.v1"
V2 = "terminal.v2"
SUPPORTED = (V1, V2)


class InvalidNotification(ValueError):
    """Raised when a notification doesn't match the negotiated generation."""


def encode_notification(version: str, sequence: int, text: str) -> str:
    """Encode the first or next notification for ``version``."""
    if version == V1:
        body: dict[str, Any] = {"seq": sequence, "msg": text}
    elif version == V2:
        body = {
            "type": "notification",
            "version": 2,
            "sequence": sequence,
            "payload": {"text": text},
        }
    else:
        raise InvalidNotification(f"unsupported notification version: {version}")
    return json.dumps(body, separators=(",", ":"), ensure_ascii=False)


def decode_notification(version: str, message: str | bytes) -> tuple[int, str]:
    """Decode a notification that must belong to ``version``."""
    if isinstance(message, bytes):
        message = message.decode("utf-8")
    try:
        body = json.loads(message)
    except ValueError as exc:
        raise InvalidNotification(f"notification isn't valid JSON: {exc}") from exc
    if not isinstance(body, dict):
        raise InvalidNotification("notification isn't a JSON object")

    if version == V1:
        if set(body) != {"seq", "msg"}:
            raise InvalidNotification(
                "notification doesn't match terminal.v1: "
                f"unexpected keys {sorted(body)}"
            )
        sequence, text = body["seq"], body["msg"]
    elif version == V2:
        if body.get("type") != "notification" or body.get("version") != 2:
            raise InvalidNotification(
                "notification doesn't match terminal.v2: "
                f"type={body.get('type')!r}, version={body.get('version')!r}"
            )
        if set(body) != {"type", "version", "sequence", "payload"}:
            raise InvalidNotification(
                "notification doesn't match terminal.v2: "
                f"unexpected keys {sorted(body)}"
            )
        payload = body["payload"]
        if not isinstance(payload, dict) or set(payload) != {"text"}:
            raise InvalidNotification("notification doesn't match terminal.v2 payload")
        sequence, text = body["sequence"], payload["text"]
    else:
        raise InvalidNotification(f"unsupported notification version: {version}")

    if not isinstance(sequence, int) or isinstance(sequence, bool):
        raise InvalidNotification("notification sequence isn't an integer")
    if not isinstance(text, str):
        raise InvalidNotification("notification text isn't a string")
    return sequence, text
