"""Shared helpers for the relying-party service tests."""

from webauthn.helpers import base64url_to_bytes


def challenge_from_options(options_json: dict) -> bytes:
    """Extract the raw challenge bytes from options returned by the service."""
    return base64url_to_bytes(options_json["challenge"])
