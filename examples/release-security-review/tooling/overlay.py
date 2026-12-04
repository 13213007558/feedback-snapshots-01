"""Minimal OpenAPI Overlay (1.0.0) applier.

Supports the subset used by the release review examples: dotted JSONPath
targets such as ``$.paths./accounts.get.security`` with ``update`` and
``remove`` actions. Every applied action records the JSON Pointer of the
target so the release review can cite where a claim came from.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import yaml


class OverlayError(ValueError):
    """Raised when an overlay document or action cannot be applied."""


@dataclass(frozen=True)
class ActionTrace:
    """One applied overlay action and the location it touched."""

    action: str
    target: str
    pointer: str


def load_document(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        document = yaml.safe_load(handle)
    if not isinstance(document, dict):
        msg = f"{path}: top-level document must be a mapping"
        raise OverlayError(msg)
    return document


def _pointer_for_target(target: str) -> str:
    if not target.startswith("$."):
        msg = f"unsupported JSONPath target (use '$.' prefix): {target}"
        raise OverlayError(msg)
    segments = target[2:].split(".")
    if any(segment == "" for segment in segments):
        msg = f"empty path segment in target: {target}"
        raise OverlayError(msg)
    escaped = [
        segment.replace("~", "~0").replace("/", "~1")
        for segment in segments
    ]
    return "/" + "/".join(escaped)


def _resolve_parent(document: dict[str, Any], segments: list[str]) -> Any:
    node: Any = document
    for segment in segments:
        if not isinstance(node, dict):
            msg = f"cannot descend into {segment!r}: parent is not a mapping"
            raise OverlayError(msg)
        if segment not in node:
            node[segment] = {}
        node = node[segment]
    return node


def apply_overlay(
    document: dict[str, Any],
    overlay_document: dict[str, Any],
) -> list[ActionTrace]:
    """Apply overlay actions in order, returning traces of applied actions."""
    if overlay_document.get("overlay") != "1.0.0":
        msg = "overlay document must declare 'overlay: 1.0.0'"
        raise OverlayError(msg)
    actions = overlay_document.get("actions")
    if not isinstance(actions, list) or not actions:
        msg = "overlay document must contain a non-empty 'actions' list"
        raise OverlayError(msg)

    traces: list[ActionTrace] = []
    for index, action in enumerate(actions):
        if not isinstance(action, dict):
            msg = f"action #{index}: must be a mapping"
            raise OverlayError(msg)
        target = action.get("target")
        if not isinstance(target, str):
            msg = f"action #{index}: missing string 'target'"
            raise OverlayError(msg)
        pointer = _pointer_for_target(target)
        segments = target[2:].split(".")
        parent_segments, key = segments[:-1], segments[-1]

        if "update" in action:
            parent = _resolve_parent(document, parent_segments)
            if not isinstance(parent, dict):
                msg = f"action #{index}: target parent is not a mapping"
                raise OverlayError(msg)
            parent[key] = action["update"]
            traces.append(ActionTrace("update", target, pointer))
        elif action.get("remove") is True:
            parent = _resolve_parent(document, parent_segments)
            if not isinstance(parent, dict) or key not in parent:
                msg = (
                    f"action #{index}: remove target does not "
                    f"exist: {target}"
                )
                raise OverlayError(msg)
            del parent[key]
            traces.append(ActionTrace("remove", target, pointer))
        else:
            msg = f"action #{index}: action needs 'update' or 'remove: true'"
            raise OverlayError(msg)
    return traces
