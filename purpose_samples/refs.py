"""
Tiny internal ``$ref`` / JSON-Pointer helpers used by the gate and the audit.

The specification only uses internal references (``#/components/...``), so a
small explicit resolver is enough and keeps the persisted-document audit
independent of any particular JSON-Schema resolver configuration.
"""
from __future__ import annotations

from typing import Any, Iterator, List, Tuple


def escape_token(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def unescape_token(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def build_pointer(parts: List[Any]) -> str:
    return "#/" + "/".join(escape_token(str(part)) for part in parts)


def parse_pointer(pointer: str) -> List[str]:
    if pointer.startswith("#"):
        pointer = pointer[1:]
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise ValueError(f"unsupported non-pointer ref: {pointer!r}")
    return [unescape_token(part) for part in pointer.split("/")[1:]]


def resolve_pointer(root: Any, pointer: str) -> Any:
    current = root
    for token in parse_pointer(pointer):
        if isinstance(current, dict):
            if token not in current:
                raise KeyError(f"pointer {pointer!r} missing token {token!r}")
            current = current[token]
        elif isinstance(current, list):
            index = int(token)
            current = current[index]
        else:
            raise KeyError(f"cannot descend into {type(current).__name__} at {token!r}")
    return current


def resolve_ref(root: Any, ref: str) -> Any:
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise ValueError(f"only internal #/ refs are supported, got {ref!r}")
    return resolve_pointer(root, ref)


def iter_refs(node: Any, path: Tuple[Any, ...] = ()) -> Iterator[Tuple[str, str, Tuple[Any, ...]]]:
    """Yield ``(ref_string, pointer_of_ref_object, path)`` for every $ref."""
    if isinstance(node, dict):
        if isinstance(node.get("$ref"), str):
            yield node["$ref"], build_pointer(list(path) + ["$ref"]), path
        for key, value in node.items():
            yield from iter_refs(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from iter_refs(value, path + (index,))


def iter_string_hits(node: Any, needle: str, path: Tuple[Any, ...] = ()) -> Iterator[Tuple[str, Tuple[Any, ...]]]:
    """Recursively yield paths whose string values contain ``needle``."""
    if isinstance(node, str):
        if needle in node:
            yield node, path
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from iter_string_hits(value, needle, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from iter_string_hits(value, needle, path + (index,))


def iter_key_hits(
    node: Any, wanted_keys: Tuple[str, ...], path: Tuple[Any, ...] = ()
) -> Iterator[Tuple[str, Tuple[Any, ...]]]:
    """Recursively yield ``(key, path)`` for dict keys in ``wanted_keys``."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in wanted_keys:
                yield key, path + (key,)
            yield from iter_key_hits(value, wanted_keys, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from iter_key_hits(value, wanted_keys, path + (index,))
