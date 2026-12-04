"""Contract loading and reviewable schema-path resolution.

This module only reads the public OpenAPI contract.  It turns the structured
path tuples carried by jsonschema errors into JSON Pointers that a reviewer
can open in ``contract.yaml`` and resolves which media type / composition
branch the validator actually used.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from typing import Mapping
from typing import Optional

import yaml
from jsonschema_path import SchemaPath

CONTRACT_PATH = Path(__file__).with_name("contract.yaml")

_COMPOSITION_KEYWORDS = ("oneOf", "anyOf", "allOf")


def load_contract_dict(path: Path | str = CONTRACT_PATH) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid OpenAPI contract at {path}")
    return data


def load_schema_path(path: Path | str = CONTRACT_PATH) -> SchemaPath:
    spec = load_contract_dict(path)
    return SchemaPath.from_dict(spec)


def escape_json_pointer_token(token: Any) -> str:
    return str(token).replace("~", "~0").replace("/", "~1")


def json_pointer_from_parts(parts: Any) -> str:
    parts = list(parts or ())
    if not parts:
        return ""
    return "/" + "/".join(escape_json_pointer_token(part) for part in parts)


def normalize_json_pointer(pointer: Optional[str]) -> str:
    """Normalize a ``$ref`` fragment or pointer to a pure JSON Pointer."""
    if not pointer:
        return ""
    if pointer.startswith("#"):
        return pointer[1:]
    return pointer


def _pointer_tokens(pointer: str) -> list[str]:
    if not pointer:
        return []
    if not pointer.startswith("/"):
        raise ValueError(f"Not a JSON Pointer: {pointer!r}")
    tokens: list[str] = []
    for raw in pointer[1:].split("/"):
        tokens.append(raw.replace("~1", "/").replace("~0", "~"))
    return tokens


class ContractIndex:
    """Read-only view over the loaded OpenAPI document."""

    def __init__(self, spec: Mapping[str, Any]):
        self.spec = dict(spec)

    @classmethod
    def from_file(cls, path: Path | str = CONTRACT_PATH) -> "ContractIndex":
        return cls(load_contract_dict(path))

    # -- operation lookup -------------------------------------------------

    def operation(
        self, method: str, path: str
    ) -> Optional[Mapping[str, Any]]:
        paths = self.spec.get("paths", {})
        path_item = paths.get(path)
        if path_item is None:
            # Fall back to templated paths (e.g. /tickets/{id}) by matching
            # the static prefix structure used by this delivery's contract.
            for pattern, item in paths.items():
                if self._path_matches(pattern, path):
                    path_item = item
                    break
        if not isinstance(path_item, Mapping):
            return None
        operation = path_item.get((method or "get").lower())
        return operation if isinstance(operation, Mapping) else None

    @staticmethod
    def _path_matches(pattern: str, actual: str) -> bool:
        pattern_parts = [part for part in pattern.split("/") if part]
        actual_parts = [part for part in actual.split("/") if part]
        if len(pattern_parts) != len(actual_parts):
            return False
        for pattern_part, actual_part in zip(pattern_parts, actual_parts):
            if pattern_part.startswith("{") and pattern_part.endswith("}"):
                if not actual_part:
                    return False
            elif pattern_part != actual_part:
                return False
        return True

    # -- media type selection ---------------------------------------------

    @staticmethod
    def _match_content_key(
        content: Mapping[str, Any], mimetype: Optional[str]
    ) -> Optional[str]:
        keys = list(content.keys())
        if not mimetype:
            return keys[0] if keys else None
        if mimetype in content:
            return mimetype
        base = mimetype.split(";", 1)[0].strip().lower()
        for key in keys:
            if key.split(";", 1)[0].strip().lower() == base:
                return key
        # Tolerate structured suffixes such as application/vnd.api+json.
        for key in keys:
            key_base = key.split(";", 1)[0].strip().lower()
            if key_base == base or base.endswith("+" + key_base.split("+")[-1]):
                return key
        return None

    def request_media_type(self, method: str, path: str, mimetype: Optional[str]) -> str:
        operation = self.operation(method, path)
        if operation is not None:
            request_body = operation.get("requestBody")
            if isinstance(request_body, Mapping):
                content = request_body.get("content")
                if isinstance(content, Mapping):
                    key = self._match_content_key(content, mimetype)
                    if key is not None:
                        return key
        return mimetype or "application/octet-stream"

    def response_media_type(
        self,
        method: str,
        path: str,
        status_code: Optional[int],
        mimetype: Optional[str],
    ) -> str:
        operation = self.operation(method, path)
        if operation is not None:
            responses = operation.get("responses", {})
            response = None
            if status_code is not None:
                response = responses.get(str(status_code))
            if response is None:
                response = responses.get("default")
            if isinstance(response, Mapping):
                content = response.get("content")
                if isinstance(content, Mapping):
                    key = self._match_content_key(content, mimetype or "application/json")
                    if key is not None:
                        return key
        return mimetype or "application/json"

    # -- schema pointers ---------------------------------------------------

    @staticmethod
    def _schema_root_pointer(schema: Any) -> Optional[str]:
        if isinstance(schema, Mapping) and isinstance(schema.get("$ref"), str):
            return schema["$ref"]
        return None

    def request_schema_root_pointer(
        self, method: str, path: str, mimetype: Optional[str]
    ) -> Optional[str]:
        operation = self.operation(method, path)
        if operation is None:
            return None
        request_body = operation.get("requestBody")
        if not isinstance(request_body, Mapping):
            return None
        content = request_body.get("content")
        if not isinstance(content, Mapping):
            return None
        key = self._match_content_key(content, mimetype)
        if key is None:
            return None
        media_type = content.get(key)
        if not isinstance(media_type, Mapping):
            return None
        return self._schema_root_pointer(media_type.get("schema"))

    def response_schema_root_pointer(
        self,
        method: str,
        path: str,
        status_code: Optional[int],
        mimetype: Optional[str],
    ) -> Optional[str]:
        operation = self.operation(method, path)
        if operation is None:
            return None
        responses = operation.get("responses", {})
        response = None
        if status_code is not None:
            response = responses.get(str(status_code))
        if response is None:
            response = responses.get("default")
        if not isinstance(response, Mapping):
            return None
        content = response.get("content")
        if not isinstance(content, Mapping):
            return None
        key = self._match_content_key(content, mimetype or "application/json")
        if key is None:
            return None
        media_type = content.get(key)
        if not isinstance(media_type, Mapping):
            return None
        return self._schema_root_pointer(media_type.get("schema"))

    def join_schema_pointer(
        self, root_pointer: Optional[str], schema_path_tuple: Any
    ) -> str:
        """Prefix a validator-relative schema path with the contract pointer."""
        pointer = normalize_json_pointer(root_pointer)
        for part in schema_path_tuple or ():
            pointer += "/" + escape_json_pointer_token(part)
        return pointer or "/"

    def node_at_pointer(self, pointer: str) -> Any:
        node: Any = self.spec
        for token in _pointer_tokens(pointer):
            if isinstance(node, Mapping) and token in node:
                node = node[token]
            elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
                node = node[int(token)]
            else:
                return None
        return node

    def branch_info(
        self, root_pointer: Optional[str], schema_path_tuple: Any
    ) -> tuple[str, str]:
        """Return ``(branch_locator, branch_title)`` for a schema path."""
        parts = list(schema_path_tuple or ())
        for index, part in enumerate(parts):
            if part in _COMPOSITION_KEYWORDS and index + 1 < len(parts):
                branch_index = parts[index + 1]
                if isinstance(branch_index, int) or (
                    isinstance(branch_index, str) and branch_index.isdigit()
                ):
                    locator = f"{part}/{branch_index}"
                    title = ""
                    root_name = self._root_schema_name(root_pointer)
                    if root_name is not None:
                        branches = (
                            self.spec.get("components", {})
                            .get("schemas", {})
                            .get(root_name, {})
                            .get(part)
                        )
                        if isinstance(branches, list):
                            try:
                                branch_node = branches[int(branch_index)]
                            except (IndexError, TypeError, ValueError):
                                branch_node = None
                            if isinstance(branch_node, Mapping):
                                title = str(branch_node.get("title") or "")
                    return locator, title
        return "", ""

    @staticmethod
    def _root_schema_name(root_pointer: Optional[str]) -> Optional[str]:
        if not root_pointer or not root_pointer.startswith("#/components/schemas/"):
            if root_pointer and root_pointer.startswith("/components/schemas/"):
                return root_pointer.rsplit("/", 1)[-1]
            return None
        return root_pointer.rsplit("/", 1)[-1]
