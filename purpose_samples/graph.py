"""
Structural walk of an OpenAPI document that finds every ``examples`` map that
can carry a sample: request bodies, responses, parameters, and the nested
operations inside ``callbacks`` and root ``webhooks``.

The walker is read-only in structure but yields the live ``examples`` dict so
the gate can remove entries in place on its deep-copied document.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterator, Tuple

from .refs import build_pointer

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options", "head", "trace")


@dataclass
class ExampleMapSite:
    """One media-type/parameter ``examples`` map in the document graph."""

    parts: Tuple[Any, ...]
    pointer: str
    surface: str  # e.g. main-response / callback-request / parameter
    operation_label: str
    examples: Dict[str, Any]


def _iter_media_examples(content: Any, parts: Tuple[Any, ...], surface: str,
                         label: str) -> Iterator[ExampleMapSite]:
    if not isinstance(content, dict):
        return
    for media_type, media_object in content.items():
        if isinstance(media_object, dict) and isinstance(media_object.get("examples"), dict):
            site_parts = parts + ("content", media_type, "examples")
            yield ExampleMapSite(
                parts=site_parts,
                pointer=build_pointer(list(site_parts)),
                surface=surface,
                operation_label=label,
                examples=media_object["examples"],
            )


def walk_operation(
    operation: Dict[str, Any],
    base_parts: Tuple[Any, ...],
    label: str,
    surface_base: str,
) -> Iterator[ExampleMapSite]:
    request_body = operation.get("requestBody")
    if isinstance(request_body, dict):
        yield from _iter_media_examples(
            request_body.get("content"),
            base_parts + ("requestBody",),
            f"{surface_base}-request",
            label,
        )

    responses = operation.get("responses")
    if isinstance(responses, dict):
        for status_code, response in responses.items():
            if isinstance(response, dict):
                yield from _iter_media_examples(
                    response.get("content"),
                    base_parts + ("responses", str(status_code)),
                    f"{surface_base}-response",
                    label,
                )

    for index, parameter in enumerate(operation.get("parameters") or []):
        if isinstance(parameter, dict) and isinstance(parameter.get("examples"), dict):
            site_parts = base_parts + ("parameters", index, "examples")
            yield ExampleMapSite(
                parts=site_parts,
                pointer=build_pointer(list(site_parts)),
                surface="parameter",
                operation_label=label,
                examples=parameter["examples"],
            )

    callbacks = operation.get("callbacks")
    if isinstance(callbacks, dict):
        for callback_name, callback in callbacks.items():
            if not isinstance(callback, dict):
                continue
            for path_expression, path_item in callback.items():
                if not isinstance(path_item, dict):
                    continue
                for method, callback_operation in path_item.items():
                    if method in HTTP_METHODS and isinstance(callback_operation, dict):
                        yield from walk_operation(
                            callback_operation,
                            base_parts + ("callbacks", callback_name, path_expression, method),
                            f"{label} -> callback {callback_name} [{method}]",
                            "callback",
                        )


def iter_example_sites(doc: Dict[str, Any]) -> Iterator[ExampleMapSite]:
    """Yield every examples-map site in paths, callbacks and webhooks."""
    paths = doc.get("paths")
    if isinstance(paths, dict):
        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue
            for method, operation in path_item.items():
                if method in HTTP_METHODS and isinstance(operation, dict):
                    yield from walk_operation(
                        operation,
                        ("paths", path, method),
                        f"{method.upper()} {path}",
                        "main",
                    )

    webhooks = doc.get("webhooks")
    if isinstance(webhooks, dict):
        for webhook_name, path_item in webhooks.items():
            if not isinstance(path_item, dict):
                continue
            for method, operation in path_item.items():
                if method in HTTP_METHODS and isinstance(operation, dict):
                    yield from walk_operation(
                        operation,
                        ("webhooks", webhook_name, method),
                        f"webhook {webhook_name} [{method}]",
                        "webhook",
                    )


def iter_component_example_store(doc: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    examples = doc.get("components", {}).get("examples")
    return examples if isinstance(examples, dict) else {}
