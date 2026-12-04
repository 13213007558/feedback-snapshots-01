"""Whitelist redaction for OpenAPI Core Flask validation errors.

The public view (Flask client error body and the shared support ticket) may
contain exactly four kinds of information:

* the validation stage (deserialization / request schema / response / ...),
* the media type that was actually selected,
* public schema field paths (JSON Pointers into the OpenAPI contract),
* stable error types (openapi-core exception class names or JSON Schema
  keywords).

Raw request values, internal response data and exception messages live only
in the internal diagnostic sink.  This module therefore never calls
``str``/``repr`` on an exception or a jsonschema error: nested ``oneOf``
errors embed the offending instance value in their ``message`` and
``instance`` attributes, and openapi-core's ``ValidationError.__str__``
renders its cause (including ``MediaTypeDeserializeError`` which prints the
raw body bytes).  Only structured path/keyword attributes are projected.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from dataclasses import dataclass
from typing import Any
from typing import Iterable
from typing import Iterator
from typing import Optional

from support_desk.contract import ContractIndex
from support_desk.contract import escape_json_pointer_token
from support_desk.contract import json_pointer_from_parts
from support_desk.contract import normalize_json_pointer

STAGE_REQUEST_DESERIALIZATION = "request_deserialization"
STAGE_REQUEST_SCHEMA = "request_schema_validation"
STAGE_REQUEST_PARAMETER = "request_parameter_validation"
STAGE_RESPONSE = "response_validation"
STAGE_ROUTING = "request_routing"
STAGE_GENERIC = "validation_error"

# Exact key whitelist for the public envelope and its findings.
PUBLIC_ERROR_KEYS = frozenset(
    {"stage", "media_type", "error_type", "findings"}
)
FINDING_KEYS = frozenset(
    {"path", "schema_path", "branch", "branch_title", "error_type"}
)
ENVELOPE_KEYS = frozenset({"error"})

# Exception class names that identify a media-type deserialization failure.
MEDIA_DECODE_CLASS = "MediaTypeDeserializeError"
RESPONSE_ERROR_MODULE_PREFIX = "openapi_core.validation.response"
REQUEST_ERROR_MODULE_PREFIX = "openapi_core.validation.request"
PARAMETER_CLASS_NAMES = frozenset(
    {
        "ParameterValidationError",
        "InvalidParameter",
        "MissingParameter",
        "MissingRequiredParameter",
    }
)

# Preferred primary error type, most specific first.
PRIMARY_TYPE_PREFERENCE = (
    "MediaTypeDeserializeError",
    "InvalidData",
    "InvalidRequestBody",
    "InvalidParameter",
    "MissingRequiredRequestBody",
    "RequestBodyValidationError",
    "DataValidationError",
    "ParameterValidationError",
    "ResponseValidationError",
)

_REQUIRED_MESSAGE_RE = re.compile(r"^'([^']+)' is a required property$")


@dataclass(frozen=True)
class ErrorContext:
    """Transport/selection context captured from the live Flask request."""

    method: str
    path: str
    request_media_type: Optional[str] = None
    response_media_type: Optional[str] = None
    response_status: Optional[int] = None

    @property
    def is_response_stage(self) -> bool:
        return self.response_status is not None or self.response_media_type is not None


@dataclass(frozen=True)
class PublicFinding:
    path: str
    schema_path: str
    branch: str
    branch_title: str
    error_type: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class PublicError:
    stage: str
    media_type: str
    error_type: str
    findings: tuple[PublicFinding, ...]

    def to_envelope(self) -> dict[str, Any]:
        return {
            "error": {
                "stage": self.stage,
                "media_type": self.media_type,
                "error_type": self.error_type,
                "findings": [finding.to_dict() for finding in self.findings],
            }
        }


def canonical_json(payload: Any) -> str:
    """Deterministic JSON encoding used for both client bytes and ticket lines."""
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


# ---------------------------------------------------------------------------
# Safe exception-chain traversal
# ---------------------------------------------------------------------------


def iter_exception_chain(exc: BaseException) -> Iterator[BaseException]:
    """Yield an exception and its explicit cause/context chain (no text)."""
    seen: set[int] = set()
    current: Optional[BaseException] = exc
    while isinstance(current, BaseException) and id(current) not in seen:
        seen.add(id(current))
        yield current
        cause = current.__cause__
        current = cause if cause is not None else current.__context__


def _walk_jsonschema_error(error: Any) -> Iterator[Any]:
    """Yield a jsonschema error and every nested ``context`` error."""
    yield error
    for child in getattr(error, "context", None) or ():
        yield from _walk_jsonschema_error(child)


def collect_jsonschema_errors(errors: Iterable[BaseException]) -> Iterator[Any]:
    """Collect structured jsonschema errors from an openapi-core error list.

    The traversal only touches known structured containers:
    ``InvalidSchemaValue.schema_errors``, jsonschema ``context`` and the
    openapi parameter/header error collections.  It never renders messages.
    """
    for top_error in errors:
        yield from _collect_from_openapi_error(top_error)


def _collect_from_openapi_error(exc: BaseException) -> Iterator[Any]:
    for chain_error in iter_exception_chain(exc):
        # A bare jsonschema ValidationError somewhere in the chain.
        if hasattr(chain_error, "validator") and hasattr(
            chain_error, "absolute_path"
        ):
            yield from _walk_jsonschema_error(chain_error)

        schema_errors = getattr(chain_error, "schema_errors", None)
        if schema_errors:
            for schema_error in schema_errors:
                yield from _walk_jsonschema_error(schema_error)

        nested_errors = getattr(chain_error, "errors", None)
        if isinstance(nested_errors, Iterable) and not isinstance(
            nested_errors, (str, bytes, dict)
        ):
            for nested in nested_errors:
                if isinstance(nested, BaseException):
                    yield from _collect_from_openapi_error(nested)

        context = getattr(chain_error, "context", None)
        if context is not None and not hasattr(chain_error, "validator"):
            try:
                for nested in context:
                    if isinstance(nested, BaseException):
                        yield from _collect_from_openapi_error(nested)
            except TypeError:
                pass


# ---------------------------------------------------------------------------
# Stage / type classification
# ---------------------------------------------------------------------------


def classify_stage(errors: Iterable[BaseException]) -> str:
    saw_response = False
    saw_media_decode = False
    saw_request_body = False
    saw_parameter = False
    saw_routing = False

    for error in errors:
        for chain_error in iter_exception_chain(error):
            module = type(chain_error).__module__
            name = type(chain_error).__name__
            if module.startswith(RESPONSE_ERROR_MODULE_PREFIX) or name in {
                "InvalidData",
                "DataValidationError",
                "ResponseValidationError",
                "MissingData",
            }:
                saw_response = True
            if name == MEDIA_DECODE_CLASS:
                saw_media_decode = True
            if name in PARAMETER_CLASS_NAMES or (
                module.startswith(REQUEST_ERROR_MODULE_PREFIX)
                and name.startswith("Parameter")
            ):
                saw_parameter = True
            elif module.startswith(REQUEST_ERROR_MODULE_PREFIX):
                saw_request_body = True
            if module.startswith("openapi_core.templating"):
                saw_routing = True

    if saw_response:
        return STAGE_RESPONSE
    if saw_media_decode:
        return STAGE_REQUEST_DESERIALIZATION
    if saw_request_body:
        return STAGE_REQUEST_SCHEMA
    if saw_parameter:
        return STAGE_REQUEST_PARAMETER
    if saw_routing:
        return STAGE_ROUTING
    return STAGE_GENERIC


def primary_error_type(errors: Iterable[BaseException], stage: str) -> str:
    chain_names: list[str] = []
    for error in errors:
        for chain_error in iter_exception_chain(error):
            chain_names.append(type(chain_error).__name__)
    for preferred in PRIMARY_TYPE_PREFERENCE:
        if preferred in chain_names:
            return preferred
    if errors:
        return type(errors[0]).__name__
    return "ValidationError"


def stage_http_status(stage: str, errors: Iterable[BaseException]) -> int:
    if stage == STAGE_RESPONSE:
        # The server produced a response that violates its own contract.
        return 500
    if stage == STAGE_ROUTING:
        status_map = {
            "ServerNotFound": 400,
            "SecurityNotFound": 403,
            "OperationNotFound": 405,
            "PathNotFound": 404,
            "MediaTypeNotFound": 415,
        }
        for error in errors:
            for chain_error in iter_exception_chain(error):
                mapped = status_map.get(type(chain_error).__name__)
                if mapped is not None:
                    return mapped
        return 404
    # Deserialization and schema/parameter failures are client errors.
    return 400


# ---------------------------------------------------------------------------
# Projection
# ---------------------------------------------------------------------------


def _missing_required_field(
    schema_error: Any, contract: ContractIndex, root_pointer: Optional[str],
    schema_tuple: tuple[Any, ...],
) -> str:
    """Return the schema-declared missing property name for a required error.

    The name is cross-checked against the contract's ``required`` list so a
    parsed message can never introduce a value or an undeclared identifier.
    """
    message = getattr(schema_error, "message", "")
    match = _REQUIRED_MESSAGE_RE.match(message or "")
    if match is None:
        return ""
    field_name = match.group(1)
    node_tuple = schema_tuple[:-1] if schema_tuple and schema_tuple[-1] == "required" else schema_tuple
    pointer = contract.join_schema_pointer(root_pointer, node_tuple)
    node = contract.node_at_pointer(pointer)
    if isinstance(node, dict) and field_name in node.get("required", []):
        return field_name
    return ""


def project_schema_error(
    schema_error: Any,
    contract: ContractIndex,
    root_pointer: Optional[str],
) -> PublicFinding:
    validator = str(getattr(schema_error, "validator", "") or "unknown")

    raw_path = getattr(schema_error, "absolute_path", None)
    if raw_path is None:
        raw_path = getattr(schema_error, "path", ())
    field_path = json_pointer_from_parts(raw_path)

    raw_schema_path = getattr(schema_error, "absolute_schema_path", None)
    if raw_schema_path is None:
        raw_schema_path = getattr(schema_error, "schema_path", ())
    schema_tuple = tuple(raw_schema_path or ())
    schema_path = contract.join_schema_pointer(root_pointer, schema_tuple)
    branch, branch_title = contract.branch_info(root_pointer, schema_tuple)

    if validator == "required" and field_path == "":
        missing = _missing_required_field(
            schema_error, contract, root_pointer, schema_tuple
        )
        if missing:
            field_path = "/" + escape_json_pointer_token(missing)

    return PublicFinding(
        path=field_path,
        schema_path=schema_path,
        branch=branch,
        branch_title=branch_title,
        error_type=validator,
    )


def _synthetic_finding(
    errors: list[BaseException], root_pointer: Optional[str]
) -> PublicFinding:
    """Finding for failures that carry no jsonschema leaf (e.g. decode)."""
    error_type = primary_error_type(errors, STAGE_GENERIC)
    return PublicFinding(
        path="",
        schema_path=normalize_json_pointer(root_pointer),
        branch="",
        branch_title="",
        error_type=error_type,
    )


def build_public_error(
    errors: Iterable[BaseException],
    context: ErrorContext,
    contract: ContractIndex,
) -> PublicError:
    error_list = list(errors)
    stage = classify_stage(error_list)

    if stage == STAGE_RESPONSE:
        media_type = contract.response_media_type(
            context.method,
            context.path,
            context.response_status,
            context.response_media_type,
        )
        root_pointer = contract.response_schema_root_pointer(
            context.method,
            context.path,
            context.response_status,
            context.response_media_type,
        )
    else:
        media_type = contract.request_media_type(
            context.method, context.path, context.request_media_type
        )
        root_pointer = contract.request_schema_root_pointer(
            context.method, context.path, context.request_media_type
        )

    findings: list[PublicFinding] = []
    seen: set[tuple[str, str, str, str]] = set()
    for schema_error in collect_jsonschema_errors(error_list):
        finding = project_schema_error(schema_error, contract, root_pointer)
        dedupe_key = (
            finding.path,
            finding.schema_path,
            finding.branch,
            finding.error_type,
        )
        if dedupe_key not in seen:
            seen.add(dedupe_key)
            findings.append(finding)

    if not findings:
        findings.append(_synthetic_finding(error_list, root_pointer))

    error_type = primary_error_type(error_list, stage)
    return PublicError(
        stage=stage,
        media_type=media_type,
        error_type=error_type,
        findings=tuple(findings),
    )


# ---------------------------------------------------------------------------
# Whitelist verification helpers (used by tests and the verification run)
# ---------------------------------------------------------------------------


def validate_public_envelope(envelope: Any) -> list[str]:
    """Strictly verify an envelope uses exactly the whitelisted keys/types."""
    violations: list[str] = []
    if not isinstance(envelope, dict):
        return ["public envelope is not a JSON object"]
    if set(envelope.keys()) != ENVELOPE_KEYS:
        violations.append(
            f"envelope keys {sorted(envelope.keys())} do not match whitelist"
        )
    error = envelope.get("error")
    if not isinstance(error, dict):
        return violations + ["envelope.error is not a JSON object"]
    if set(error.keys()) != PUBLIC_ERROR_KEYS:
        violations.append(
            f"error keys {sorted(error.keys())} do not match whitelist"
        )
    for key in ("stage", "media_type", "error_type"):
        if key in error and not isinstance(error[key], str):
            violations.append(f"error.{key} must be a string")
    findings = error.get("findings")
    if not isinstance(findings, list) or not findings:
        violations.append("error.findings must be a non-empty list")
        return violations
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            violations.append(f"findings[{index}] is not an object")
            continue
        if set(finding.keys()) != FINDING_KEYS:
            violations.append(
                f"findings[{index}] keys {sorted(finding.keys())} "
                "do not match whitelist"
            )
        for key in FINDING_KEYS:
            if key in finding and not isinstance(finding[key], str):
                violations.append(f"findings[{index}].{key} must be a string")
    return violations


def find_markers(payload: Any, markers: Iterable[str]) -> list[str]:
    """Return the markers whose literal bytes appear in a public payload."""
    encoded = canonical_json(payload)
    return [marker for marker in markers if marker in encoded]


def public_bytes_are_clean(public_bytes: bytes, markers: Iterable[str]) -> list[str]:
    return [marker for marker in markers if marker.encode("utf-8") in public_bytes]
