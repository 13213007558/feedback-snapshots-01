"""The three acceptance scenarios plus the ordinary follow-up requests.

Every value here is fictional and carries a distinctive ``FICTIONAL_`` marker
so byte-level leak checks are unambiguous.  Request builders take a real
Flask test client (``app.test_client()``); no network socket is involved.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from typing import Callable

# -- Fictional field values -------------------------------------------------

JSON_RAW_MARKER = "FICTIONAL_JSON_RAW_MARKER_7K3Q"
JSON_NOTE_MARKER = "FICTIONAL_JSON_NOTE_MARKER_Z9T4"
JSON_BAD_BODY = (
    b'{"ticket_ref": "FICTIONAL_JSON_REF_MARKER_A1B2", '
    b'"customer_note": "' + JSON_RAW_MARKER.encode() + b' / '
    + JSON_NOTE_MARKER.encode() + b'", "severity": "high",'
)

FORM_BRANCH_MARKER = "FICTIONAL_FORM_BRANCH_MARKER_9P2Z"
FORM_ROOT_REF_MARKER = "FICTIONAL_FORM_REF_MARKER_B5N7"
FORM_SUBJECT = "FICTIONAL_FORM_SUBJECT_OUTAGE"

RESPONSE_TICKET_MARKER = "FICTIONAL_INTERNAL_TICKET_T7R2"
RESPONSE_RISK_MARKER = "FICTIONAL_RISK_SCORE_M3W"
RESPONSE_NOTE_MARKER = "FICTIONAL_INTERNAL_RESPONSE_MARKER_Q4W8"
RESPONSE_TRACE_MARKER = "FICTIONAL_INTERNAL_TRACE_MARKER_Z1X2"

VALID_JSON_REF = "REF-OK-JSON-2026-01"
VALID_FORM_REF = "REF-OK-FORM-2026-02"
VALID_FORM_EMAIL = "intake@example.test"

ALL_FICTIONAL_MARKERS = (
    JSON_RAW_MARKER,
    JSON_NOTE_MARKER,
    "FICTIONAL_JSON_REF_MARKER_A1B2",
    FORM_BRANCH_MARKER,
    FORM_ROOT_REF_MARKER,
    FORM_SUBJECT,
    RESPONSE_TICKET_MARKER,
    RESPONSE_RISK_MARKER,
    RESPONSE_NOTE_MARKER,
    RESPONSE_TRACE_MARKER,
)

# Exception-text fragments that must never reach a public output either.
LEAKY_TEXT_FRAGMENTS = (
    "Failed to deserialize value with",
    "is not valid under any of the given schemas",
    "not valid for schema of type",
    "is not of type",
    "was unexpected",
)


@dataclass(frozen=True)
class Scenario:
    key: str
    title: str
    expected_stage: str
    expected_media_type: str
    send: Callable[[Any], Any]
    markers: tuple[str, ...]


def send_json_deserialization_failure(client: Any) -> Any:
    """Scenario 1: ordinary JSON body that never completes deserialization."""
    return client.post(
        "/v1/support-tickets",
        data=JSON_BAD_BODY,
        content_type="application/json",
    )


def send_form_branch_validation_failure(client: Any) -> Any:
    """Scenario 2: form body failing inside the EmailIntake oneOf branch."""
    return client.post(
        "/v1/support-tickets",
        data={
            "channel": "email",
            "contact_email": FORM_BRANCH_MARKER,
            "subject": FORM_SUBJECT,
            "ticket_ref": FORM_ROOT_REF_MARKER,
            "severity": "high",
        },
    )


def send_response_validation_failure(client: Any) -> Any:
    """Scenario 3: the endpoint returns a response violating its schema."""
    return client.get("/v1/internal/response-preview")


def send_valid_json_followup(client: Any) -> Any:
    """Ordinary next request: valid JSON must be handled as JSON."""
    return client.post(
        "/v1/support-tickets",
        json={
            "ticket_ref": VALID_JSON_REF,
            "severity": "normal",
            "customer_note": "ordinary valid JSON follow-up",
        },
    )


def send_valid_form_followup(client: Any) -> Any:
    """Ordinary next request: valid form must be handled as form/oneOf."""
    return client.post(
        "/v1/support-tickets",
        data={
            "channel": "email",
            "contact_email": VALID_FORM_EMAIL,
            "subject": "Login page intermittent",
            "ticket_ref": VALID_FORM_REF,
            "severity": "low",
        },
    )


FAILURE_SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        key="json_deserialization",
        title="普通 JSON 请求未完成反序列化",
        expected_stage="request_deserialization",
        expected_media_type="application/json",
        send=send_json_deserialization_failure,
        markers=(JSON_RAW_MARKER, JSON_NOTE_MARKER, "FICTIONAL_JSON_REF_MARKER_A1B2"),
    ),
    Scenario(
        key="form_oneof_branch",
        title="表单请求在组合 schema 分支内校验失败",
        expected_stage="request_schema_validation",
        expected_media_type="application/x-www-form-urlencoded",
        send=send_form_branch_validation_failure,
        markers=(FORM_BRANCH_MARKER, FORM_ROOT_REF_MARKER, FORM_SUBJECT),
    ),
    Scenario(
        key="response_validation",
        title="响应校验失败",
        expected_stage="response_validation",
        expected_media_type="application/json",
        send=send_response_validation_failure,
        markers=(
            RESPONSE_TICKET_MARKER,
            RESPONSE_RISK_MARKER,
            RESPONSE_NOTE_MARKER,
            RESPONSE_TRACE_MARKER,
        ),
    ),
)
