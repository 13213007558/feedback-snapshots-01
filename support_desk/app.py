"""Flask application wiring for the redacted OpenAPI Core ticket flow.

The app uses openapi-core's real Flask integration
(:class:`FlaskOpenAPIViewDecorator`) for request deserialization, schema
validation and response validation.  The only replacement is the errors
handler: instead of the upstream default which renders ``str(error)``
(and therefore leaks raw values through nested exception text),
:class:`SanitizingTicketErrorsHandler` projects the error chain through the
shared whitelist in :mod:`support_desk.redaction` and feeds the same
projection to the ticket sink and the Flask client response.
"""

from __future__ import annotations

from contextvars import ContextVar
from pathlib import Path
from typing import Any
from typing import Optional

from flask import Flask
from flask import current_app
from flask import jsonify
from flask import request
from jsonschema_path import SchemaPath

from openapi_core.contrib.flask.decorators import FlaskOpenAPIViewDecorator

from support_desk.contract import ContractIndex
from support_desk.contract import load_contract_dict
from support_desk.contract import load_schema_path
from support_desk.redaction import ErrorContext
from support_desk.redaction import canonical_json
from support_desk.redaction import stage_http_status
from support_desk.sinks import EmissionOrder
from support_desk.sinks import SupportPipeline

# Captures the media type/status of the response currently being validated
# by the decorator's response phase (the handler itself only receives errors).
response_media_context: ContextVar[Optional[dict[str, Any]]] = ContextVar(
    "support_desk_response_media", default=None
)


class SupportFlaskDecorator(FlaskOpenAPIViewDecorator):
    """Decorator that records the response media type for error context."""

    def handle_response(self, request: Any, response: Any, errors_handler: Any) -> Any:
        token = response_media_context.set(
            {
                "mimetype": getattr(response, "mimetype", None),
                "status_code": getattr(response, "status_code", None),
            }
        )
        try:
            return super().handle_response(request, response, errors_handler)
        finally:
            response_media_context.reset(token)


class SanitizingTicketErrorsHandler:
    """OpenAPI errors handler emitting only the whitelisted public view."""

    def __call__(self, errors: Any) -> Any:
        pipeline: SupportPipeline = current_app.extensions["support_pipeline"]
        error_list = list(errors)
        response_media = response_media_context.get() or {}
        context = ErrorContext(
            method=request.method,
            path=request.path,
            request_media_type=request.mimetype or None,
            response_media_type=response_media.get("mimetype"),
            response_status=response_media.get("status_code"),
        )

        outcome = pipeline.handle(error_list, context)
        status_code = stage_http_status(outcome.public_error.stage, error_list)
        body = canonical_json(outcome.envelope).encode("utf-8")

        response = current_app.response_class(
            body, status=status_code, mimetype="application/json"
        )
        response.headers["X-Support-Incident-Id"] = outcome.incident_id
        response.headers["Cache-Control"] = "no-store"
        return response


def create_app(
    *,
    ticket_path: Optional[Path | str] = None,
    emission_order: EmissionOrder | str = EmissionOrder.PUBLIC_FIRST,
    spec: Optional[dict[str, Any]] = None,
    schema_path: Optional[SchemaPath] = None,
    pipeline: Optional[SupportPipeline] = None,
) -> Flask:
    """Build the support-ticket Flask app with the redaction pipeline."""
    contract_dict = spec if spec is not None else load_contract_dict()
    contract_index = ContractIndex(contract_dict)
    if schema_path is None:
        schema_path = (
            load_schema_path() if spec is None else SchemaPath.from_dict(contract_dict)
        )

    app = Flask(__name__)
    app.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=False)

    active_pipeline = pipeline or SupportPipeline(
        contract_index,
        ticket_path=ticket_path,
        order=emission_order,
    )
    # Keep the contract index aligned if a caller supplied a pipeline built
    # from the same document.
    app.extensions["support_pipeline"] = active_pipeline
    app.extensions["support_contract"] = contract_index

    decorator = SupportFlaskDecorator.from_spec(
        schema_path,
        errors_handler_cls=SanitizingTicketErrorsHandler,
    )

    @app.post("/v1/support-tickets")
    @decorator
    def create_support_ticket() -> Any:
        unmarshal_result = getattr(request, "openapi", None)
        body = getattr(unmarshal_result, "body", None)
        received_ref = body.get("ticket_ref") if isinstance(body, dict) else None
        receipt = {
            "ticket_id": "TKT-2026-ACCEPTED-0001",
            "status": "accepted",
            "media_type": request.mimetype or "application/json",
            "received_ref": received_ref,
        }
        return jsonify(receipt), 201

    @app.get("/v1/internal/response-preview")
    @decorator
    def response_preview() -> Any:
        # Deliberately returns a payload that violates InternalPreview:
        # missing required "headline", wrong type for risk_score and an
        # undeclared internal trace field.  All values are fictional.
        return jsonify(
            {
                "ticket_id": "FICTIONAL_INTERNAL_TICKET_T7R2",
                "risk_score": "FICTIONAL_RISK_SCORE_M3W",
                "backend_note": "FICTIONAL_INTERNAL_RESPONSE_MARKER_Q4W8",
                "unexpected_internal_trace": "FICTIONAL_INTERNAL_TRACE_MARKER_Z1X2",
            }
        ), 200

    return app
