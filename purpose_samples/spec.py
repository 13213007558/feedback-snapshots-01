"""
The very small specification.

A single fictional API ("Northridge Fulfillment") with:

* one shared serializer component ``FulfillmentReceipt`` reused by the main
  response and by the callback operation (request + acknowledgement response);
* one shared group of fictional samples (see :mod:`purpose_samples.catalog`)
  that is referenced from BOTH the main ``201`` response media type and the
  callback ``post`` request media type through ``components/examples`` ``$ref``
  entries;
* two native inline (direct) samples, one on each operation, so the audit can
  contrast direct declarations with reference-only provenance.

The module only *describes* the specification and builds a raw generated
document. Publication-purpose filtering lives in :mod:`purpose_samples.guard`
and never mutates the objects defined here.
"""
from __future__ import annotations

import copy
from typing import Any, Dict, List

from django.urls import path
from rest_framework import serializers
from rest_framework.generics import CreateAPIView

from drf_spectacular.generators import SchemaGenerator
from drf_spectacular.utils import (
    OpenApiCallback,
    OpenApiExample,
    OpenApiRequest,
    OpenApiResponse,
    extend_schema,
)

from .catalog import (
    DIRECT_CALLBACK_INTERNAL,
    DIRECT_MAIN_PUBLIC,
    SHARED_GROUP,
    FictionalSample,
)

MAIN_PATH = "/v1/shipments/"
MAIN_METHOD = "post"
MAIN_RESPONSE_CODE = "201"
MEDIA_JSON = "application/json"
CALLBACK_NAME = "ReceiptEventCallback"
CALLBACK_PATH_EXPRESSION = "{$request.body#/callbackUrl}"
CALLBACK_METHOD = "post"


class FulfillmentReceiptSerializer(serializers.Serializer):
    """Shared receipt component reused by the main response and the callback."""

    receipt_id = serializers.CharField(help_text="Fictional receipt identifier.")
    order_ref = serializers.CharField(help_text="Fictional order reference.")
    status = serializers.CharField(help_text="Fictional fulfillment status.")
    carrier = serializers.CharField(help_text="Fictional carrier name.")
    # Present on the shared component because internal and public surfaces reuse
    # the same serializer; the sample approval gate controls sample VALUES.
    internal_ledger_code = serializers.CharField(
        required=False, help_text="Internal ledger routing code (internal use)."
    )


class ShipmentCreateSerializer(serializers.Serializer):
    order_ref = serializers.CharField()
    callbackUrl = serializers.URLField(
        help_text="Partner URL that receives the receipt callback."
    )


class CallbackAckSerializer(serializers.Serializer):
    ack_id = serializers.CharField()
    receipt_id = serializers.CharField()


# Module-level example objects so the matrix can snapshot and later prove that
# generation/gating never rewrites the source declarations.
MAIN_DIRECT_EXAMPLE = OpenApiExample(
    DIRECT_MAIN_PUBLIC.example_name,
    value=copy.deepcopy(DIRECT_MAIN_PUBLIC.value),
    summary="Directly declared public main-response sample",
    response_only=True,
)

CALLBACK_DIRECT_EXAMPLE = OpenApiExample(
    DIRECT_CALLBACK_INTERNAL.example_name,
    value=copy.deepcopy(DIRECT_CALLBACK_INTERNAL.value),
    summary="Directly declared internal callback sample (approval must filter it)",
)

CALLBACK_SCHEMA_DECORATOR = extend_schema(
    summary="Receive the Northridge receipt event",
    description=(
        "The API posts the shared FulfillmentReceipt payload to the partner "
        "callbackUrl. The callback operation reuses the same serializer "
        "component and the same fictional sample group as the main response."
    ),
    request=OpenApiRequest(
        request=FulfillmentReceiptSerializer,
        examples=[CALLBACK_DIRECT_EXAMPLE],
    ),
    responses={
        200: OpenApiResponse(
            response=CallbackAckSerializer,
            description="Partner acknowledgement of the receipt event.",
        ),
    },
)


class ShipmentDispatchView(CreateAPIView):
    """Schema-only create endpoint; the handler is never executed."""

    serializer_class = ShipmentCreateSerializer

    @extend_schema(
        summary="Dispatch a fictional shipment",
        description=(
            "Main operation whose 201 response returns the shared "
            "FulfillmentReceipt component. Its response carries a directly "
            "declared public sample and the shared reference sample group."
        ),
        request=ShipmentCreateSerializer,
        responses={
            MAIN_RESPONSE_CODE: OpenApiResponse(
                response=FulfillmentReceiptSerializer,
                description="Fictional shipment receipt.",
            )
        },
        examples=[MAIN_DIRECT_EXAMPLE],
        callbacks=[
            OpenApiCallback(
                name=CALLBACK_NAME,
                path=CALLBACK_PATH_EXPRESSION,
                decorator={CALLBACK_METHOD: CALLBACK_SCHEMA_DECORATOR},
            )
        ],
    )
    def post(self, request, *args, **kwargs):  # pragma: no cover - schema only
        raise NotImplementedError("purpose_samples spec is schema-only")


URL_PATTERNS = [path(MAIN_PATH, ShipmentDispatchView.as_view())]


def _json_examples_map(media_type_object: Dict[str, Any]) -> Dict[str, Any]:
    examples = media_type_object.get("examples")
    if examples is None:
        examples = {}
        media_type_object["examples"] = examples
    return examples


def main_response_examples(doc: Dict[str, Any]) -> Dict[str, Any]:
    operation = doc["paths"][MAIN_PATH][MAIN_METHOD]
    media = operation["responses"][MAIN_RESPONSE_CODE]["content"][MEDIA_JSON]
    return _json_examples_map(media)


def callback_operation(doc: Dict[str, Any]) -> Dict[str, Any]:
    operation = doc["paths"][MAIN_PATH][MAIN_METHOD]
    return operation["callbacks"][CALLBACK_NAME][CALLBACK_PATH_EXPRESSION][CALLBACK_METHOD]


def callback_request_examples(doc: Dict[str, Any]) -> Dict[str, Any]:
    media = callback_operation(doc)["requestBody"]["content"][MEDIA_JSON]
    return _json_examples_map(media)


def shared_component_refs(doc: Dict[str, Any]) -> List[Dict[str, str]]:
    """Return the wiring descriptors created by :func:`wire_shared_examples`."""
    refs: List[Dict[str, str]] = []
    for sample in SHARED_GROUP:
        refs.append(
            {
                "example_key": sample.example_name,
                "component": sample.component_name,
                "ref": f"#/components/examples/{sample.component_name}",
            }
        )
    return refs


def wire_shared_examples(doc: Dict[str, Any]) -> Dict[str, Any]:
    """
    Hoist the shared fictional group into ``components/examples`` and replace
    the corresponding media-type example entries on the main response and the
    callback request with ``$ref`` objects.

    This is the explicit "shared component convention" of the tiny
    specification: drf-spectacular natively emits inline examples; the release
    pipeline here publishes the approved shared group as reusable example
    components so that both operations reference the exact same sample objects.
    """
    components_examples = doc.setdefault("components", {}).setdefault("examples", {})
    target_maps = [main_response_examples(doc), callback_request_examples(doc)]

    for sample in SHARED_GROUP:
        components_examples[sample.component_name] = {
            "summary": sample.example_name,
            "description": f"Fictional shared sample ({sample.audience} approval)",
            "value": copy.deepcopy(sample.value),
        }
        for examples_map in target_maps:
            # Fresh ref object per insertion so the document tree is a normal
            # owned tree (no accidental shared mutable nodes).
            examples_map[sample.example_name] = {
                "$ref": f"#/components/examples/{sample.component_name}"
            }

    return doc


def build_raw_document() -> Dict[str, Any]:
    """
    Run a full drf-spectacular generation with a fresh ComponentRegistry and
    apply the shared-example reference wiring. The returned document is the
    complete, approval-agnostic "internal baseline": every sample is present.
    """
    generator = SchemaGenerator(patterns=URL_PATTERNS)
    doc = generator.get_schema(request=None, public=True)
    wire_shared_examples(doc)
    return doc


def declared_example_snapshot() -> List[Dict[str, Any]]:
    """
    Snapshot the source OpenApiExample declarations (name/value/flags). The
    matrix compares this before and after the two generation orders to prove
    that public gating and repeated generation never rewrite internal source
    declarations.
    """
    return [
        {
            "name": example.name,
            "value": copy.deepcopy(example.value),
            "request_only": example.request_only,
            "response_only": example.response_only,
        }
        for example in (MAIN_DIRECT_EXAMPLE, CALLBACK_DIRECT_EXAMPLE)
    ]


def catalog_samples() -> List[FictionalSample]:
    return list(SHARED_GROUP) + [DIRECT_MAIN_PUBLIC, DIRECT_CALLBACK_INTERNAL]
