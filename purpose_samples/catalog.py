"""
The tiny specification: a registry of *fictional* samples and their publication
approval.

Approval model (the only policy in this demonstration):

* ``audience="public"``   -> approved for the partner-facing ``public`` release.
* ``audience="internal"`` -> approved for internal generation only. Such samples
  must never be reachable from a persisted public document, neither as an inline
  example nor after resolving a shared ``components/examples`` ``$ref``.

Each sample carries a unique ``sentinel`` token that is embedded inside its
fictional value. The audit uses these tokens as independent DLP canaries after
loading the persisted YAML/JSON and resolving references.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Dict, List, Tuple

PUBLIC = "public"
INTERNAL = "internal"
PURPOSES: Tuple[str, ...] = (PUBLIC, INTERNAL)

# Wiring origin of a sample in the generated document.
ORIGIN_DIRECT_MAIN = "direct-main"
ORIGIN_DIRECT_CALLBACK = "direct-callback"
ORIGIN_SHARED_REF = "shared-ref"


@dataclass(frozen=True)
class FictionalSample:
    """One fictional sample and its release approval."""

    key: str
    # Name passed to OpenApiExample. The names below are already CamelCase with
    # no spaces, so drf-spectacular's build_examples_list() renders them as the
    # exact map key used in the persisted document.
    example_name: str
    audience: str
    origin: str
    sentinel: str
    value: dict
    # Key under components/examples when the sample is shared through a $ref.
    component_name: str = ""

    def record(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# The single shared group referenced by BOTH the main response and the callback
# operation through components/examples $ref entries. It mixes public-approved
# and internal-only samples on purpose: reuse of one group is exactly the
# leakage path the purpose gate must control.
# ---------------------------------------------------------------------------
SHARED_ALPHA = FictionalSample(
    key="nr.shared.alpha-public",
    example_name="NorthridgeSharedAlpha",
    component_name="NorthridgeExampleAlpha",
    audience=PUBLIC,
    origin=ORIGIN_SHARED_REF,
    sentinel="FIC57232-SH-ALPHA-PUB-03",
    value={
        "receipt_id": "RCPT-FIC57232-SH-ALPHA-PUB-03",
        "order_ref": "ORD-FIC57232-4101",
        "status": "dispatched",
        "carrier": "Northridge Fictional Express",
    },
)

SHARED_BETA = FictionalSample(
    key="nr.shared.beta-public",
    example_name="NorthridgeSharedBeta",
    component_name="NorthridgeExampleBeta",
    audience=PUBLIC,
    origin=ORIGIN_SHARED_REF,
    sentinel="FIC57232-SH-BETA-PUB-04",
    value={
        "receipt_id": "RCPT-FIC57232-SH-BETA-PUB-04",
        "order_ref": "ORD-FIC57232-4102",
        "status": "delivered",
        "carrier": "Northridge Fictional Express",
    },
)

SHARED_GAMMA_INTERNAL = FictionalSample(
    key="nr.shared.gamma-internal",
    example_name="NorthridgeSharedGamma",
    component_name="NorthridgeExampleGamma",
    audience=INTERNAL,
    origin=ORIGIN_SHARED_REF,
    sentinel="FIC57232-SH-GAMMA-INT-05",
    value={
        "receipt_id": "RCPT-FIC57232-SH-GAMMA-INT-05",
        "order_ref": "ORD-FIC57232-4103",
        "status": "in_transit",
        "carrier": "Northridge Fictional Internal Fleet",
        # Internal-only field/value reused via the shared Receipt serializer.
        "internal_ledger_code": "LEDGER-FIC57232-SH-GAMMA-INT-05",
    },
)

# Directly declared (native inline drf-spectacular examples), one per surface.
DIRECT_MAIN_PUBLIC = FictionalSample(
    key="nr.direct.main-public",
    example_name="DirectMainPublicReceipt",
    audience=PUBLIC,
    origin=ORIGIN_DIRECT_MAIN,
    sentinel="FIC57232-DM-PUB-01",
    value={
        "receipt_id": "RCPT-FIC57232-DM-PUB-01",
        "order_ref": "ORD-FIC57232-4001",
        "status": "delivered",
        "carrier": "Northridge Fictional Express",
    },
)

DIRECT_CALLBACK_INTERNAL = FictionalSample(
    key="nr.direct.callback-internal",
    example_name="DirectCallbackInternalReceipt",
    audience=INTERNAL,
    origin=ORIGIN_DIRECT_CALLBACK,
    sentinel="FIC57232-DC-INT-02",
    value={
        "receipt_id": "RCPT-FIC57232-DC-INT-02",
        "order_ref": "ORD-FIC57232-4002",
        "status": "in_transit",
        "carrier": "Northridge Fictional Internal Fleet",
        "internal_ledger_code": "LEDGER-FIC57232-DC-INT-02",
    },
)

SAMPLES: List[FictionalSample] = [
    DIRECT_MAIN_PUBLIC,
    DIRECT_CALLBACK_INTERNAL,
    SHARED_ALPHA,
    SHARED_BETA,
    SHARED_GAMMA_INTERNAL,
]

# The one group that the main response and the callback reference together.
SHARED_GROUP: List[FictionalSample] = [SHARED_ALPHA, SHARED_BETA, SHARED_GAMMA_INTERNAL]

BY_KEY: Dict[str, FictionalSample] = {sample.key: sample for sample in SAMPLES}
BY_EXAMPLE_NAME: Dict[str, FictionalSample] = {
    sample.example_name: sample for sample in SAMPLES
}
BY_COMPONENT_NAME: Dict[str, FictionalSample] = {
    sample.component_name: sample for sample in SAMPLES if sample.component_name
}

# Sanctioned reference routes for the shared component group. The audit checks
# that every surviving $ref to a catalog example in a released document is
# reached through one of these approved operation channels.
APPROVED_REF_ROUTES: Tuple[dict, ...] = (
    {
        "surface": "main-response",
        "path": "/v1/shipments/",
        "method": "post",
        "channel": "responses.201.content.application/json.examples",
    },
    {
        "surface": "callback-request",
        "callback": "ReceiptEventCallback",
        "callback_path": "{$request.body#/callbackUrl}",
        "method": "post",
        "channel": "requestBody.content.application/json.examples",
    },
)


def samples_for_purpose(purpose: str) -> List[FictionalSample]:
    if purpose == INTERNAL:
        return list(SAMPLES)
    if purpose == PUBLIC:
        return [sample for sample in SAMPLES if sample.audience == PUBLIC]
    raise ValueError(f"unknown publication purpose: {purpose!r}")


def is_allowed(sample: FictionalSample, purpose: str) -> bool:
    """Policy predicate: internal release sees everything; public sees public."""
    return purpose == INTERNAL or sample.audience == PUBLIC


def sentinels_for_purpose(purpose: str) -> List[str]:
    return [sample.sentinel for sample in samples_for_purpose(purpose)]


def internal_sentinels() -> List[str]:
    return [sample.sentinel for sample in SAMPLES if sample.audience == INTERNAL]


def public_sentinels() -> List[str]:
    return [sample.sentinel for sample in SAMPLES if sample.audience == PUBLIC]


# Field names that exist on the shared serializer component but carry internal
# meaning. A public release must not expose them inside any *resolved* sample
# value even though the shared schema component still declares the property.
INTERNAL_FIELD_KEYS: Tuple[str, ...] = ("internal_ledger_code",)


def catalog_fingerprint() -> str:
    """Stable hash of the pure catalog; used to prove generations never rewrite it."""
    payload = json.dumps(
        [sample.record() for sample in SAMPLES], sort_keys=True, ensure_ascii=False
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
