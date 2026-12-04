"""Plugin manifest sign-off and entry-point re-verification gate.

Public entry points:

* ``build_initial_distribution`` / ``apply_alpha_pointer_update`` build the
  temporary two-entry-point distribution used by the acceptance scenario;
* ``build_manifest`` / ``build_receipt`` / ``verify_receipt`` model the
  administrator's first sign-off and the tamper-evident plan;
* ``discover_registered`` rediscovers the live registered entry points;
* ``review_receipt`` reconciles the signed plan with live registration and
  enables only per-entry proofs that still match, loading the real modules.

Run ``python demo_plugin_gate.py`` from the repository root for the full
traceable demonstration.
"""

from __future__ import annotations

from .audit import AuditLog
from .fixture import (
    ALPHA_V1_MARKER,
    ALPHA_V2_MARKER,
    BETA_MARKER,
    DIST_NAME,
    DIST_VERSION,
    Fixture,
    apply_alpha_pointer_update,
    build_initial_distribution,
)
from .gate import review_receipt
from .model import (
    DEFAULT_GROUP,
    VERDICT_DRIFT,
    VERDICT_MATCH,
    EntryReview,
    LoadEvidence,
    ReviewReport,
    RegisteredEntry,
    registration_fingerprint,
)
from .registry import discover_registered
from .signing import (
    ManifestLine,
    build_manifest,
    build_receipt,
    decode_key,
    encode_key,
    new_admin_key,
    verify_receipt,
)

__all__ = [
    "ALPHA_V1_MARKER",
    "ALPHA_V2_MARKER",
    "AuditLog",
    "BETA_MARKER",
    "DEFAULT_GROUP",
    "DIST_NAME",
    "DIST_VERSION",
    "EntryReview",
    "Fixture",
    "LoadEvidence",
    "ManifestLine",
    "ReviewReport",
    "RegisteredEntry",
    "VERDICT_DRIFT",
    "VERDICT_MATCH",
    "apply_alpha_pointer_update",
    "build_initial_distribution",
    "build_manifest",
    "build_receipt",
    "decode_key",
    "discover_registered",
    "encode_key",
    "new_admin_key",
    "registration_fingerprint",
    "review_receipt",
    "verify_receipt",
]

__version__ = "0.1.0"
