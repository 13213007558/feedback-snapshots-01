"""Administrator sign-off: manifests become signed, fingerprint-bound plans.

The simulation uses HMAC-SHA256 with a local admin key held in the run
workspace. It gives the receipt tamper-evidence and lets the later process
verify that the per-entry proofs it compares against were exactly the ones
the administrator signed. The security mechanism under demonstration is the
per-entry registration fingerprint reconciliation; the HMAC stands in for
the administrator's signature/custody.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .model import SCHEMA_RECEIPT, canonical_json, sha256_hex


def new_admin_key() -> bytes:
    return os.urandom(32)


def encode_key(key: bytes, key_id: str = "admin-local-demo-key") -> dict[str, str]:
    return {
        "key_id": key_id,
        "alg": "HMAC-SHA256",
        "key_b64": base64.b64encode(key).decode("ascii"),
    }


def decode_key(document: Mapping[str, Any]) -> bytes:
    return base64.b64decode(str(document["key_b64"]))


def sign_document(document: Mapping[str, Any], key: bytes) -> str:
    return hmac.new(
        key,
        canonical_json(dict(document)).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_receipt(receipt: Mapping[str, Any], key: bytes) -> bool:
    signature = receipt.get("signature")
    if not isinstance(signature, str):
        return False
    signed_fields = {key_name: value for key_name, value in receipt.items() if key_name != "signature"}
    expected = sign_document(signed_fields, key)
    return hmac.compare_digest(signature, expected)


def manifest_digest(manifest: Mapping[str, Any]) -> str:
    return "sha256:" + sha256_hex(canonical_json(dict(manifest)))


@dataclass(frozen=True)
class ManifestLine:
    name: str
    distribution: str
    target: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "distribution": self.distribution, "target": self.target}


def build_manifest(
    *,
    manifest_id: str,
    title: str,
    group: str,
    lines: Sequence[ManifestLine],
) -> dict[str, Any]:
    return {
        "schema": "plugin-gate/manifest/v1",
        "manifest_id": manifest_id,
        "title": title,
        "group": group,
        "entries": [line.to_dict() for line in lines],
    }


def build_receipt(
    *,
    plan_id: str,
    manifest: Mapping[str, Any],
    approver: str,
    signed_at: str,
    key: bytes,
    key_id: str,
    records_by_name: Mapping[str, Any],
) -> dict[str, Any]:
    """Sign a manifest together with the live registration proofs.

    ``records_by_name`` maps entry display name to the ``RegisteredEntry``
    observed while the administrator accepts the manifest. Each receipt line
    therefore carries the fingerprint of the exact registered coordinates
    the approval is bound to.
    """

    group = str(manifest["group"])
    receipt_entries: list[dict[str, Any]] = []
    for line in manifest["entries"]:
        name = str(line["name"])
        record = records_by_name[name]
        receipt_entries.append(
            {
                "name": name,
                "distribution": str(line["distribution"]),
                "group": group,
                "target": str(line["target"]),
                "fingerprint": record.fingerprint(),
                "registered": record.to_dict(),
            }
        )

    receipt: dict[str, Any] = {
        "schema": SCHEMA_RECEIPT,
        "plan_id": plan_id,
        "manifest_id": str(manifest["manifest_id"]),
        "manifest_sha256": manifest_digest(manifest),
        "approver": approver,
        "signed_at": signed_at,
        "group": group,
        "key_id": key_id,
        "entries": receipt_entries,
    }
    receipt["signature"] = sign_document(receipt, key)
    return receipt
