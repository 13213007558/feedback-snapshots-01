import hashlib
from dataclasses import dataclass
from typing import Iterable, List

from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.structs import AttestationFormat, CredentialDeviceType
from .verify_registration_response import VerifiedRegistration


_MARKER_DOMAIN_SEPARATOR = b"webauthn-compliance-marker-v1:"


@dataclass
class PublicDeviceRecord:
    """A completed registration as the compliance/statistics team may see it.

    Exposes only the verified device category (`aaguid`) and the attestation
    format (`fmt`), plus an opaque `marker` that the login system can link
    back to the real verification internally. Contains no credential material.
    """

    marker: str
    aaguid: str
    fmt: str


@dataclass
class InternalVerificationRecord:
    """Login-system-only link from a public marker to the real verification.

    Stays with the login system; never part of the statistics export.
    """

    marker: str
    credential_id: str
    aaguid: str
    fmt: str
    sign_count: int
    user_verified: bool
    credential_device_type: str
    credential_backed_up: bool


@dataclass
class ComplianceStatsView:
    """The export handed to the compliance/statistics team.

    `registered_count` and `markers_digest` let the receiving side reconcile
    how many completed registrations the export covers and detect records
    lost or added in transit.
    """

    records: List[PublicDeviceRecord]
    registered_count: int
    markers_digest: str


@dataclass
class ComplianceViews:
    """The two views derived from completed registration verifications.

    `stats` is safe to hand off; `internal` remains with the login system.
    """

    stats: ComplianceStatsView
    internal: List[InternalVerificationRecord]


def public_marker_for_credential(credential_id: bytes) -> str:
    """Derive the opaque public marker for a credential.

    Deterministic, so the login system can recompute it from the credential
    material it keeps in order to resolve which real verification a public
    marker belongs to, while the marker itself reveals nothing about the
    credential.
    """
    digest = hashlib.sha256(_MARKER_DOMAIN_SEPARATOR + credential_id).hexdigest()
    return digest[:32]


def compute_markers_digest(markers: Iterable[str]) -> str:
    """Compute a digest over the sorted set of public markers.

    Both sides of the handoff compute this over the markers they hold; equal
    digests mean both sides agree on the exact set of completed registrations.
    """
    ordered = "\n".join(sorted(markers))
    return hashlib.sha256(ordered.encode("utf-8")).hexdigest()


def derive_compliance_views(
    verifications: Iterable[VerifiedRegistration],
) -> ComplianceViews:
    """Derive the statistics and internal views from completed registrations.

    Only `VerifiedRegistration` values produced by `verify_registration_response()`
    are accepted, so registration requests that failed or never completed
    verification cannot leak into either view.

    Args:
        - `verifications`: Completed registration verifications.

    Returns:
        The statistics export and the internal marker-to-verification link.

    Raises:
        `TypeError` if anything other than a `VerifiedRegistration` is passed in.
    """
    stats_records: List[PublicDeviceRecord] = []
    internal_records: List[InternalVerificationRecord] = []

    for verification in verifications:
        if not isinstance(verification, VerifiedRegistration):
            raise TypeError(
                "compliance views can only be derived from VerifiedRegistration "
                f"results, got {type(verification).__name__}"
            )

        marker = public_marker_for_credential(verification.credential_id)
        aaguid = verification.aaguid
        fmt = AttestationFormat(verification.fmt).value

        stats_records.append(PublicDeviceRecord(marker=marker, aaguid=aaguid, fmt=fmt))
        internal_records.append(
            InternalVerificationRecord(
                marker=marker,
                credential_id=bytes_to_base64url(verification.credential_id),
                aaguid=aaguid,
                fmt=fmt,
                sign_count=verification.sign_count,
                user_verified=verification.user_verified,
                credential_device_type=CredentialDeviceType(
                    verification.credential_device_type
                ).value,
                credential_backed_up=verification.credential_backed_up,
            )
        )

    stats_records.sort(key=lambda record: record.marker)
    internal_records.sort(key=lambda record: record.marker)

    stats = ComplianceStatsView(
        records=stats_records,
        registered_count=len(stats_records),
        markers_digest=compute_markers_digest(record.marker for record in stats_records),
    )

    return ComplianceViews(stats=stats, internal=internal_records)
