"""Offline export with per-origin disclosure and verifiable attribution.

The workflow is deliberately ordered: :func:`export_external` produces the
outbound file first and only then :func:`interpret_internal` produces the
internal explanation inside the same process. The external export never mutates
the source :class:`SourcedEvent`, so values withheld from the outside remain
held internally.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from dissect.eventlog.bxml.bxml import BxmlSub
from dissect.eventlog.disclosure.policy import (
    DisclosureDecision,
    DisclosurePolicy,
    FieldOrigin,
)
from dissect.eventlog.disclosure.provenance import FieldProvenance, SourcedEvent

if TYPE_CHECKING:
    from collections.abc import Sequence

ATTRIBUTION_SPEC_VERSION = "1.0"
DISSECT_ATTRIBUTION = "dissect.eventlog offline disclosure export"


@dataclass(frozen=True)
class FieldDisclosure:
    """Public, countable record of what happened to one sourced field."""

    name: str
    origin: FieldOrigin
    container: str
    decision: DisclosureDecision
    released_value: Any

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "origin": self.origin.value,
            "container": self.container,
            "decision": self.decision.value,
            "released_value": _jsonable(self.released_value),
        }


@dataclass
class AttributionManifest:
    """Public, checksummed record of how the export was produced."""

    spec_version: str
    generated_at: str
    source_tool: str
    policy: dict[str, bool]
    event_count: int
    field_count: int
    released_count: int
    redacted_count: int
    sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = {
            "spec_version": self.spec_version,
            "generated_at": self.generated_at,
            "source_tool": self.source_tool,
            "policy": dict(self.policy),
            "event_count": self.event_count,
            "field_count": self.field_count,
            "released_count": self.released_count,
            "redacted_count": self.redacted_count,
        }
        if self.sha256 is not None:
            data["sha256"] = self.sha256
        return data


@dataclass
class DisclosureReport:
    """Result of an external export: payload plus its attribution manifest."""

    external_records: list[dict[str, Any]]
    disclosures: list[FieldDisclosure]
    manifest: AttributionManifest
    canonical_payload: str = field(repr=False)

    def to_envelope(self) -> dict[str, Any]:
        """Full outbound document including the checksummed manifest."""
        envelope = {
            "records": self.external_records,
            "attribution": self.manifest.to_dict(),
        }
        envelope["attribution"]["sha256"] = self.manifest.sha256
        return envelope


def _jsonable(value: Any) -> Any:
    if isinstance(value, BxmlSub):
        return _jsonable(value.get())
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, (set, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _canonical_payload(records: Sequence[dict[str, Any]]) -> str:
    return json.dumps(list(records), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=_jsonable)


def _disclose_field(item: FieldProvenance, policy: DisclosurePolicy) -> FieldDisclosure:
    decision = policy.decide(item.origin)
    if decision == DisclosureDecision.RELEASE:
        released = _jsonable(item.value)
    else:
        released = policy.marker_for(item.origin).value
    return FieldDisclosure(
        name=item.name,
        origin=item.origin,
        container=item.container,
        decision=decision,
        released_value=released,
    )


def export_external(
    events: Sequence[SourcedEvent],
    policy: DisclosurePolicy | None = None,
    *,
    generated_at: datetime | None = None,
) -> DisclosureReport:
    """Produce the outbound, redacted file without mutating the source events.

    Returns a :class:`DisclosureReport`. The external record for each event only
    contains values whose origin the policy releases; withheld origins are
    represented by a marker so their presence and count remain auditable.
    """
    policy = policy or DisclosurePolicy.business_tags_only()
    timestamp = (generated_at or datetime.now(timezone.utc)).isoformat()

    external_records: list[dict[str, Any]] = []
    disclosures: list[FieldDisclosure] = []
    released = redacted = 0

    for event in events:
        record: dict[str, Any] = {"event_id": event.event_id, "provider": event.provider, "fields": {}}
        for item in event:
            disclosure = _disclose_field(item, policy)
            disclosures.append(disclosure)
            if disclosure.decision == DisclosureDecision.RELEASE:
                released += 1
            else:
                redacted += 1
            record["fields"][f"{item.origin.value}:{item.name}"] = disclosure.released_value
        external_records.append(record)

    canonical = _canonical_payload(external_records)
    checksum = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    manifest = AttributionManifest(
        spec_version=ATTRIBUTION_SPEC_VERSION,
        generated_at=timestamp,
        source_tool=DISSECT_ATTRIBUTION,
        policy={
            "release_provider": policy.release_provider,
            "release_template": policy.release_template,
            "release_record": policy.release_record,
        },
        event_count=len(events),
        field_count=len(disclosures),
        released_count=released,
        redacted_count=redacted,
        sha256=checksum,
    )

    return DisclosureReport(
        external_records=external_records,
        disclosures=disclosures,
        manifest=manifest,
        canonical_payload=canonical,
    )


def interpret_internal(events: Sequence[SourcedEvent]) -> list[dict[str, Any]]:
    """Produce the internal explanation, retaining every held value.

    Called after :func:`export_external` in the same process. It reads the
    original :class:`SourcedEvent` objects, so user names, raw descriptions and
    provider annotations stay available to the investigation team regardless of
    what was released externally.
    """
    internal_records: list[dict[str, Any]] = []
    for event in events:
        internal_records.append(
            {
                "event_id": event.event_id,
                "provider": event.provider,
                "fields": [
                    {
                        "name": item.name,
                        "origin": item.origin.value,
                        "container": item.container,
                        "value": _jsonable(item.value),
                    }
                    for item in event
                ],
            }
        )
    return internal_records


def verify_attribution(report: DisclosureReport) -> bool:
    """Recompute the payload checksum and compare it to the manifest value."""
    recomputed = hashlib.sha256(report.canonical_payload.encode("utf-8")).hexdigest()
    return recomputed == report.manifest.sha256


def render_redacted_value(origin: FieldOrigin, policy: DisclosurePolicy) -> str:
    """Expose the marker a withheld origin would be rendered with."""
    if policy.decide(origin) == DisclosureDecision.RELEASE:
        raise ValueError(f"Origin {origin.value} is released, not redacted")
    return policy.marker_for(origin).value


__all__ = (
    "AttributionManifest",
    "DisclosureReport",
    "FieldDisclosure",
    "export_external",
    "interpret_internal",
    "verify_attribution",
)
