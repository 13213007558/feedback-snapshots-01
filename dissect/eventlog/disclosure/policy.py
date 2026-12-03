"""Disclosure policy and field origins for offline event export."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class FieldOrigin(str, Enum):
    """Where an event field value was actually produced.

    The disclosure convention is selected per origin, never per field name, so a
    name that is reused across origins can still be treated differently.
    """

    PROVIDER = "provider"
    TEMPLATE = "template"
    RECORD = "record"


class DisclosureDecision(str, Enum):
    """The outcome of evaluating a single sourced field for disclosure."""

    RELEASE = "release"
    REDACT = "redact"


class RedactionMarker(str, Enum):
    """Stable, auditable placeholders written in place of a withheld value."""

    NOT_DISCLOSED = "<NOT-DISCLOSED>"
    INTERNAL_ONLY = "<INTERNAL-ONLY>"


@dataclass(frozen=True)
class DisclosurePolicy:
    """Per-origin disclosure convention.

    External experts are only shown business tags. The investigation team keeps
    the user name and the raw description, and may additionally be the only
    recipient approved for a provider annotation.

    Each flag grants release of *one* origin. Origins that are not granted are
    redacted rather than dropped, so the public record stays countable and the
    fact that a value was withheld is itself recorded.
    """

    release_provider: bool = False
    release_template: bool = True
    release_record: bool = False

    @classmethod
    def business_tags_only(cls) -> DisclosurePolicy:
        """Default external convention: only template business tags leave."""
        return cls(release_provider=False, release_template=True, release_record=False)

    @classmethod
    def provider_annotation_only(cls) -> DisclosurePolicy:
        """Strict convention: only the provider annotation is approved."""
        return cls(release_provider=True, release_template=False, release_record=False)

    @classmethod
    def full_internals(cls) -> DisclosurePolicy:
        """Internal convention: every origin is retained."""
        return cls(release_provider=True, release_template=True, release_record=True)

    def allows(self, origin: FieldOrigin) -> bool:
        """Return whether fields from ``origin`` may be released."""
        return {
            FieldOrigin.PROVIDER: self.release_provider,
            FieldOrigin.TEMPLATE: self.release_template,
            FieldOrigin.RECORD: self.release_record,
        }[origin]

    def decide(self, origin: FieldOrigin) -> DisclosureDecision:
        """Return the disclosure decision for a field from ``origin``."""
        return DisclosureDecision.RELEASE if self.allows(origin) else DisclosureDecision.REDACT

    def marker_for(self, origin: FieldOrigin) -> RedactionMarker:
        """Return the placeholder used when a field of ``origin`` is withheld."""
        if origin == FieldOrigin.PROVIDER:
            return RedactionMarker.INTERNAL_ONLY
        return RedactionMarker.NOT_DISCLOSED
