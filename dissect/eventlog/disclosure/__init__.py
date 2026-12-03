"""Disclosure-aware offline export of Windows event records.

Windows events can carry the *same* field name from more than one origin. The
three origins modelled here are:

* :class:`FieldOrigin.PROVIDER`  - fields filled from the provider/manifest
  (WEVT) metadata, e.g. the annotated ``Note`` on a provider definition.
* :class:`FieldOrigin.TEMPLATE`  - substitution values stored inside an event
  template, including a *nested* (child) template.
* :class:`FieldOrigin.RECORD`    - values carried by the event record itself
  such as the user name and the raw event description.

A naive name based flatten (``Template.as_map``) silently overwrites one
same-named value with another. This module therefore keeps every value keyed by
its ``(origin, name)`` so the provenance is never lost, and applies a separate
disclosure decision per origin.
"""

from __future__ import annotations

from dissect.eventlog.disclosure.policy import (
    DisclosureDecision,
    DisclosurePolicy,
    FieldOrigin,
    RedactionMarker,
)
from dissect.eventlog.disclosure.provenance import FieldProvenance, SourcedEvent
from dissect.eventlog.disclosure.export import (
    AttributionManifest,
    DisclosureReport,
    export_external,
    interpret_internal,
    verify_attribution,
)

__all__ = (
    "AttributionManifest",
    "DisclosureDecision",
    "DisclosurePolicy",
    "DisclosureReport",
    "FieldOrigin",
    "FieldProvenance",
    "RedactionMarker",
    "SourcedEvent",
    "export_external",
    "interpret_internal",
    "verify_attribution",
)
