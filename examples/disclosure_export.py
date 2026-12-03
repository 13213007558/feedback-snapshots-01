"""Offline disclosure export demo.

Builds an in-memory event (the same Template/BxmlSub interface the parsers
produce) containing a same-named ``Note`` field from both the provider and a
nested template, then:

1. writes the outbound, redacted file first, and
2. produces the internal interpretation in the same process afterwards.

Run with: ``python examples/disclosure_export.py``
"""

from __future__ import annotations

import json

from dissect.eventlog.bxml.bxml import BxmlSub, BxmlTag, Template
from dissect.eventlog.disclosure import (
    DisclosurePolicy,
    FieldOrigin,
    FieldProvenance,
    export_external,
    interpret_internal,
    verify_attribution,
)
from dissect.eventlog.disclosure.provenance import provenance_from_template


def _sub(template: Template, sub_id: int, value: object) -> BxmlSub:
    substitution = BxmlSub(sub_id)
    substitution.set(value)
    template.add_sub(sub_id, substitution)
    return substitution


def _data(template: Template, sub_id: int, name: str, value: object) -> BxmlTag:
    tag = BxmlTag("Data")
    tag.add_attributes({"Name": name})
    tag.add_children([_sub(template, sub_id, value)])
    return tag


def build_event() -> object:
    root = Template()
    provider_note = BxmlTag("Note")
    provider_note.add_children([_sub(root, 0, "PROVIDER ONLY ANNOTATION")])
    root.element = BxmlTag("Event")
    root.element.add_children([provider_note])
    root.create_map()

    nested = Template()
    event_data = BxmlTag("EventData")
    event_data.add_children([_data(nested, 0, "Note", "TEMPLATE BUSINESS TAG")])
    nested.element = BxmlTag("Event")
    nested.element.add_children([event_data])
    nested.create_map()
    root.add_child_template(nested)

    record_fields = [
        FieldProvenance("UserName", "alice@corp.example", FieldOrigin.RECORD, "record"),
        FieldProvenance("RawDescription", "raw operator description", FieldOrigin.RECORD, "record"),
    ]
    return provenance_from_template("4624", "Security", root, record_fields=record_fields)


def main() -> None:
    event = build_event()

    # 1. Outbound file first: external experts only get template business tags.
    report = export_external([event], DisclosurePolicy.business_tags_only())
    print("=== external file ===")
    print(json.dumps(report.to_envelope(), indent=2, ensure_ascii=False))
    print("attribution checksum valid:", verify_attribution(report))

    # 2. Internal interpretation afterwards, same process: all values retained.
    internal = interpret_internal([event])
    print("=== internal interpretation ===")
    print(json.dumps(internal, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
