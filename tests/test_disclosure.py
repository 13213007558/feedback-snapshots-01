from __future__ import annotations

from datetime import datetime, timezone

import pytest

from dissect.eventlog.bxml.bxml import BxmlSub, BxmlTag, Template
from dissect.eventlog.disclosure import (
    DisclosureDecision,
    DisclosurePolicy,
    FieldOrigin,
    FieldProvenance,
    RedactionMarker,
    export_external,
    interpret_internal,
    verify_attribution,
)
from dissect.eventlog.disclosure.provenance import SourcedEvent, provenance_from_template

FIXED_TIME = datetime(2026, 12, 3, 0, 0, 0, tzinfo=timezone.utc)


def _sub(template: Template, sub_id: int, value: object) -> BxmlSub:
    substitution = BxmlSub(sub_id)
    substitution.set(value)
    template.add_sub(sub_id, substitution)
    return substitution


def _data_tag(template: Template, sub_id: int, name: str, value: object) -> BxmlTag:
    tag = BxmlTag("Data")
    tag.add_attributes({"Name": name})
    tag.add_children([_sub(template, sub_id, value)])
    return tag


def build_event_with_duplicate_note() -> SourcedEvent:
    """In-memory stand-in for a parsed event using the same Template interface.

    It deliberately contains a same-named ``Note`` field in both the provider
    (root template) and a nested child template, plus record-only user fields.
    """
    root = Template()
    system = BxmlTag("System")
    event_id = BxmlTag("EventID")
    event_id.add_children([_sub(root, 0, 4624)])
    provider_note = BxmlTag("Note")
    provider_note.add_children([_sub(root, 1, "PROVIDER ONLY ANNOTATION")])
    system.add_children([event_id, provider_note])
    root.element = BxmlTag("Event")
    root.element.add_children([system])
    root.create_map()

    nested = Template()
    event_data = BxmlTag("EventData")
    event_data.add_children(
        [
            _data_tag(nested, 0, "Note", "TEMPLATE BUSINESS TAG"),
            _data_tag(nested, 1, "SubjectUserName", "alice@corp.example"),
        ]
    )
    nested.element = BxmlTag("Event")
    nested.element.add_children([event_data])
    nested.create_map()
    root.add_child_template(nested)

    record_fields = [
        FieldProvenance("UserName", "alice@corp.example", FieldOrigin.RECORD, "record"),
        FieldProvenance("RawDescription", "raw operator description", FieldOrigin.RECORD, "record"),
    ]
    return provenance_from_template("4624", "Security", root, record_fields=record_fields)


def test_same_named_fields_keep_distinct_provenance() -> None:
    event = build_event_with_duplicate_note()

    notes = event.find("Note")
    assert len(notes) == 2
    assert {field.origin for field in notes} == {FieldOrigin.PROVIDER, FieldOrigin.TEMPLATE}
    assert {field.value for field in notes} == {"PROVIDER ONLY ANNOTATION", "TEMPLATE BUSINESS TAG"}
    assert {field.key for field in notes} == {
        (FieldOrigin.PROVIDER, "Note"),
        (FieldOrigin.TEMPLATE, "Note"),
    }


def test_native_flatten_collides_but_provenance_does_not() -> None:
    event = build_event_with_duplicate_note()

    # The native name-based map cannot represent both same-named values at once.
    # The provenance model keeps both, keyed by origin.
    assert len(event.find("Note")) == 2
    assert event.internal_value("UserName") == "alice@corp.example"


def test_external_export_releases_only_template_business_tags() -> None:
    event = build_event_with_duplicate_note()

    report = export_external([event], DisclosurePolicy.business_tags_only(), generated_at=FIXED_TIME)
    fields = report.external_records[0]["fields"]

    assert fields["template:Note"] == "TEMPLATE BUSINESS TAG"
    assert fields["template:SubjectUserName"] == "alice@corp.example"
    assert fields["provider:Note"] == RedactionMarker.INTERNAL_ONLY.value
    assert fields["provider:EventID"] == RedactionMarker.INTERNAL_ONLY.value
    assert fields["record:UserName"] == RedactionMarker.NOT_DISCLOSED.value
    assert fields["record:RawDescription"] == RedactionMarker.NOT_DISCLOSED.value

    assert report.manifest.released_count == 2
    assert report.manifest.redacted_count == 4
    assert report.manifest.event_count == 1
    assert report.manifest.field_count == 6


def test_provider_annotation_only_keeps_same_named_value_internal() -> None:
    event = build_event_with_duplicate_note()

    report = export_external([event], DisclosurePolicy.provider_annotation_only(), generated_at=FIXED_TIME)
    fields = report.external_records[0]["fields"]

    # Only the provider annotation is approved for release.
    assert fields["provider:Note"] == "PROVIDER ONLY ANNOTATION"
    assert fields["template:Note"] == RedactionMarker.NOT_DISCLOSED.value
    assert fields["record:UserName"] == RedactionMarker.NOT_DISCLOSED.value

    # The same-named template value is withheld externally but still held internally.
    internal = interpret_internal([event])
    internal_note_values = {
        (field["origin"], field["value"])
        for record in internal
        for field in record["fields"]
        if field["name"] == "Note"
    }
    assert internal_note_values == {
        ("provider", "PROVIDER ONLY ANNOTATION"),
        ("template", "TEMPLATE BUSINESS TAG"),
    }
    assert event.internal_value("RawDescription") == "raw operator description"


def test_export_does_not_mutate_source_event() -> None:
    event = build_event_with_duplicate_note()
    before = [(field.origin, field.name, field.value) for field in event]

    export_external([event], DisclosurePolicy.business_tags_only(), generated_at=FIXED_TIME)

    after = [(field.origin, field.name, field.value) for field in event]
    assert before == after
    assert all(not isinstance(field.value, str) or not field.value.startswith("<") for field in event)


def test_internal_interpretation_retains_every_origin() -> None:
    event = build_event_with_duplicate_note()
    export_external([event], DisclosurePolicy.business_tags_only(), generated_at=FIXED_TIME)

    internal = interpret_internal([event])[0]
    origins = {field["origin"] for field in internal["fields"]}
    assert origins == {FieldOrigin.PROVIDER.value, FieldOrigin.TEMPLATE.value, FieldOrigin.RECORD.value}

    by_name = {field["name"]: field["value"] for field in internal["fields"]}
    assert by_name["UserName"] == "alice@corp.example"
    assert by_name["RawDescription"] == "raw operator description"


def test_attribution_manifest_is_complete_and_verifiable() -> None:
    event = build_event_with_duplicate_note()
    report = export_external([event], DisclosurePolicy.business_tags_only(), generated_at=FIXED_TIME)

    assert verify_attribution(report) is True
    manifest = report.manifest
    assert manifest.spec_version == "1.0"
    assert manifest.generated_at == FIXED_TIME.isoformat()
    assert "dissect.eventlog" in manifest.source_tool
    assert manifest.policy == {
        "release_provider": False,
        "release_template": True,
        "release_record": False,
    }

    decisions = {(d.origin, d.name): d.decision for d in report.disclosures}
    assert decisions[(FieldOrigin.TEMPLATE, "Note")] == DisclosureDecision.RELEASE
    assert decisions[(FieldOrigin.PROVIDER, "Note")] == DisclosureDecision.REDACT
    assert decisions[(FieldOrigin.RECORD, "UserName")] == DisclosureDecision.REDACT


def test_attribution_detects_tampering() -> None:
    event = build_event_with_duplicate_note()
    report = export_external([event], DisclosurePolicy.business_tags_only(), generated_at=FIXED_TIME)
    report.canonical_payload = report.canonical_payload.replace("TEMPLATE BUSINESS TAG", "TAMPERED")
    assert verify_attribution(report) is False


def test_full_internals_policy_releases_everything() -> None:
    event = build_event_with_duplicate_note()
    report = export_external([event], DisclosurePolicy.full_internals(), generated_at=FIXED_TIME)
    fields = report.external_records[0]["fields"]

    assert fields["provider:Note"] == "PROVIDER ONLY ANNOTATION"
    assert fields["template:Note"] == "TEMPLATE BUSINESS TAG"
    assert fields["record:UserName"] == "alice@corp.example"
    assert report.manifest.redacted_count == 0
    assert report.manifest.released_count == 6


def test_multiple_events_are_counted_independently() -> None:
    first = build_event_with_duplicate_note()
    second = build_event_with_duplicate_note()
    report = export_external([first, second], generated_at=FIXED_TIME)

    assert report.manifest.event_count == 2
    assert report.manifest.field_count == 12
    assert len(report.external_records) == 2
    assert verify_attribution(report) is True


def test_sourced_event_missing_name_raises() -> None:
    event = build_event_with_duplicate_note()
    with pytest.raises(KeyError):
        event.internal_value("DoesNotExist")


def test_complex_values_serialize_in_external_payload() -> None:
    event = SourcedEvent(event_id="7", provider="TestAppX")
    event.add(FieldProvenance("When", FIXED_TIME, FieldOrigin.TEMPLATE, "record"))
    event.add(FieldProvenance("Messages", ["first", "second"], FieldOrigin.TEMPLATE, "record"))
    nested_sub = BxmlSub(9)
    nested_sub.set("held-inside-sub")
    event.add(FieldProvenance("Wrapped", nested_sub, FieldOrigin.TEMPLATE, "record"))
    event.add(FieldProvenance("Blob", b"\x00\x01\x02", FieldOrigin.RECORD, "record"))

    report = export_external([event], DisclosurePolicy.full_internals(), generated_at=FIXED_TIME)
    fields = report.external_records[0]["fields"]

    assert fields["template:When"] == FIXED_TIME.isoformat()
    assert fields["template:Messages"] == ["first", "second"]
    assert fields["template:Wrapped"] == "held-inside-sub"
    assert fields["record:Blob"] == "000102"
    assert verify_attribution(report) is True
