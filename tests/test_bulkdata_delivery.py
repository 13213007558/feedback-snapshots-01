# Copyright 2008-2021 pydicom authors. See LICENSE file for details.
"""Acceptance tests for policy-gated bulk data delivery.

The scenario models an imaging backend that hands out de-identified DICOM
JSON: large binary elements are moved to an external bulk data area and the
JSON document references them through ``BulkDataURI``.  The checks below
record every external write and read-back and verify that the field policy
works by actual field location (not value), that references carry their
approved output/version, and that a callback failing late leaves the
downstream document without dangling references.
"""

import json

import pytest

from pydicom.dataelem import DataElement
from pydicom.dataset import Dataset
from pydicom.sequence import Sequence
from pydicom.util.bulkdata import (
    ApprovedBulkReader,
    ApprovedBulkWriter,
    BulkDataApprovalError,
    BulkDataPolicy,
    InMemoryBulkStore,
)

# Field tags used inside the de-identified example dataset.
TAG_A = 0x00231001
TAG_B = 0x00231002
TAG_C = 0x00231003
SQ_NESTED = 0x00232001
SQ_OTHER = 0x00232002
SQ_INNER = 0x00232003

TAG_A_HEX = "00231001"
TAG_B_HEX = "00231002"
TAG_C_HEX = "00231003"
SQ_NESTED_HEX = "00232001"
SQ_OTHER_HEX = "00232002"
SQ_INNER_HEX = "00232003"

# Equal-sized payloads; two of them are byte-identical to prove that policy
# decisions follow field attribution rather than value.
PAYLOAD_A = bytes(range(32))
PAYLOAD_B = bytes(range(32))
PAYLOAD_C = bytes(range(1, 33))
BULK_THRESHOLD = 8


def _sequence_item() -> Dataset:
    item = Dataset()
    item.add(DataElement(TAG_A, "OB", PAYLOAD_A))
    item.add(DataElement(TAG_B, "OB", PAYLOAD_B))
    item.add(DataElement(TAG_C, "OB", PAYLOAD_C))
    return item


def _example_dataset() -> Dataset:
    nested_item = _sequence_item()
    inner_item = Dataset()
    inner_item.add(DataElement(TAG_A, "OB", PAYLOAD_A))
    nested_item.add(DataElement(SQ_INNER, "SQ", Sequence([inner_item])))

    dataset = Dataset()
    dataset.PatientName = "ANON^PATIENT"
    dataset.add(DataElement(SQ_NESTED, "SQ", Sequence([nested_item])))
    dataset.add(DataElement(SQ_OTHER, "SQ", Sequence([_sequence_item()])))
    return dataset


def _writer(
    store: InMemoryBulkStore,
    policy: BulkDataPolicy,
    output_id: str = "delivery-1",
    version: int = 7,
) -> ApprovedBulkWriter:
    return ApprovedBulkWriter(
        store,
        policy,
        output_id=output_id,
        version=version,
        bulk_data_threshold=BULK_THRESHOLD,
    )


class TestPolicyByFieldAttribution:
    def test_nested_sequences_and_equal_sized_fields(self) -> None:
        store = InMemoryBulkStore()
        policy = BulkDataPolicy(
            (SQ_NESTED, TAG_A),
            (SQ_NESTED, SQ_INNER, TAG_A),
            (SQ_OTHER, TAG_C),
        )
        document = _writer(store, policy).write_dataset(_example_dataset())

        nested = document[SQ_NESTED_HEX]["Value"][0]
        other = document[SQ_OTHER_HEX]["Value"][0]
        inner = nested[SQ_INNER_HEX]["Value"][0]

        # Approved fields become bulk references ...
        assert "BulkDataURI" in nested[TAG_A_HEX]
        assert "BulkDataURI" in inner[TAG_A_HEX]
        assert "BulkDataURI" in other[TAG_C_HEX]
        # ... while the equal-sized, non-approved fields stay inline.  This
        # includes the byte-identical value in the sibling sequence.
        assert "InlineBinary" in nested[TAG_B_HEX]
        assert "InlineBinary" in nested[TAG_C_HEX]
        assert "InlineBinary" in other[TAG_A_HEX]
        assert "InlineBinary" in other[TAG_B_HEX]

        # Every external write is recorded with its actual field path.
        paths = [record.path for record in store.writes]
        assert paths == [
            (SQ_NESTED_HEX, TAG_A_HEX),
            (SQ_NESTED_HEX, SQ_INNER_HEX, TAG_A_HEX),
            (SQ_OTHER_HEX, TAG_C_HEX),
        ]
        assert all(record.committed for record in store.writes)
        assert {record.output_id for record in store.writes} == {"delivery-1"}
        assert {record.version for record in store.writes} == {7}
        assert {record.size for record in store.writes} == {32}

        # Equal values do not share storage: attribution is per field.
        keys = {store.parse_uri(record.uri)[2] for record in store.writes}
        assert len(keys) == 3

    def test_unapproved_identical_value_remains_inline(self) -> None:
        store = InMemoryBulkStore()
        policy = BulkDataPolicy((SQ_NESTED, TAG_A))
        document = _writer(store, policy).write_dataset(_example_dataset())

        nested = document[SQ_NESTED_HEX]["Value"][0]
        other = document[SQ_OTHER_HEX]["Value"][0]
        assert "BulkDataURI" in nested[TAG_A_HEX]
        assert "InlineBinary" in other[TAG_A_HEX]
        assert len(store.writes) == 1
        assert store.writes[0].path == (SQ_NESTED_HEX, TAG_A_HEX)


class TestReadBackWithProvenance:
    def test_reads_are_logged_and_round_trip(self) -> None:
        store = InMemoryBulkStore()
        policy = BulkDataPolicy((SQ_NESTED, TAG_A), (SQ_OTHER, TAG_C))
        document = _writer(store, policy).write_dataset(_example_dataset())
        reader = ApprovedBulkReader(store, {"delivery-1": {7}})

        restored = Dataset().from_json(json.dumps(document), reader)

        nested = restored[SQ_NESTED][0]
        other = restored[SQ_OTHER][0]
        assert nested[TAG_A].value == PAYLOAD_A
        assert nested[TAG_B].value == PAYLOAD_B
        assert other[TAG_C].value == PAYLOAD_C

        assert len(store.reads) == 2
        assert [record.output_id for record in store.reads] == [
            "delivery-1",
            "delivery-1",
        ]
        assert {record.version for record in store.reads} == {7}
        assert {record.size for record in store.reads} == {32}
        recorded_uris = {record.uri for record in store.reads}
        document_uris = {
            document[SQ_NESTED_HEX]["Value"][0][TAG_A_HEX]["BulkDataURI"],
            document[SQ_OTHER_HEX]["Value"][0][TAG_C_HEX]["BulkDataURI"],
        }
        assert recorded_uris == document_uris

    def test_reference_from_other_output_is_rejected(self) -> None:
        store = InMemoryBulkStore()
        policy = BulkDataPolicy((SQ_NESTED, TAG_A))
        document = _writer(store, policy).write_dataset(_example_dataset())

        # This reader only approved a different output.
        reader = ApprovedBulkReader(store, {"other-delivery": {7}})
        with pytest.raises(BulkDataApprovalError, match="not an approved"):
            Dataset().from_json(json.dumps(document), reader)
        assert store.reads == []

    def test_wrong_reference_version_is_rejected(self) -> None:
        store = InMemoryBulkStore()
        policy = BulkDataPolicy((SQ_NESTED, TAG_A))
        document = _writer(store, policy).write_dataset(_example_dataset())
        uri = document[SQ_NESTED_HEX]["Value"][0][TAG_A_HEX]["BulkDataURI"]

        # Pin the reader to an older version of the same output.
        reader = ApprovedBulkReader(store, {"delivery-1": 6})
        with pytest.raises(BulkDataApprovalError, match="Version 7"):
            reader("00231001", "OB", uri)
        assert store.reads == []

        # A tampered URI pointing at another version cannot be resolved.
        tampered = uri.replace("/v7/", "//v6/")
        with pytest.raises(BulkDataApprovalError, match="Malformed"):
            reader("00231001", "OB", tampered)

    def test_uncommitted_reference_is_rejected(self) -> None:
        store = InMemoryBulkStore()
        staged_uri = store.stage(
            PAYLOAD_A, "delivery-1", 7, (SQ_NESTED, TAG_A), TAG_A_HEX, "OB"
        )
        reader = ApprovedBulkReader(store, {"delivery-1": None})
        with pytest.raises(BulkDataApprovalError, match="not committed"):
            reader(TAG_A_HEX, "OB", staged_uri)


class TestLateCallbackFailure:
    def test_failing_write_falls_back_to_inline_document(self) -> None:
        class FailingStore(InMemoryBulkStore):
            def __init__(self) -> None:
                super().__init__()
                self.calls = 0

            def stage(self, data, output_id, version, path, tag, vr):
                self.calls += 1
                if self.calls == 2:
                    # The first external write succeeded; a later one fails.
                    raise RuntimeError("bulk callback unavailable")
                return super().stage(data, output_id, version, path, tag, vr)

        store = FailingStore()
        policy = BulkDataPolicy(
            (SQ_NESTED, TAG_A),
            (SQ_NESTED, SQ_INNER, TAG_A),
            (SQ_OTHER, TAG_C),
        )
        document = _writer(store, policy).write_dataset(_example_dataset())

        nested = document[SQ_NESTED_HEX]["Value"][0]
        inner = nested[SQ_INNER_HEX]["Value"][0]
        other = document[SQ_OTHER_HEX]["Value"][0]

        # The failed element is delivered inline; no dangling URI is left.
        assert "InlineBinary" in inner[TAG_A_HEX]
        # The other approved fields are still externalized and every URI in
        # the delivered document points at a committed object.
        assert "BulkDataURI" in nested[TAG_A_HEX]
        assert "BulkDataURI" in other[TAG_C_HEX]
        serialized = json.dumps(document)
        assert all(record.committed for record in store.writes)

        # The downstream document is fully readable: two external reads and
        # the failed value restored from its inline fallback.
        reader = ApprovedBulkReader(store, {"delivery-1": None})
        restored = Dataset().from_json(serialized, reader)
        assert len(store.reads) == 2
        nested = restored[SQ_NESTED][0]
        other = restored[SQ_OTHER][0]
        assert nested[TAG_A].value == PAYLOAD_A
        assert nested[SQ_INNER][0][TAG_A].value == PAYLOAD_A
        assert other[TAG_C].value == PAYLOAD_C
        assert [record.path for record in store.writes] == [
            (SQ_NESTED_HEX, TAG_A_HEX),
            (SQ_OTHER_HEX, TAG_C_HEX),
        ]

    def test_commit_failure_rolls_back_every_reference(self) -> None:
        class CommitFailingStore(InMemoryBulkStore):
            def commit(self, output_id: str, version: int) -> None:
                raise RuntimeError("approval rejected")

        store = CommitFailingStore()
        policy = BulkDataPolicy((SQ_NESTED, TAG_A), (SQ_OTHER, TAG_C))
        with pytest.raises(RuntimeError, match="approval rejected"):
            _writer(store, policy).write_dataset(_example_dataset())

        # All staged objects are gone, so their URIs can never resolve.
        assert len(store.writes) == 2
        assert all(not record.committed for record in store.writes)
        reader = ApprovedBulkReader(store, {"delivery-1": None})
        for record in store.writes:
            with pytest.raises(BulkDataApprovalError, match="Unknown"):
                reader(TAG_A_HEX, "OB", record.uri)
