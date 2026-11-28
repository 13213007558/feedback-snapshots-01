import base64
import json

import pytest

from pydicom import Dataset
from pydicom.bulkdata import (
    BulkDataError,
    BulkDataPolicy,
    BulkDataRead,
    BulkDataWrite,
    InMemoryBulkDataStore,
    from_json,
    to_json_dict,
)

PIXEL = b"\xaa" * 2048
SHARED = b"\xbb" * 2048  # same value used at two different field locations
SMALL = b"\xcc" * 16  # below the bulk data threshold


def example_dataset():
    """Nested sequences and equal-sized/equal-valued binary fields."""
    ds = Dataset()
    ds.add_new(0x00100010, "PN", "Doe^John")
    ds.add_new(0x7FE00010, "OB", PIXEL)
    ds.add_new(0x00090001, "OB", SMALL)

    inner = Dataset()
    inner.add_new(0x7FE00010, "OB", SHARED)
    item0 = Dataset()
    item0.add_new(0x0040A730, "SQ", [inner])
    item1 = Dataset()
    item1.add_new(0x7FE00010, "OB", SHARED)
    ds.add_new(0x0040A730, "SQ", [item0, item1])
    return ds


@pytest.fixture
def policy():
    # Approve the top-level pixel data and the doubly-nested field;
    # the same value in the outer sequence item is NOT approved
    return BulkDataPolicy(allowed_paths=["7FE00010", "0040A730/0040A730/7FE00010"])


@pytest.fixture
def store():
    return InMemoryBulkDataStore()


def nested_outer(doc):
    return doc["0040A730"]["Value"][1]["7FE00010"]


def nested_inner(doc):
    return doc["0040A730"]["Value"][0]["0040A730"]["Value"][0]["7FE00010"]


class TestPolicyControlledExport:
    def test_policy_applies_by_field_ownership(self, store, policy):
        doc = to_json_dict(example_dataset(), store, policy)

        assert store.approved_version == 1
        # approved top-level field is externalized
        assert doc["7FE00010"]["BulkDataURI"] == "bulkdata://v1/7FE00010"
        # approved doubly-nested field is externalized
        assert (
            nested_inner(doc)["BulkDataURI"]
            == "bulkdata://v1/0040A730[0]/0040A730[0]/7FE00010"
        )
        # the SAME value at a non-approved location stays inline
        assert "BulkDataURI" not in nested_outer(doc)
        assert base64.b64decode(nested_outer(doc)["InlineBinary"]) == SHARED
        # below-threshold field stays inline even though OB
        assert base64.b64decode(doc["00090001"]["InlineBinary"]) == SMALL

    def test_external_writes_are_recorded(self, store, policy):
        to_json_dict(example_dataset(), store, policy)

        assert store.writes == [
            BulkDataWrite(1, "0040A730[0]/0040A730[0]/7FE00010", 2048),
            BulkDataWrite(1, "7FE00010", 2048),
        ]

    def test_equal_values_get_independent_references(self, store):
        policy = BulkDataPolicy(
            allowed_paths=[
                "0040A730/0040A730/7FE00010",
                "0040A730/7FE00010",
            ]
        )
        doc = to_json_dict(example_dataset(), store, policy)

        uri_inner = nested_inner(doc)["BulkDataURI"]
        uri_outer = nested_outer(doc)["BulkDataURI"]
        assert uri_inner != uri_outer
        # no content-based dedup: one staged write per approved field
        assert len(store.writes) == 2
        assert store.read_uri(uri_inner) == SHARED
        assert store.read_uri(uri_outer) == SHARED

    def test_predicate_policy(self, store):
        policy = BulkDataPolicy(
            predicate=lambda path, elem: path.endswith("7FE00010") and "[" not in path
        )
        doc = to_json_dict(example_dataset(), store, policy)
        assert doc["7FE00010"]["BulkDataURI"] == "bulkdata://v1/7FE00010"
        assert "BulkDataURI" not in nested_outer(doc)


class TestReadBack:
    def test_read_back_records_approved_versions(self, store, policy):
        doc = to_json_dict(example_dataset(), store, policy)
        # downstream only ever receives the serialized approved document
        ds = from_json(json.dumps(doc), store)

        assert ds[0x7FE00010].value == PIXEL
        inner = ds[0x0040A730].value[0][0x0040A730].value[0]
        assert inner[0x7FE00010].value == SHARED
        # the inline copy of the same value round-trips untouched
        assert ds[0x0040A730].value[1][0x7FE00010].value == SHARED

        assert store.reads == [
            BulkDataRead(1, "0040A730[0]/0040A730[0]/7FE00010", 2048),
            BulkDataRead(1, "7FE00010", 2048),
        ]

    def test_unapproved_version_is_rejected(self, store, policy):
        doc = to_json_dict(example_dataset(), store, policy)
        nested_inner(doc)["BulkDataURI"] = (
            "bulkdata://v2/0040A730[0]/0040A730[0]/7FE00010"
        )

        with pytest.raises(BulkDataError, match="approved output"):
            from_json(doc, store)
        assert store.reads == []

    def test_unknown_field_reference_is_rejected(self, store, policy):
        doc = to_json_dict(example_dataset(), store, policy)
        doc["7FE00010"]["BulkDataURI"] = "bulkdata://v1/0040A730/7FE00010"

        with pytest.raises(BulkDataError, match="no approved field"):
            from_json(doc, store)


class FailingStore(InMemoryBulkDataStore):
    """Store whose bulk data callback fails on the Nth write call."""

    def __init__(self, fail_on_call):
        super().__init__()
        self.fail_on_call = fail_on_call
        self.calls = 0

    def write(self, version, path, data):
        self.calls += 1
        if self.calls == self.fail_on_call:
            raise RuntimeError("bulk data sink unavailable")
        return super().write(version, path, data)


class TestLateCallbackFailure:
    def test_failed_export_keeps_previous_approved_output(self, policy):
        # two writes of the first export succeed; the second export
        # stages one write, then the sink fails a step later
        store = FailingStore(fail_on_call=4)
        approved_doc = to_json_dict(example_dataset(), store, policy)
        assert store.approved_version == 1

        with pytest.raises(BulkDataError, match="version 2 failed"):
            to_json_dict(example_dataset(), store, policy)

        # the failed export is not visible downstream: version 1 stands
        assert store.approved_version == 1
        # the failed write attempt was still audited
        assert store.writes[-1] == BulkDataWrite(
            2, "0040A730[0]/0040A730[0]/7FE00010", 2048
        )
        # the staged reference of the failed output cannot be resolved
        with pytest.raises(BulkDataError, match="approved output"):
            store.read_uri("bulkdata://v2/0040A730[0]/0040A730[0]/7FE00010")

        # downstream still sees the previously approved document
        ds = from_json(json.dumps(approved_doc), store)
        assert ds[0x7FE00010].value == PIXEL
        assert all(read.version == 1 for read in store.reads)

    def test_failure_leaves_store_reusable(self, store, policy):
        store = FailingStore(fail_on_call=1)
        with pytest.raises(BulkDataError):
            to_json_dict(example_dataset(), store, policy)
        assert store.approved_version == 0

        store.fail_on_call = -1  # sink recovers
        doc = to_json_dict(example_dataset(), store, policy)
        assert store.approved_version == 1
        assert from_json(doc, store)[0x7FE00010].value == PIXEL
