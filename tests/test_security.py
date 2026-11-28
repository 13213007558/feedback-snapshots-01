# Copyright 2008-2025 pydicom authors. See LICENSE file for details.
"""Tests for the pydicom.security module and level-aware derivation entries."""

import os
from pathlib import Path
from unittest.mock import patch

import pytest

try:
    import numpy as np

    HAVE_NP = True
except ImportError:
    HAVE_NP = False

from pydicom import dcmread, dcmwrite, filewriter, security
from pydicom.dataset import Dataset, FileMetaDataset
from pydicom.security import (
    LEVEL_PROVENANCE_TAG,
    LEVEL_TAG,
    LevelApprovalError,
    LevelPolicy,
    LevelPolicyError,
    LevelRecord,
    ReleaseApproval,
)
from pydicom.uid import (
    ExplicitVRLittleEndian,
    RLELossless,
    SecondaryCaptureImageStorage,
)

PIXELS = np.array([[1, 2], [3, 4]], dtype=np.uint8)


def make_dataset(instance_uid="2.25.1", level="RESTRICTED"):
    ds = Dataset()
    ds.file_meta = FileMetaDataset()
    ds.SOPClassUID = SecondaryCaptureImageStorage
    ds.SOPInstanceUID = instance_uid
    ds.set_pixel_data(PIXELS, "MONOCHROME2", 8, generate_instance_uid=False)
    if level is not None:
        security.assign_level(ds, level)

    return ds


def write_synthetic(path, *, compressed, level="RESTRICTED"):
    ds = make_dataset(level=level)
    if compressed:
        ds.compress(RLELossless, generate_instance_uid=False)
    dcmwrite(path, ds, enforce_file_format=True)

    return ds


def read_delivered(path, syntax):
    ds = dcmread(path)
    assert Path(path).read_bytes()[128:132] == b"DICM"
    assert ds.file_meta.TransferSyntaxUID == syntax
    assert ds.file_meta.MediaStorageSOPInstanceUID == ds.SOPInstanceUID

    return ds


class TestLevelPolicy:
    def test_order_and_downgrade(self):
        policy = LevelPolicy(("public", "internal", "restricted"))
        assert policy.levels == ("PUBLIC", "INTERNAL", "RESTRICTED")
        assert policy.is_downgrade("RESTRICTED", "PUBLIC") is True
        assert policy.is_downgrade("PUBLIC", "RESTRICTED") is False
        assert policy.rank("internal") == 1

    def test_unknown_level_cannot_be_ordered(self):
        policy = LevelPolicy()
        assert policy.is_downgrade("RESTRICTED", "MYSTERY") is None
        assert policy.rank("MYSTERY") is None
        assert policy.is_valid("PUBLIC") is True

    def test_invalid_policies_raise(self):
        with pytest.raises(ValueError, match="at least one non-empty"):
            LevelPolicy(())
        with pytest.raises(ValueError, match="at least one non-empty"):
            LevelPolicy(("PUBLIC", ""))
        with pytest.raises(ValueError, match="duplicate"):
            LevelPolicy(("public", "PUBLIC"))

    def test_normalize_keeps_unknown_labels(self):
        policy = LevelPolicy()
        assert policy.normalize(" public ") == "PUBLIC"
        assert policy.normalize("Custom") == "Custom"


class TestReleaseApproval:
    def test_requires_target_and_approver(self):
        with pytest.raises(ValueError, match="'target'"):
            ReleaseApproval(target="", approver="bot")
        with pytest.raises(ValueError, match="'approver'"):
            ReleaseApproval(target="PUBLIC", approver=" ")

    def test_bind_returns_new_approval(self):
        approval = ReleaseApproval(target="PUBLIC", approver="bot")
        bound = approval.bind("2.25.100")
        assert bound.sop_instance_uid == "2.25.100"
        assert approval.sop_instance_uid is None


class TestLevelRecord:
    def test_from_dataset_without_element_is_none(self):
        assert LevelRecord.from_dataset(Dataset()) is None

    def test_empty_element_is_none(self):
        ds = Dataset()
        ds.add_new(LEVEL_TAG, "LO", "")
        assert LevelRecord.from_dataset(ds) is None

    def test_derived_without_approval_carries_level(self):
        record = LevelRecord(level="RESTRICTED", source_level="RESTRICTED")
        derived = record.derived(instance_uid="2.25.2")
        assert derived.level == "RESTRICTED"
        assert derived.source_level == "RESTRICTED"
        assert derived.origin_level == "RESTRICTED"
        assert derived.instance_uid == "2.25.2"

    def test_derived_with_approval_changes_level(self):
        record = LevelRecord(
            level="RESTRICTED", source_level="RESTRICTED", instance_uid="2.25.1"
        )
        approval = ReleaseApproval(target="PUBLIC", approver="bot", reference="A-1")
        derived = record.derived(instance_uid="2.25.2", approval=approval)
        assert derived.level == "PUBLIC"
        assert derived.source_level == "RESTRICTED"
        assert derived.origin_level == "RESTRICTED"
        assert derived.approval is not None
        assert derived.approval.sop_instance_uid == "2.25.2"

    def test_approval_for_wrong_current_level_rejected(self):
        record = LevelRecord(level="RESTRICTED", source_level="RESTRICTED")
        approval = ReleaseApproval(
            target="PUBLIC", approver="bot", current="INTERNAL"
        )
        with pytest.raises(LevelApprovalError, match="source object has level"):
            record.derived(instance_uid="2.25.2", approval=approval)

    def test_approval_requires_existing_level(self):
        record = LevelRecord(level=None, source_level=None)
        approval = ReleaseApproval(target="PUBLIC", approver="bot")
        with pytest.raises(LevelApprovalError, match="no recorded classification"):
            record.derived(instance_uid="2.25.2", approval=approval)

    def test_relabel_requires_new_instance_uid(self):
        record = LevelRecord(
            level="RESTRICTED",
            source_level="RESTRICTED",
            source_instance_uid="2.25.1",
            instance_uid="2.25.1",
        )
        approval = ReleaseApproval(target="PUBLIC", approver="bot")
        with pytest.raises(LevelApprovalError, match="new SOP Instance UID"):
            record.derived(instance_uid="2.25.1", approval=approval)

    def test_approval_bound_to_other_uid_rejected(self):
        record = LevelRecord(level="RESTRICTED", source_level="RESTRICTED")
        approval = ReleaseApproval(
            target="PUBLIC", approver="bot", sop_instance_uid="2.25.999"
        )
        with pytest.raises(LevelApprovalError, match="bound to SOP Instance UID"):
            record.derived(instance_uid="2.25.2", approval=approval)

    def test_provenance_round_trip(self):
        record = LevelRecord(
            level="PUBLIC",
            source_level="RESTRICTED",
            origin_level="RESTRICTED",
            source_instance_uid="2.25.1",
            instance_uid="2.25.2",
            approval=ReleaseApproval(
                target="PUBLIC",
                approver="bot",
                reference="A-1",
                sop_instance_uid="2.25.2",
            ),
        )
        ds = Dataset()
        ds.SOPInstanceUID = "2.25.2"
        security.assign_level(ds, "RESTRICTED")
        ds[security.LEVEL_TAG].value = "PUBLIC"
        ds.add_new(
            LEVEL_PROVENANCE_TAG,
            "UT",
            __import__("json").dumps(record.to_provenance()),
        )

        restored = LevelRecord.from_dataset(ds)
        assert restored.level == "PUBLIC"
        assert restored.source_level == "RESTRICTED"
        assert restored.origin_level == "RESTRICTED"
        assert restored.source_instance_uid == "2.25.1"
        assert restored.approval.approver == "bot"
        assert restored.approval.reference == "A-1"


class TestLevelAssignment:
    def test_assign_and_get(self):
        ds = Dataset()
        ds.SOPInstanceUID = "2.25.1"
        security.assign_level(ds, " restricted ")
        assert security.get_level(ds) == "RESTRICTED"
        assert ds[LEVEL_TAG].value == "RESTRICTED"
        assert ds[security.LEVEL_CREATOR_TAG].value == security.LEVEL_CREATOR

    def test_assign_same_level_is_idempotent(self):
        ds = Dataset()
        security.assign_level(ds, "RESTRICTED")
        security.assign_level(ds, "restricted")
        assert security.get_level(ds) == "RESTRICTED"

    def test_assign_changed_level_requires_approval(self):
        ds = Dataset()
        security.assign_level(ds, "RESTRICTED")
        with pytest.raises(LevelPolicyError, match="requires a release approval"):
            security.assign_level(ds, "PUBLIC")

    def test_assign_empty_level_rejected(self):
        with pytest.raises(LevelPolicyError, match="must not be empty"):
            security.assign_level(Dataset(), " ")

    def test_set_level_alias(self):
        ds = Dataset()
        security.set_level(ds, "INTERNAL")
        assert security.get_level(ds) == "INTERNAL"

    def test_apply_derived_without_level_is_none(self):
        ds = Dataset()
        assert security.apply_derived_record(ds) is None

    def test_apply_derived_approval_without_level_raises(self):
        approval = ReleaseApproval(target="PUBLIC", approver="bot")
        with pytest.raises(LevelApprovalError, match="no recorded classification"):
            security.apply_derived_record(Dataset(), approval=approval)

    def test_direct_element_edit_detected_on_write(self, tmp_path):
        ds = make_dataset()
        ds[LEVEL_TAG].value = "PUBLIC"
        with pytest.raises(LevelPolicyError, match="does not match"):
            dcmwrite(tmp_path / "out.dcm", ds, enforce_file_format=True)

        assert not (tmp_path / "out.dcm").exists()


class TestPendingApprovals:
    def setup_method(self):
        security.clear_pending_approvals()

    def teardown_method(self):
        security.clear_pending_approvals()

    def test_resolve_consumes_once(self):
        approval = security.approve_release(target="PUBLIC", approver="bot")
        assert security.resolve_approval(None) is approval
        assert security.resolve_approval(None) is None

    def test_explicit_approval_does_not_consume_pending(self):
        pending = security.approve_release(target="PUBLIC", approver="bot")
        other = ReleaseApproval(target="INTERNAL", approver="bot")
        assert security.resolve_approval(other) is other
        assert security.take_pending_approval() is pending

    def test_released_context_discards_unused_approval(self):
        with security.released(target="PUBLIC", approver="bot"):
            pass

        assert security.take_pending_approval() is None

    def test_requires_target_and_approver(self):
        with pytest.raises(TypeError, match="'target' and 'approver'"):
            security.approve_release()


@pytest.mark.skipif(not HAVE_NP, reason="Numpy is not available")
class TestDerivedEntries:
    """The derivation entries carry the level, and approvals can change it."""

    def test_compress_without_approval_preserves_level(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=False)
        before = source.read_bytes()

        ds = dcmread(source)
        original_uid = ds.SOPInstanceUID
        ds.compress(RLELossless, generate_instance_uid=True)
        output = tmp_path / "preserved.dcm"
        ds.save_as(output, enforce_file_format=True)

        delivered = read_delivered(output, RLELossless)
        assert delivered.SOPInstanceUID != original_uid
        assert delivered[LEVEL_TAG].value == "RESTRICTED"
        assert delivered[LEVEL_PROVENANCE_TAG].value is not None
        assert source.read_bytes() == before

    def test_decompress_and_repack_with_approval(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)
        before = source.read_bytes()

        ds = dcmread(source)
        original_uid = ds.SOPInstanceUID
        ds.decompress(generate_instance_uid=True)
        decompressed_uid = ds.SOPInstanceUID
        ds.set_pixel_data(ds.pixel_array.astype(np.uint16), "MONOCHROME2", 8)

        approval = ReleaseApproval(
            target="PUBLIC",
            approver="release-bot",
            reference="REL-001",
            current="RESTRICTED",
        )
        output = tmp_path / "approved.dcm"
        ds.save_as(output, enforce_file_format=True, approval=approval)

        delivered = read_delivered(output, ExplicitVRLittleEndian)
        assert delivered.SOPInstanceUID != original_uid
        assert delivered.BitsAllocated == 16
        assert delivered[LEVEL_TAG].value == "PUBLIC"
        assert source.read_bytes() == before

        label = LevelRecord.from_dataset(delivered)
        assert label.approval is not None
        assert label.approval.approver == "release-bot"
        assert label.approval.reference == "REL-001"
        assert label.source_level == "RESTRICTED"

    def test_approval_at_decompress_time(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)

        ds = dcmread(source)
        approval = ReleaseApproval(target="PUBLIC", approver="bot")
        ds.decompress(generate_instance_uid=True, approval=approval)

        assert security.get_level(ds) == "PUBLIC"
        assert ds[LEVEL_TAG].value == "PUBLIC"

    def test_compress_to_same_level_without_new_uid_allowed(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=False)

        ds = dcmread(source)
        original_uid = ds.SOPInstanceUID
        ds.compress(RLELossless, generate_instance_uid=False)
        output = tmp_path / "same.dcm"
        ds.save_as(output, enforce_file_format=True)

        delivered = read_delivered(output, RLELossless)
        assert delivered.SOPInstanceUID == original_uid
        assert delivered[LEVEL_TAG].value == "RESTRICTED"

    def test_downgrade_needs_new_uid_at_set_pixel_data(self, tmp_path):
        ds = make_dataset()
        approval = ReleaseApproval(target="PUBLIC", approver="bot")
        with pytest.raises(LevelApprovalError, match="new SOP Instance UID"):
            ds.set_pixel_data(PIXELS, "MONOCHROME2", 8, generate_instance_uid=False,
                              approval=approval)

        # The dataset is unchanged, so it can still be used for a retry.
        assert security.get_level(ds) == "RESTRICTED"

    def test_failed_derivation_restores_input(self):
        ds = make_dataset()
        original_uid = ds.SOPInstanceUID
        approval = ReleaseApproval(target="PUBLIC", approver="bot")

        with patch(
            "pydicom.pixels.utils.encapsulate",
            side_effect=OSError("synthetic encoder failure"),
        ):
            with pytest.raises(OSError, match="synthetic encoder failure"):
                ds.compress(
                    RLELossless, generate_instance_uid=True, approval=approval
                )

        assert security.get_level(ds) == "RESTRICTED"
        assert ds[LEVEL_TAG].value == "RESTRICTED"
        assert LEVEL_PROVENANCE_TAG not in ds
        assert ds.SOPInstanceUID == original_uid

    def test_approval_with_existing_pending(self, tmp_path):
        security.clear_pending_approvals()
        try:
            source = tmp_path / "source.dcm"
            write_synthetic(source, compressed=True)
            ds = dcmread(source)

            security.approve_release(target="PUBLIC", approver="pending-bot")
            ds.decompress(generate_instance_uid=True)
            assert security.get_level(ds) == "PUBLIC"
            assert security.take_pending_approval() is None
        finally:
            security.clear_pending_approvals()


@pytest.mark.skipif(not HAVE_NP, reason="Numpy is not available")
class TestWriteFailure:
    def test_mid_write_failure_leaves_no_delivery_file(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)
        original_bytes = source.read_bytes()

        ds = dcmread(source)
        ds.decompress(generate_instance_uid=True)
        destination = tmp_path / "delivery.dcm"
        write_element = filewriter.write_data_element

        def stop_at_pixel_data(fp, element, *args, **kwargs):
            if element.tag == 0x7FE00010:
                raise OSError("synthetic interruption while writing Pixel Data")
            return write_element(fp, element, *args, **kwargs)

        with patch.object(filewriter, "write_data_element", stop_at_pixel_data):
            with pytest.raises(OSError, match="synthetic interruption"):
                ds.save_as(destination, enforce_file_format=True)

        assert not destination.exists()
        assert not [p for p in tmp_path.iterdir() if p.suffix == ".tmp"]
        assert source.read_bytes() == original_bytes
        assert security.get_level(ds) == "RESTRICTED"

        # The original input is still usable for a retry.
        retry = dcmread(source)
        retry.decompress(generate_instance_uid=True)
        retry_path = tmp_path / "retry.dcm"
        retry.save_as(retry_path, enforce_file_format=True)
        completed = read_delivered(retry_path, ExplicitVRLittleEndian)
        assert completed[LEVEL_TAG].value == "RESTRICTED"

    def test_failed_write_preserves_existing_delivery(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)
        destination = tmp_path / "delivery.dcm"
        previous = write_synthetic(destination, compressed=False, level="SECRET")
        previous_bytes = destination.read_bytes()

        ds = dcmread(source)
        ds.decompress(generate_instance_uid=True)
        write_element = filewriter.write_data_element

        def stop_at_pixel_data(fp, element, *args, **kwargs):
            if element.tag == 0x7FE00010:
                raise OSError("synthetic interruption")
            return write_element(fp, element, *args, **kwargs)

        with patch.object(filewriter, "write_data_element", stop_at_pixel_data):
            with pytest.raises(OSError):
                ds.save_as(destination, enforce_file_format=True)

        assert destination.read_bytes() == previous_bytes
        assert dcmread(destination)[LEVEL_TAG].value == "SECRET"

    def test_atomic_replace_keeps_mode(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=False)
        destination = tmp_path / "delivery.dcm"
        write_synthetic(destination, compressed=False)
        os.chmod(destination, 0o640)

        ds = dcmread(source)
        ds.save_as(destination, enforce_file_format=True)

        assert (destination.stat().st_mode & 0o777) == 0o640

    def test_overwrite_false_does_not_touch_existing(self, tmp_path):
        destination = tmp_path / "existing.dcm"
        write_synthetic(destination, compressed=False)
        before = destination.read_bytes()

        ds = make_dataset(instance_uid="2.25.50")
        with pytest.raises(FileExistsError):
            dcmwrite(destination, ds, overwrite=False, enforce_file_format=True)

        assert destination.read_bytes() == before


@pytest.mark.skipif(not HAVE_NP, reason="Numpy is not available")
class TestWriteTimeApproval:
    def setup_method(self):
        security.clear_pending_approvals()

    def teardown_method(self):
        security.clear_pending_approvals()

    def test_pending_approval_used_by_save_as(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)

        ds = dcmread(source)
        original_uid = ds.SOPInstanceUID
        ds.decompress(generate_instance_uid=True)
        ds.set_pixel_data(ds.pixel_array.astype(np.uint16), "MONOCHROME2", 8)

        # The level is still RESTRICTED until the release is approved.
        assert security.get_level(ds) == "RESTRICTED"

        security.approve_release(
            target="PUBLIC", approver="release-bot", reference="REL-002"
        )
        output = tmp_path / "released.dcm"
        ds.save_as(output, enforce_file_format=True)

        delivered = read_delivered(output, ExplicitVRLittleEndian)
        assert delivered.SOPInstanceUID != original_uid
        assert delivered[LEVEL_TAG].value == "PUBLIC"
        assert security.take_pending_approval() is None

    def test_pending_approval_consumed_once(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)

        ds = dcmread(source)
        ds.decompress(generate_instance_uid=True)

        security.approve_release(target="PUBLIC", approver="release-bot")
        first = tmp_path / "first.dcm"
        ds.save_as(first, enforce_file_format=True)
        assert dcmread(first)[LEVEL_TAG].value == "PUBLIC"

        # The next write has nothing registered and keeps the recorded level.
        second = tmp_path / "second.dcm"
        ds.save_as(second, enforce_file_format=True)
        assert dcmread(second)[LEVEL_TAG].value == "PUBLIC"
        assert security.take_pending_approval() is None

    def test_explicit_approval_wins_over_pending(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)

        ds = dcmread(source)
        ds.decompress(generate_instance_uid=True)

        pending = security.approve_release(target="SECRET", approver="pending-bot")
        approval = ReleaseApproval(target="PUBLIC", approver="release-bot")
        output = tmp_path / "released.dcm"
        ds.save_as(output, enforce_file_format=True, approval=approval)

        assert dcmread(output)[LEVEL_TAG].value == "PUBLIC"
        assert security.take_pending_approval() is pending

    def test_failed_write_consumes_pending_approval(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)
        ds = dcmread(source)
        ds.decompress(generate_instance_uid=True)

        security.approve_release(target="PUBLIC", approver="release-bot")
        write_element = filewriter.write_data_element

        def stop_at_pixel_data(fp, element, *args, **kwargs):
            if element.tag == 0x7FE00010:
                raise OSError("synthetic interruption")
            return write_element(fp, element, *args, **kwargs)

        with patch.object(filewriter, "write_data_element", stop_at_pixel_data):
            with pytest.raises(OSError):
                ds.save_as(tmp_path / "delivery.dcm", enforce_file_format=True)

        # A failed attempt does not leave the approval available for reuse.
        assert security.take_pending_approval() is None
        assert security.get_level(ds) == "RESTRICTED"


@pytest.mark.skipif(not HAVE_NP, reason="Numpy is not available")
class TestReadBack:
    def test_level_and_provenance_read_back(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)

        ds = dcmread(source)
        ds.decompress(generate_instance_uid=True)
        decompressed_uid = ds.SOPInstanceUID
        ds.set_pixel_data(ds.pixel_array.astype(np.uint16), "MONOCHROME2", 8)

        approval = ReleaseApproval(
            target="PUBLIC",
            approver="release-bot",
            reference="REL-003",
            current="RESTRICTED",
        )
        output = tmp_path / "released.dcm"
        ds.save_as(output, enforce_file_format=True, approval=approval)

        delivered = dcmread(output)
        record = security.get_level_record(delivered)
        assert record.level == "PUBLIC"
        assert record.source_level == "RESTRICTED"
        assert record.origin_level == "RESTRICTED"
        assert record.approval is not None
        assert record.approval.approver == "release-bot"
        assert record.approval.reference == "REL-003"
        # The immediate source is the decompressed intermediate (the reformat
        #    assigned its own UID), while the origin level is the input's.
        assert record.source_instance_uid == decompressed_uid
        assert record.instance_uid == delivered.SOPInstanceUID

    def test_relabel_needs_uid_change_at_write(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=False)

        ds = dcmread(source)
        approval = ReleaseApproval(target="PUBLIC", approver="bot")
        with pytest.raises(LevelApprovalError, match="new SOP Instance UID"):
            ds.save_as(tmp_path / "out.dcm", enforce_file_format=True, approval=approval)

        assert not (tmp_path / "out.dcm").exists()

    def test_relabelled_copy_leaves_input_level(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=False)

        ds = dcmread(source)
        ds.SOPInstanceUID = "2.25.100"
        ds.file_meta.MediaStorageSOPInstanceUID = "2.25.100"
        approval = ReleaseApproval(target="PUBLIC", approver="bot")
        output = tmp_path / "copy.dcm"
        ds.save_as(output, enforce_file_format=True, approval=approval)

        assert dcmread(output)[LEVEL_TAG].value == "PUBLIC"
        assert dcmread(source)[LEVEL_TAG].value == "RESTRICTED"

    def test_provenance_follows_second_derivation(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)

        first = dcmread(source)
        first.decompress(generate_instance_uid=True)
        first_path = tmp_path / "first.dcm"
        first.save_as(first_path, enforce_file_format=True)

        second = dcmread(first_path)
        second.compress(RLELossless, generate_instance_uid=True)
        second_path = tmp_path / "second.dcm"
        second.save_as(second_path, enforce_file_format=True)

        record = security.get_level_record(dcmread(second_path))
        assert record.level == "RESTRICTED"
        assert record.origin_level == "RESTRICTED"
        assert record.source_instance_uid == first.SOPInstanceUID
        assert record.instance_uid == second.SOPInstanceUID


@pytest.mark.skipif(not HAVE_NP, reason="Numpy is not available")
class TestAtomicWriteDetails:
    def test_symlink_target_is_written_through(self, tmp_path):
        target = tmp_path / "target.dcm"
        write_synthetic(target, compressed=False)
        link = tmp_path / "link.dcm"
        os.symlink(target, link)

        ds = make_dataset(instance_uid="2.25.77")
        dcmwrite(link, ds, enforce_file_format=True)

        assert os.path.islink(link)
        assert dcmread(target).SOPInstanceUID == "2.25.77"

    def test_failed_write_does_not_replace_existing_path(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)
        destination = tmp_path / "delivery.dcm"
        write_synthetic(destination, compressed=False, level="SECRET")

        ds = dcmread(source)
        ds.decompress(generate_instance_uid=True)
        write_element = filewriter.write_data_element

        def stop_at_pixel_data(fp, element, *args, **kwargs):
            if element.tag == 0x7FE00010:
                raise OSError("synthetic interruption")
            return write_element(fp, element, *args, **kwargs)

        with patch.object(filewriter, "write_data_element", stop_at_pixel_data):
            with pytest.raises(OSError):
                ds.save_as(destination, enforce_file_format=True)

        assert dcmread(destination)[LEVEL_TAG].value == "SECRET"

    def test_temp_file_removed_after_failure(self, tmp_path):
        source = tmp_path / "source.dcm"
        write_synthetic(source, compressed=True)
        ds = dcmread(source)
        ds.decompress(generate_instance_uid=True)

        def boom(_):
            raise OSError("flush failure")

        with patch("pydicom.filewriter.os.fsync", side_effect=boom):
            with pytest.raises(OSError, match="flush failure"):
                ds.save_as(tmp_path / "out.dcm", enforce_file_format=True)

        assert list(tmp_path.glob(".*.tmp")) == []
