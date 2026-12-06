from __future__ import annotations

import gzip
import io
import json
from pathlib import Path
from typing import BinaryIO

import pytest

from dissect.ntfs import (
    CountingStream,
    EvidenceStatus,
    Investigation,
    InvestigationReport,
    ReviewItem,
    SecurityDescriptor,
    SecurityReviewer,
    VerificationRecord,
    VerificationStore,
    iter_directory_security_items,
    parse_verification_record_filename,
    review_ntfs,
    verification_record_filename,
)
from dissect.ntfs.ntfs import NTFS
from dissect.ntfs.verify import locate_security_id, slugify

DATA_PATH = Path(__file__).parent / "_data" / "ntfs.bin.gz"

VOLUME_A = "backup-20261207/volume-A"
VOLUME_B = "backup-20261207/volume-B"

SHARED_SID = 267
SHARED_FILE_RECORD = 41
SHARED_LARGE_RECORD = 44
LISTED_SID = 256
LISTED_RECORD = "case-listed-only"
FAILED_SID = 261
FAILED_RECORD_A = "case-read-failed-a"
FAILED_RECORD_B = "case-read-failed-b"


def open_fixture_volume() -> NTFS:
    if not DATA_PATH.is_file() or DATA_PATH.read_bytes()[:2] != b"\x1f\x8b":
        pytest.skip(f"{DATA_PATH.name} is a Git LFS pointer rather than the materialized fixture")
    return NTFS(gzip.open(DATA_PATH, "rb"))


class FlakyReadStream(CountingStream):
    """Counting stream that fails the first read at a configured SDS offset."""

    def __init__(self, stream: BinaryIO, fail_offset: int, fail_times: int = 1):
        super().__init__(stream)
        self.fail_offset = fail_offset
        self.fail_remaining = fail_times

    def read(self, size: int = -1) -> bytes:
        if self.fail_remaining > 0 and self.tell() == self.fail_offset:
            self.fail_remaining -= 1
            self.read_calls += 1
            raise OSError(f"injected descriptor read failure at offset {self.fail_offset}")
        return super().read(size)


def test_record_filename_traces_source_volume_and_record_identity() -> None:
    filename = verification_record_filename(VOLUME_A, SHARED_FILE_RECORD, SHARED_SID)

    assert filename.startswith("ntfs-verify__vol-")
    assert slugify(VOLUME_A) in filename
    assert f"__rec-{SHARED_FILE_RECORD}__" in filename
    assert filename.endswith(f"__sid-{SHARED_SID}.json")

    parsed = parse_verification_record_filename(filename)
    assert parsed is not None
    assert parsed["security_id"] == SHARED_SID
    assert parsed["record_slug"] == str(SHARED_FILE_RECORD)
    assert "backup-20261207-volume-A" in parsed["volume_slug"]

    assert parse_verification_record_filename("unrelated-report.json") is None


def test_inmemory_store_and_record_roundtrip(tmp_path: Path) -> None:
    store = VerificationStore()
    record = VerificationRecord(
        volume_id=VOLUME_A,
        record_id=SHARED_FILE_RECORD,
        security_id=SHARED_SID,
        name="File.txt",
        descriptor={"owner": "S-1-5-18"},
    )
    path = store.save(record)
    assert path.name == record.filename
    assert store.get(VOLUME_A, SHARED_FILE_RECORD) is record
    assert store.get(VOLUME_B, SHARED_FILE_RECORD) is None
    assert len(store.find(volume_id=VOLUME_A, security_id=SHARED_SID)) == 1

    with pytest.raises(ValueError, match="in-memory"):
        store.path_for(VOLUME_A, 1, SHARED_SID)

    disk_store = VerificationStore(tmp_path / "records")
    saved_path = disk_store.save(record)
    assert saved_path.is_file()
    reloaded = VerificationStore(tmp_path / "records")
    assert reloaded.get(VOLUME_A, SHARED_FILE_RECORD) is not None
    assert VerificationRecord.read(saved_path) is not None


def test_shared_descriptor_on_one_volume_is_read_once() -> None:
    fs = open_fixture_volume()
    secure = fs.secure
    counter = CountingStream(secure.sds)
    secure.sds = counter

    location = locate_security_id(secure, SHARED_SID)
    assert location is not None
    assert location.via == "$SII"
    entry_length = location.length

    reviewer = SecurityReviewer(secure, volume_id=VOLUME_A)
    first = reviewer.review_item(ReviewItem(SHARED_SID, SHARED_FILE_RECORD, name="File.txt"))
    after_first = (counter.read_calls, counter.read_bytes)
    second = reviewer.review_item(ReviewItem(SHARED_SID, SHARED_LARGE_RECORD, name="Large.txt"))
    after_second = (counter.read_calls, counter.read_bytes)

    assert first.status == EvidenceStatus.VERIFIED
    assert first.location is not None
    assert first.location.via == "$SII"
    assert first.summary is not None
    assert first.summary.owner
    assert second.status == EvidenceStatus.SHARED
    assert second.shared is True
    assert second.shared_record_ids == [str(SHARED_FILE_RECORD)]
    assert first.summary.fingerprint == second.summary.fingerprint

    # The first item performed the single raw descriptor read ...
    assert after_first[0] > 0
    assert after_first[1] == entry_length
    # ... the second item sharing the descriptor performs zero additional source reads.
    assert after_second == after_first
    assert reviewer.descriptor_reads == 1
    assert reviewer.shared_hits == 1

    # The original query still returns its original type and is served from its own cache.
    descriptor = secure.lookup(SHARED_SID)
    assert isinstance(descriptor, SecurityDescriptor)
    assert counter.read_calls == after_second[0]
    assert counter.read_bytes == after_second[1]


def test_preexisting_same_volume_record_is_hit_without_reading(tmp_path: Path) -> None:
    store = VerificationStore(tmp_path / "records")
    seeded = VerificationRecord(
        volume_id=VOLUME_A,
        record_id=SHARED_FILE_RECORD,
        security_id=SHARED_SID,
        name="File.txt",
        descriptor={"owner": "S-1-5-21-seed", "dacl_ace_count": 4},
    )
    store.save(seeded)

    fs = open_fixture_volume()
    counter = CountingStream(fs.secure.sds)
    fs.secure.sds = counter
    reviewer = SecurityReviewer(fs.secure, volume_id=VOLUME_A, store=store)

    row = reviewer.review_item(ReviewItem(SHARED_SID, SHARED_FILE_RECORD, name="File.txt"))

    assert row.status == EvidenceStatus.RECORD_HIT
    assert row.record is seeded
    assert row.read_count == 0
    assert counter.read_calls == 0
    assert counter.read_bytes == 0


def test_directory_enumeration_exposes_security_ids_without_sds() -> None:
    fs = open_fixture_volume()
    items = list(iter_directory_security_items(fs, "/"))

    by_record = {item.record_id: item for item in items}
    assert SHARED_FILE_RECORD in by_record
    assert by_record[SHARED_FILE_RECORD].security_id == SHARED_SID
    assert by_record[SHARED_FILE_RECORD].name == "File.txt"
    assert SHARED_LARGE_RECORD in by_record
    assert by_record[SHARED_LARGE_RECORD].security_id == SHARED_SID
    assert all(item.source and item.source.startswith("directory:") for item in items)
    assert all(item.verify is True for item in items)


def test_review_ntfs_convenience_writes_records_and_report(tmp_path: Path) -> None:
    fs = open_fixture_volume()
    report = review_ntfs(
        fs,
        volume_id=VOLUME_A,
        record_dir=tmp_path / "records",
        items=[
            ReviewItem(SHARED_SID, SHARED_FILE_RECORD, name="File.txt"),
            ReviewItem(SHARED_SID, SHARED_LARGE_RECORD, name="Large.txt"),
            ReviewItem(LISTED_SID, 7, name="$Boot", verify=False),
        ],
    )

    assert report.complete
    assert len(report.listed) == 1
    assert len(report.fresh_verified) == 1
    assert len(report.shared) == 1
    assert len(list((tmp_path / "records").glob("*.json"))) == 2

    payload = report.to_dict()
    assert payload["state"] == "complete"
    assert payload["summary"]["shared_groups"] == {str(SHARED_SID): ["41", "44"]}
    rendered = report.render()
    assert "shared descriptor groups" in rendered
    assert "File.txt" in rendered
    assert "Large.txt" in rendered

    report_path = report.write_json(tmp_path / "report.json")
    assert json.loads(report_path.read_text(encoding="utf-8"))["volume_id"] == VOLUME_A


def test_acceptance_two_volumes_listed_failure_retry_and_record_hits(tmp_path: Path) -> None:
    record_dir = tmp_path / "verification-records"

    # Volume A: healthy counting stream; one listing-only item and the shared pair.
    fs_a = open_fixture_volume()
    counter_a = CountingStream(fs_a.secure.sds)
    fs_a.secure.sds = counter_a
    location_shared = locate_security_id(fs_a.secure, SHARED_SID)
    assert location_shared is not None
    assert location_shared.length is not None

    # Volume B: independent counting/flaky stream; same shared SID plus a read failure.
    fs_b = open_fixture_volume()
    failed_location = locate_security_id(fs_b.secure, FAILED_SID)
    assert failed_location is not None
    assert failed_location.offset is not None
    stream_b = FlakyReadStream(fs_b.secure.sds, failed_location.offset, fail_times=1)
    fs_b.secure.sds = stream_b

    store = VerificationStore(record_dir)
    investigation = Investigation(store=store)
    investigation.add_volume(VOLUME_A, fs_a.secure)
    investigation.add_volume(VOLUME_B, fs_b.secure)

    items_a = [
        ReviewItem(LISTED_SID, LISTED_RECORD, name="only-expanded-in-directory.txt", verify=False),
        ReviewItem(SHARED_SID, SHARED_FILE_RECORD, name="File.txt"),
        ReviewItem(SHARED_SID, SHARED_LARGE_RECORD, name="Large.txt"),
    ]
    items_b = [
        ReviewItem(SHARED_SID, SHARED_FILE_RECORD, name="File.txt"),
        ReviewItem(SHARED_SID, SHARED_LARGE_RECORD, name="Large.txt"),
        ReviewItem(FAILED_SID, FAILED_RECORD_B, name="damaged-descriptor.txt"),
    ]

    report = investigation.review({VOLUME_A: items_a, VOLUME_B: items_b})

    # The report carries every required evidence class at the same time.
    all_rows = report.rows
    assert len(all_rows) == 6
    assert len(report.failed) == 1
    failed_row = report.failed[0]
    assert failed_row.volume_id == VOLUME_B
    assert failed_row.record_id == FAILED_RECORD_B
    assert failed_row.status == EvidenceStatus.FAILED
    assert failed_row.location is not None
    assert failed_row.location.via == "$SII"
    assert failed_row.location.offset == failed_location.offset
    assert failed_row.error_stage == "descriptor_read"
    assert failed_row.error_type == "OSError"
    assert "injected" in (failed_row.error or "")
    assert "index_located" in failed_row.evidence
    assert "descriptor_read" not in failed_row.evidence

    listed_rows = [row for row in all_rows if row.status == EvidenceStatus.LISTED]
    assert len(listed_rows) == 1
    assert listed_rows[0].volume_id == VOLUME_A
    assert listed_rows[0].record_id == LISTED_RECORD

    assert report.complete is False
    assert report.to_dict()["state"] == "incomplete"
    rendered = report.render()
    assert "[LISTED]" in rendered
    assert "[FAILED]" in rendered
    assert VOLUME_A in rendered
    assert VOLUME_B in rendered
    assert FAILED_RECORD_B in rendered
    assert LISTED_RECORD in rendered

    # Same-volume sharing: each volume read the shared descriptor exactly once.
    reviewer_a = investigation.reviewers[VOLUME_A]
    reviewer_b = investigation.reviewers[VOLUME_B]
    assert reviewer_a.descriptor_reads == 1
    assert reviewer_b.descriptor_reads == 1
    assert counter_a.read_bytes == location_shared.length
    assert stream_b.read_bytes == location_shared.length
    assert counter_a.read_calls > 0
    assert stream_b.read_calls > 0

    # Same SID on the other volume is verified independently with its own stream/cache.
    grouped = report.by_security_id(SHARED_SID)
    assert set(grouped) == {VOLUME_A, VOLUME_B}
    assert {row.record_id for row in grouped[VOLUME_A]} == {"41", "44"}
    assert {row.record_id for row in grouped[VOLUME_B]} == {"41", "44"}
    assert store.get(VOLUME_A, str(SHARED_FILE_RECORD)) is not None
    assert store.get(VOLUME_B, str(SHARED_FILE_RECORD)) is not None
    assert (
        store.get(VOLUME_A, str(SHARED_FILE_RECORD)).filename != store.get(VOLUME_B, str(SHARED_FILE_RECORD)).filename
    )

    record_files = sorted(path.name for path in record_dir.glob("*.json"))
    assert any(slugify(VOLUME_A) in name and "rec-41" in name for name in record_files)
    assert any(slugify(VOLUME_B) in name and "rec-41" in name for name in record_files)
    assert parse_verification_record_filename(record_files[0]) is not None

    # Retry the failed item (the injected stream failure was one-shot) -> completion.
    assert stream_b.fail_remaining == 0
    retried = investigation.retry_failed()
    assert isinstance(retried, InvestigationReport)
    assert retried.complete is True
    assert investigation.reports[VOLUME_B].complete is True

    retried_failed = next(row for row in investigation.reports[VOLUME_B].rows if row.record_id == FAILED_RECORD_B)
    assert retried_failed.status == EvidenceStatus.VERIFIED
    assert retried_failed.attempts == 2
    assert "descriptor_read" in retried_failed.evidence
    assert retried_failed.record is not None
    record_path = record_dir / retried_failed.record.filename
    assert record_path.is_file()
    payload = json.loads(record_path.read_text(encoding="utf-8"))
    assert payload["volume_id"] == VOLUME_B
    assert payload["record_id"] == FAILED_RECORD_B
    assert payload["security_id"] == FAILED_SID
    assert payload["attempts"] == 2
    dacl_ace_count = payload["descriptor"]["dacl_ace_count"]
    assert dacl_ace_count
    assert dacl_ace_count > 0

    # The listing-only item never produced a verification record.
    assert store.get(VOLUME_A, LISTED_RECORD) is None

    # A second inspection over the same record directory hits existing records and reads nothing.
    fs_a2 = open_fixture_volume()
    counter_a2 = CountingStream(fs_a2.secure.sds)
    fs_a2.secure.sds = counter_a2
    fs_b2 = open_fixture_volume()
    counter_b2 = CountingStream(fs_b2.secure.sds)
    fs_b2.secure.sds = counter_b2

    second = Investigation(record_dir=record_dir)
    second.add_volume(VOLUME_A, fs_a2.secure)
    second.add_volume(VOLUME_B, fs_b2.secure)
    second_report = second.review(
        {
            VOLUME_A: [
                ReviewItem(LISTED_SID, LISTED_RECORD, name="only-expanded-in-directory.txt", verify=False),
                ReviewItem(SHARED_SID, SHARED_FILE_RECORD, name="File.txt"),
                ReviewItem(SHARED_SID, SHARED_LARGE_RECORD, name="Large.txt"),
            ],
            VOLUME_B: [
                ReviewItem(SHARED_SID, SHARED_FILE_RECORD, name="File.txt"),
                ReviewItem(SHARED_SID, SHARED_LARGE_RECORD, name="Large.txt"),
                ReviewItem(FAILED_SID, FAILED_RECORD_B, name="damaged-descriptor.txt"),
            ],
        }
    )

    assert len(second_report.record_hits) == 5
    assert len(second_report.listed) == 1
    assert counter_a2.read_calls == 0
    assert counter_a2.read_bytes == 0
    assert counter_b2.read_calls == 0
    assert counter_b2.read_bytes == 0
    assert all(row.read_count == 0 for row in second_report.rows if row.status == EvidenceStatus.RECORD_HIT)
    assert second_report.complete is True


def test_failed_item_keeps_report_incomplete_until_retry_succeeds(tmp_path: Path) -> None:
    fs = open_fixture_volume()
    failed_location = locate_security_id(fs.secure, FAILED_SID)
    assert failed_location is not None
    assert failed_location.offset is not None
    stream = FlakyReadStream(fs.secure.sds, failed_location.offset, fail_times=10_000)
    fs.secure.sds = stream

    reviewer = SecurityReviewer(fs.secure, volume_id=VOLUME_A, store=VerificationStore(tmp_path / "rec"))
    report = reviewer.review([ReviewItem(FAILED_SID, FAILED_RECORD_A, name="persistent-failure.txt")])
    assert report.failed
    assert report.complete is False

    # Repeated retries against the still-broken source stay failed and never write a record.
    for _ in range(2):
        report = reviewer.retry_failed(report)
        assert len(report.failed) == 1
    row = report.failed[0]
    assert row.attempts == 3
    assert reviewer.store is not None
    assert reviewer.store.get(VOLUME_A, FAILED_RECORD_A) is None

    # Restore the source and retry: the item becomes complete and a record is written.
    stream.fail_remaining = 0
    report = reviewer.retry_failed(report)
    assert report.complete is True
    row = report.rows[0]
    assert row.status == EvidenceStatus.VERIFIED
    assert row.attempts == 4
    assert reviewer.store is not None
    assert reviewer.store.get(VOLUME_A, FAILED_RECORD_A) is not None


class SyntheticDescriptor:
    """Minimal descriptor stand-in for fixture-free orchestration tests."""

    owner = "S-1-5-18"
    group = "S-1-5-32-544"
    dacl = None
    sacl = None


class SyntheticSecure:
    """Controlled per-volume ``Secure`` double with a counting SDS source and no ``$SII``."""

    def __init__(self, fail_sid: int | None = None):
        self.sii = None
        self.fail_sid = fail_sid
        self.lookup_calls = 0
        self.sds = CountingStream(io.BytesIO(b"\x00" * 4096))

    def lookup(self, security_id: int) -> SyntheticDescriptor:
        self.lookup_calls += 1
        if self.fail_sid is not None and security_id == self.fail_sid:
            raise OSError(f"synthetic descriptor read failure for security id {security_id}")
        return SyntheticDescriptor()


def test_synthetic_double_two_volumes_sharing_and_retry(tmp_path: Path) -> None:
    store = VerificationStore(tmp_path / "records")

    secure_a = SyntheticSecure(fail_sid=777)
    reviewer_a = SecurityReviewer(secure_a, volume_id="synthetic-volume-A", store=store)
    report_a = reviewer_a.review(
        [
            ReviewItem(100, "a1", name="one.txt"),
            ReviewItem(100, "a2", name="two.txt"),
            ReviewItem(200, "l1", name="only-listed.txt", verify=False),
            ReviewItem(777, "f1", name="broken.txt"),
        ]
    )

    assert secure_a.lookup_calls == 2
    assert [(row.record_id, row.status) for row in report_a.rows] == [
        ("a1", EvidenceStatus.VERIFIED),
        ("a2", EvidenceStatus.SHARED),
        ("l1", EvidenceStatus.LISTED),
        ("f1", EvidenceStatus.FAILED),
    ]
    assert report_a.failed[0].error_stage == "lookup"
    assert report_a.complete is False

    secure_a.fail_sid = None
    report_a = reviewer_a.retry_failed(report_a)
    assert report_a.complete is True
    assert report_a.rows[3].status == EvidenceStatus.VERIFIED
    assert report_a.rows[3].attempts == 2
    assert store.get("synthetic-volume-A", "f1") is not None

    secure_b = SyntheticSecure()
    investigation = Investigation(store=store)
    investigation.add_volume("synthetic-volume-A", secure_a)
    investigation.add_volume("synthetic-volume-B", secure_b)
    report_both = investigation.review(
        {
            "synthetic-volume-A": [ReviewItem(100, "a1"), ReviewItem(100, "a2"), ReviewItem(777, "f1")],
            "synthetic-volume-B": [
                ReviewItem(100, "b1", name="one.txt"),
                ReviewItem(100, "b2", name="two.txt"),
            ],
        }
    )

    # Volume A reuses its persisted records; volume B checks the same SID independently.
    assert all(row.status == EvidenceStatus.RECORD_HIT for row in report_both.volume_report("synthetic-volume-A").rows)
    assert secure_b.lookup_calls == 1
    assert len(report_both.fresh_verified) == 1
    assert len(report_both.shared) == 1
    assert report_both.complete is True

    reloaded_store = VerificationStore(tmp_path / "records")
    secure_c = SyntheticSecure()
    reviewer_c = SecurityReviewer(secure_c, volume_id="synthetic-volume-A", store=reloaded_store)
    second_pass = reviewer_c.review([ReviewItem(100, "a1"), ReviewItem(100, "a2"), ReviewItem(777, "f1")])
    assert all(row.status == EvidenceStatus.RECORD_HIT for row in second_pass.rows)
    assert secure_c.lookup_calls == 0
    assert len(list((tmp_path / "records").glob("ntfs-verify__vol-synthetic-volume-*.json"))) == 5
