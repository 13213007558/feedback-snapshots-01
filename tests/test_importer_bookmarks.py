from __future__ import annotations

import json
import threading
from typing import TYPE_CHECKING

import pytest

from dissect.eventlog import (
    Bookmark,
    BookmarkSourceMismatch,
    BookmarkStore,
    Cursor,
    ImportHooks,
    InMemoryBusinessDB,
    LogImporter,
)
from dissect.eventlog.evt.evt import Evt
from dissect.eventlog.evtx.evtx import Evtx
from examples.recovery_samples import EVT_SAMPLE, EVTX_SAMPLE, prepare_demo_samples

if TYPE_CHECKING:
    from pathlib import Path

    from dissect.eventlog import Batch
    from examples.recovery_samples import DemoSamples


@pytest.fixture
def samples(tmp_path: Path) -> DemoSamples:
    return prepare_demo_samples(tmp_path / "samples")


def _bookmark_doc(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _numbers_for(kind: str, source: Path) -> list[int]:
    if kind == "evt":
        with source.open("rb") as fh:
            return [record.RecordNumber for record in Evt(fh)]
    with source.open("rb") as fh:
        return [int(record.get("EventRecordID")) for record in Evtx(fh)]


@pytest.mark.parametrize("kind", ["evt", "evtx"])
def test_unified_entry_order_matches_parser(kind: str) -> None:
    source = EVT_SAMPLE if kind == "evt" else EVTX_SAMPLE
    importer = LogImporter(source, page_size=2)

    unified = [record.number for record in importer.iter_records()]
    direct = _numbers_for(kind, source)

    assert [int(number) for number in unified] == direct == [1, 2, 3, 4, 5]


@pytest.mark.parametrize("kind", ["evt", "evtx"])
def test_pages_are_contiguous_record_boundaries(samples: DemoSamples, kind: str) -> None:
    source = samples.evt_small if kind == "evt" else samples.evtx_small
    batches = list(LogImporter(source, page_size=2).iter_batches())

    assert [batch.sequence for batch in batches] == [1, 2, 3]
    assert [len(batch.records) for batch in batches] == [2, 2, 1]
    assert [batch.end_order - batch.start_order for batch in batches] == [2, 2, 1]
    assert batches[0].start_order == 0
    assert batches[-1].end_order == 5

    for index in range(len(batches) - 1):
        previous = batches[index]
        current = batches[index + 1]
        assert previous.end_cursor.kind == kind
        assert previous.end_cursor.offset == current.start_cursor.offset
        assert previous.end_cursor.chunk_index == current.start_cursor.chunk_index

    assert [record.number for batch in batches for record in batch.records] == [1, 2, 3, 4, 5]


def test_prefetch_parses_next_page_while_page_one_delivers(samples: DemoSamples) -> None:
    page_two_parsed = threading.Event()
    overlap = threading.Event()

    class ProbeDB(InMemoryBusinessDB):
        def receive(self, batch: Batch) -> None:
            super().receive(batch)
            if batch.sequence == 1 and page_two_parsed.wait(timeout=3.0):
                overlap.set()

    def on_parsed(batch: Batch) -> None:
        if batch.sequence == 2:
            page_two_parsed.set()

    result = LogImporter(samples.evt_small, page_size=2, prefetch=True).run(
        ProbeDB(), ImportHooks(on_page_parsed=on_parsed)
    )

    assert result.completed
    assert result.sent_numbers == [1, 2, 3, 4, 5]
    assert overlap.is_set()


@pytest.mark.parametrize("kind", ["evt", "evtx"])
def test_stop_at_page_two_parsed_unconfirmed_then_reopen_replays(
    samples: DemoSamples, tmp_path: Path, kind: str
) -> None:
    source = samples.evt_small if kind == "evt" else samples.evtx_small
    bookmark_path = tmp_path / f"{kind}-bookmark-a.json"
    business_db = InMemoryBusinessDB()

    first = LogImporter(source, page_size=2, bookmark_path=bookmark_path).run(
        business_db,
        ImportHooks(on_page_received=lambda batch: batch.sequence == 2),
    )

    assert first.stopped is True
    assert first.stop_stage == "after_receive"
    assert first.sent_numbers == [1, 2, 3, 4]

    doc = _bookmark_doc(bookmark_path)
    assert doc["format"] == "dissect.eventlog.recovery-bookmark"
    assert doc["version"] == 1
    assert doc["source"]["kind"] == kind
    assert doc["source"]["sha256"]
    assert doc["confirmed"]["sequence"] == 1
    assert doc["confirmed"]["records"] == 2
    assert doc["confirmed"]["cursor"] == first.batches[0].end_cursor.to_dict()
    assert doc["parsed"]["sequence"] >= 2
    assert doc["parsed"]["cursor"] is not None
    assert len(doc["confirmed"]["batch_ids"]) == 1

    assert business_db.received_numbers == [1, 2, 3, 4]
    assert len(business_db.confirmed_batch_ids) == 1

    # Reopen: a fresh importer reloads the bookmark from disk; the business DB persists.
    reopened = LogImporter(source, page_size=2, bookmark_path=bookmark_path).run(business_db)

    assert reopened.completed is True
    assert reopened.stopped is False
    assert reopened.sent_numbers == [3, 4, 5]
    assert business_db.duplicate_numbers == [3, 4]
    assert business_db.received_numbers == [1, 2, 3, 4, 3, 4, 5]

    final_doc = _bookmark_doc(bookmark_path)
    assert final_doc["confirmed"]["sequence"] == 3
    assert final_doc["confirmed"]["records"] == 5
    assert final_doc["completed"] is True
    assert final_doc["confirmed"]["cursor"] == reopened.batches[-1].end_cursor.to_dict()


@pytest.mark.parametrize("kind", ["evt", "evtx"])
def test_stop_after_page_two_confirmed_then_reopen_continues(samples: DemoSamples, tmp_path: Path, kind: str) -> None:
    source = samples.evt_small if kind == "evt" else samples.evtx_small
    bookmark_path = tmp_path / f"{kind}-bookmark-b.json"
    business_db = InMemoryBusinessDB()

    first = LogImporter(source, page_size=2, bookmark_path=bookmark_path).run(
        business_db,
        ImportHooks(on_page_confirmed=lambda batch: batch.sequence == 2),
    )

    assert first.stopped is True
    assert first.stop_stage == "after_confirm"
    assert first.sent_numbers == [1, 2, 3, 4]

    doc = _bookmark_doc(bookmark_path)
    assert doc["confirmed"]["sequence"] == 2
    assert doc["confirmed"]["cursor"] == first.batches[1].end_cursor.to_dict()
    assert len(business_db.confirmed_batch_ids) == 2

    reopened = LogImporter(source, page_size=2, bookmark_path=bookmark_path).run(business_db)

    assert reopened.completed is True
    assert reopened.sent_numbers == [5]
    assert business_db.duplicate_numbers == []
    assert _bookmark_doc(bookmark_path)["confirmed"]["sequence"] == 3


def test_completed_bookmark_reopen_sends_nothing(samples: DemoSamples, tmp_path: Path) -> None:
    bookmark_path = tmp_path / "completed.json"
    db = InMemoryBusinessDB()

    first = LogImporter(samples.evt_small, page_size=2, bookmark_path=bookmark_path).run(db)
    assert first.completed is True
    assert db.receive_calls == 3

    second_db = InMemoryBusinessDB()
    reopened = LogImporter(samples.evt_small, page_size=2, bookmark_path=bookmark_path).run(second_db)
    assert reopened.completed is True
    assert reopened.records_sent == []
    assert second_db.receive_calls == 0


def test_no_bookmark_run_delivers_every_batch_once(samples: DemoSamples) -> None:
    db = InMemoryBusinessDB()
    result = LogImporter(samples.evtx_small, page_size=2).run(db)

    assert result.completed is True
    assert result.bookmark is None
    assert result.sent_numbers == [1, 2, 3, 4, 5]
    assert db.received_numbers == [1, 2, 3, 4, 5]
    assert db.duplicate_numbers == []
    assert len(db.confirmed_batch_ids) == 3


def test_evt_ring_bookmarks_on_both_sides_of_interval(samples: DemoSamples, tmp_path: Path) -> None:
    ring = samples.evt_ring

    with ring.path.open("rb") as fh:
        assert [ref.record.RecordNumber for ref in Evt(fh).iter_refs()] == [1, 2, 3, 4, 5]

    # High side: confirm page 1 containing records 1-2 in the high tail.
    high_bookmark = tmp_path / "ring-high.json"
    high_db = InMemoryBusinessDB()
    high_run = LogImporter(ring.path, page_size=2, bookmark_path=high_bookmark).run(
        high_db, ImportHooks(on_page_confirmed=lambda batch: batch.sequence == 1)
    )
    high_offset = _bookmark_doc(high_bookmark)["confirmed"]["cursor"]["offset"]
    assert high_run.sent_numbers == [1, 2]
    assert ring.high_start <= high_offset < ring.file_size

    high_reopen = LogImporter(ring.path, page_size=2, bookmark_path=high_bookmark).run(high_db)
    assert high_reopen.sent_numbers == [3, 4, 5]
    assert high_db.duplicate_numbers == []

    # Low side: confirm page 2 whose end cursor is after low-side record 4.
    low_bookmark = tmp_path / "ring-low.json"
    low_db = InMemoryBusinessDB()
    LogImporter(ring.path, page_size=2, bookmark_path=low_bookmark).run(
        low_db, ImportHooks(on_page_confirmed=lambda batch: batch.sequence == 2)
    )
    low_offset = _bookmark_doc(low_bookmark)["confirmed"]["cursor"]["offset"]
    assert low_offset < ring.high_start

    low_reopen = LogImporter(ring.path, page_size=2, bookmark_path=low_bookmark).run(low_db)
    assert low_reopen.sent_numbers == [5]

    # Cursor exactly at the wrap normalization point resumes the low head.
    with ring.path.open("rb") as fh:
        wrap_numbers = [ref.record.RecordNumber for ref in Evt(fh).iter_refs(ring.wrap_boundary_offset)]
    assert wrap_numbers == [4, 5]


def test_evtx_bookmark_exactly_between_chunks(samples: DemoSamples, tmp_path: Path) -> None:
    layout = samples.evtx_two_chunk

    with layout.path.open("rb") as fh:
        refs = list(Evtx(fh).iter_refs())
    assert [(int(r.record.get("EventRecordID")), r.chunk_index) for r in refs] == [
        (1, 0),
        (2, 0),
        (3, 0),
        (4, 0),
        (5, 0),
        (1, 1),
        (2, 1),
        (3, 1),
        (4, 1),
        (5, 1),
    ]

    bookmark_path = tmp_path / "chunk-boundary.json"
    identity = LogImporter(layout.path, page_size=5).source_identity
    BookmarkStore(bookmark_path).save(
        Bookmark(
            source=identity,
            page_size=5,
            created_at="test",
            updated_at="test",
            confirmed_sequence=1,
            confirmed_cursor=Cursor("evtx", layout.between_chunks_offset, chunk_index=1),
            confirmed_records=5,
        )
    )

    db = InMemoryBusinessDB()
    result = LogImporter(layout.path, page_size=5, bookmark_path=bookmark_path).run(db)

    assert result.sent_numbers == [1, 2, 3, 4, 5]
    first_batch = result.batches[0]
    assert first_batch.sequence == 2
    assert first_batch.start_cursor.chunk_index == 1
    assert first_batch.start_cursor.offset == layout.second_chunk_offset + 0x200

    # A mid-chunk record boundary cursor replays the chunk and skips earlier records.
    with samples.evtx_small.open("rb") as fh:
        mid_numbers = [int(r.record.get("EventRecordID")) for r in Evtx(fh).iter_refs(0x1850)]
    assert mid_numbers == [2, 3, 4, 5]


def test_source_replacement_raises_and_old_bookmark_is_preserved(samples: DemoSamples, tmp_path: Path) -> None:
    bookmark_path = tmp_path / "replace.json"
    LogImporter(samples.evt_current, page_size=2, bookmark_path=bookmark_path).run(InMemoryBusinessDB())
    original_sha = _bookmark_doc(bookmark_path)["source"]["sha256"]

    # Same path, new generation: a distinct archive reusing record numbers 1..5.
    import shutil

    shutil.copyfile(samples.evt_same_numbers, samples.evt_current)

    with pytest.raises(BookmarkSourceMismatch) as exc_info:
        LogImporter(samples.evt_current, page_size=2, bookmark_path=bookmark_path)
    message = str(exc_info.value)
    assert "cannot be resumed" in message
    assert "sha256 differs" in message
    assert exc_info.value.bookmark_source is not None
    assert exc_info.value.current_source is not None

    # The failed open must not rewrite the bookmark.
    assert _bookmark_doc(bookmark_path)["source"]["sha256"] == original_sha

    # The replacement archive starts independently with its own fresh bookmark.
    fresh_path = tmp_path / "fresh.json"
    db = InMemoryBusinessDB()
    fresh = LogImporter(samples.evt_current, page_size=2, bookmark_path=fresh_path).run(db)
    assert fresh.sent_numbers == [1, 2, 3, 4, 5]
    assert db.duplicate_numbers == []
    assert _bookmark_doc(fresh_path)["source"]["sha256"] != original_sha


def test_same_record_numbers_other_archive_cannot_share_bookmark(samples: DemoSamples, tmp_path: Path) -> None:
    bookmark_path = tmp_path / "original-archive.json"
    LogImporter(samples.evt_small, page_size=2, bookmark_path=bookmark_path).run(InMemoryBusinessDB())

    with pytest.raises(BookmarkSourceMismatch):
        LogImporter(samples.evt_same_numbers, page_size=2, bookmark_path=bookmark_path)

    independent = LogImporter(samples.evt_same_numbers, page_size=2).run(InMemoryBusinessDB())
    assert independent.sent_numbers == [1, 2, 3, 4, 5]


def test_corrupt_bookmark_raises_format_error(tmp_path: Path) -> None:
    from dissect.eventlog import BookmarkFormatError

    bad = tmp_path / "bad.json"
    bad.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(BookmarkFormatError):
        LogImporter(EVT_SAMPLE, bookmark_path=bad)

    wrong_format = tmp_path / "wrong-format.json"
    wrong_format.write_text(
        json.dumps({"format": "something-else", "version": 1, "source": {}}),
        encoding="utf-8",
    )
    with pytest.raises(BookmarkFormatError):
        LogImporter(EVT_SAMPLE, bookmark_path=wrong_format)


def test_demo_acceptance_script_runs_in_tmp_workdir(tmp_path: Path) -> None:
    from examples.recovery_bookmark_demo import main as demo_main

    exit_code = demo_main(["--workdir", str(tmp_path / "demo-workdir")])
    assert exit_code == 0
    assert (tmp_path / "demo-workdir" / "evt" / "bookmark-page2-unconfirmed.json").exists()
    assert (tmp_path / "demo-workdir" / "source" / "replace-in-place-bookmark.json").exists()
