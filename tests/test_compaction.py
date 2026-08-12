from pathlib import Path

import pytest

from lsm.engine import LSMTree


def test_flush_creates_sstable_and_clears_memtable(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=1000) as db:
        db.put(b"a", b"1")
        name = db.flush()
        assert name is not None
        assert len(db.memtable) == 0
        assert db.manifest.sstables == [name]


def test_flush_on_empty_memtable_is_a_noop(tmp_path: Path):
    with LSMTree(tmp_path) as db:
        assert db.flush() is None
        assert db.manifest.sstables == []


def test_automatic_compaction_keeps_sstable_count_bounded(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=3) as db:
        for i in range(60):
            db.put(f"k{i:03d}".encode(), f"v{i}".encode())
            db.flush()  # one sstable per key; forces compaction to kick in repeatedly
        assert len(db.manifest.sstables) < 10
        for i in range(60):
            assert db.get(f"k{i:03d}".encode()) == f"v{i}".encode()


def test_compaction_keeps_latest_value_across_overlapping_tables(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=2) as db:
        db.put(b"k", b"v1")
        db.flush()
        db.put(b"k", b"v2")
        db.flush()  # crosses threshold=2, triggers a compaction of both tables
        assert len(db.manifest.sstables) == 1
        assert db.get(b"k") == b"v2"


def test_compaction_garbage_collects_tombstones_from_disk(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=2) as db:
        db.put(b"k", b"v")
        db.flush()
        db.delete(b"k")
        db.flush()  # major compaction: nothing older survives the merge
        assert len(db.manifest.sstables) == 1
        with pytest.raises(KeyError):
            db.get(b"k")

        remaining_name = db.manifest.sstables[0]
        table = db._open_sstables[remaining_name]
        # Not just shadowed -- the tombstone itself must be physically gone.
        assert list(table.iter_entries()) == []


def test_manual_compact_with_one_table_is_a_noop(tmp_path: Path):
    with LSMTree(tmp_path, compaction_threshold=1000) as db:
        db.put(b"a", b"1")
        db.flush()
        assert db.compact() is None
        assert len(db.manifest.sstables) == 1


def test_compaction_preserves_all_distinct_keys(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=200, compaction_threshold=3) as db:
        for i in range(90):
            db.put(f"{i:04d}".encode(), f"v{i}".encode())
        db.flush()
        db.compact()
        assert len(db.manifest.sstables) == 1
        for i in range(90):
            assert db.get(f"{i:04d}".encode()) == f"v{i}".encode()


def test_compaction_survives_a_restart(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30, compaction_threshold=2) as db:
        db.put(b"k", b"v1")
        db.flush()
        db.put(b"k", b"v2")
        db.flush()

    with LSMTree(tmp_path) as reopened:
        assert reopened.manifest.sstables == db.manifest.sstables
        assert reopened.get(b"k") == b"v2"
