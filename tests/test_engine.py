from pathlib import Path

import pytest

from lsm.engine import LSMTree


def test_put_get_delete(tmp_path: Path):
    with LSMTree(tmp_path) as db:
        db.put(b"a", b"1")
        db.put(b"b", b"2")
        assert db.get(b"a") == b"1"
        db.delete(b"a")
        with pytest.raises(KeyError):
            db.get(b"a")
        assert db.get(b"b") == b"2"


def test_overwrite_returns_latest_value(tmp_path: Path):
    with LSMTree(tmp_path) as db:
        db.put(b"k", b"1")
        db.put(b"k", b"2")
        db.put(b"k", b"3")
        assert db.get(b"k") == b"3"


def test_get_missing_key_raises(tmp_path: Path):
    with LSMTree(tmp_path) as db:
        with pytest.raises(KeyError):
            db.get(b"missing")


def test_flush_moves_data_from_memtable_to_sstable(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30) as db:
        for i in range(50):
            db.put(f"k{i}".encode(), f"v{i}".encode())
        assert len(db.memtable) == 50
        db.flush()
        assert len(db.memtable) == 0
        assert len(db.manifest.sstables) == 1
        for i in range(50):
            assert db.get(f"k{i}".encode()) == f"v{i}".encode()


def test_automatic_flush_on_size_threshold(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=200, compaction_threshold=1000) as db:
        for i in range(200):
            db.put(f"key-{i:04d}".encode(), f"value-{i:04d}".encode())
        assert len(db.manifest.sstables) > 1
        for i in range(200):
            assert db.get(f"key-{i:04d}".encode()) == f"value-{i:04d}".encode()


def test_reads_prefer_memtable_over_sstable(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30) as db:
        db.put(b"k", b"old")
        db.flush()
        db.put(b"k", b"new")
        assert db.get(b"k") == b"new"


def test_delete_after_flush_shadows_sstable_value(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30) as db:
        db.put(b"k", b"v")
        db.flush()
        db.delete(b"k")
        with pytest.raises(KeyError):
            db.get(b"k")


def test_scan_returns_sorted_live_keys_across_memtable_and_sstables(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30) as db:
        for i in range(0, 20, 2):
            db.put(f"{i:03d}".encode(), b"even")
        db.flush()
        for i in range(1, 20, 2):
            db.put(f"{i:03d}".encode(), b"odd")
        db.delete(b"010")

        result = list(db.scan())
        keys = [k for k, _ in result]
        assert keys == sorted(keys)
        assert b"010" not in keys
        assert len(result) == 19


def test_scan_respects_start_and_end_bounds(tmp_path: Path):
    with LSMTree(tmp_path, memtable_max_bytes=1 << 30) as db:
        for i in range(20):
            db.put(f"{i:03d}".encode(), str(i).encode())
        result = [k for k, _ in db.scan(start=b"005", end=b"010")]
        assert result == [f"{i:03d}".encode() for i in range(5, 10)]


def test_put_rejects_none_value(tmp_path: Path):
    with LSMTree(tmp_path) as db:
        with pytest.raises(ValueError):
            db.put(b"k", None)


def test_reopen_without_writes_is_idempotent(tmp_path: Path):
    with LSMTree(tmp_path) as db:
        db.put(b"a", b"1")
        db.flush()
    with LSMTree(tmp_path) as db:
        assert db.get(b"a") == b"1"
    with LSMTree(tmp_path) as db:
        assert db.get(b"a") == b"1"
