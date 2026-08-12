"""Crash safety: these tests never call LSMTree.close() before "restarting"
(opening a fresh LSMTree on the same directory), which is exactly what a
`kill -9` followed by a process restart looks like from the engine's
point of view -- there is no graceful shutdown hook to rely on.
"""

from pathlib import Path

import pytest

from lsm.engine import LSMTree


def test_unflushed_writes_survive_a_restart(tmp_path: Path):
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    db.put(b"a", b"1")
    db.put(b"b", b"2")
    db.delete(b"a")
    # No db.close() -- simulates the process dying right here.

    restarted = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    with pytest.raises(KeyError):
        restarted.get(b"a")
    assert restarted.get(b"b") == b"2"
    restarted.close()


def test_flushed_and_unflushed_data_both_survive_a_restart(tmp_path: Path):
    db = LSMTree(tmp_path, memtable_max_bytes=200, compaction_threshold=1000)
    for i in range(30):  # enough to force at least one flush
        db.put(f"flushed-{i:03d}".encode(), f"v{i}".encode())
    assert len(db.manifest.sstables) >= 1
    for i in range(5):  # stays in the memtable/WAL only
        db.put(f"unflushed-{i}".encode(), f"v{i}".encode())
    # No close(): simulated crash with both a committed SSTable and a live WAL.

    restarted = LSMTree(tmp_path, memtable_max_bytes=200, compaction_threshold=1000)
    for i in range(30):
        assert restarted.get(f"flushed-{i:03d}".encode()) == f"v{i}".encode()
    for i in range(5):
        assert restarted.get(f"unflushed-{i}".encode()) == f"v{i}".encode()
    restarted.close()


def test_orphaned_sstable_file_is_swept_on_open(tmp_path: Path):
    db = LSMTree(tmp_path)
    db.put(b"a", b"1")
    db.flush()
    db.close()

    # Simulate a crash between "SSTable file written" and "manifest committed"
    # by dropping an unreferenced .sst file into the directory by hand.
    orphan = tmp_path / "sstable-9999999999.sst"
    orphan.write_bytes(b"not a real sstable, should never be opened")

    restarted = LSMTree(tmp_path)
    assert not orphan.exists()
    assert restarted.get(b"a") == b"1"
    restarted.close()


def test_torn_wal_write_loses_only_the_incomplete_record(tmp_path: Path):
    db = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    db.put(b"a", b"1")  # this record's fsync fully lands
    wal_path = tmp_path / db.manifest.current_wal
    complete_length = wal_path.stat().st_size
    db.put(b"b", b"2")  # this one we'll pretend only partially landed
    full_length = wal_path.stat().st_size
    db.close()

    torn_length = complete_length + (full_length - complete_length) // 2
    data = wal_path.read_bytes()
    wal_path.write_bytes(data[:torn_length])

    restarted = LSMTree(tmp_path, memtable_max_bytes=1 << 30)
    assert restarted.get(b"a") == b"1"
    with pytest.raises(KeyError):
        restarted.get(b"b")
    restarted.close()


def test_replaying_an_empty_wal_starts_clean(tmp_path: Path):
    db = LSMTree(tmp_path)
    db.close()
    restarted = LSMTree(tmp_path)
    with pytest.raises(KeyError):
        restarted.get(b"anything")
    restarted.close()
