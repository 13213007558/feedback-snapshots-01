import random
from pathlib import Path

import pytest

from lsm.sstable import SSTable, write_sstable


def _write(tmp_path: Path, entries, name="table.sst") -> SSTable:
    path = tmp_path / name
    write_sstable(path, entries)
    return SSTable(path)


def test_get_present_and_absent_keys(tmp_path: Path):
    entries = [(f"{i:04d}".encode(), f"v{i}".encode()) for i in range(200)]
    table = _write(tmp_path, entries)
    try:
        for key, value in entries:
            assert table.get(key) == value
        with pytest.raises(KeyError):
            table.get(b"9999")
        with pytest.raises(KeyError):
            table.get(b"-001")
    finally:
        table.close()


def test_tombstone_is_readable_as_none(tmp_path: Path):
    entries = [(b"a", b"1"), (b"b", None), (b"c", b"3")]
    table = _write(tmp_path, entries)
    try:
        assert table.get(b"a") == b"1"
        assert table.get(b"b") is None
        assert table.get(b"c") == b"3"
    finally:
        table.close()


def test_iter_entries_returns_everything_in_order(tmp_path: Path):
    entries = [(f"{i:04d}".encode(), f"v{i}".encode()) for i in range(300)]
    table = _write(tmp_path, entries)
    try:
        assert list(table.iter_entries()) == entries
    finally:
        table.close()


def test_sparse_index_spans_multiple_blocks(tmp_path: Path):
    # More than a few multiples of INDEX_INTERVAL (16), so lookups must
    # binary-search into the middle of the sparse index and then linear
    # scan within a block, not just hit the first entry.
    entries = [(f"{i:05d}".encode(), str(i).encode()) for i in range(1000)]
    table = _write(tmp_path, entries)
    try:
        rng = random.Random(3)
        for _ in range(200):
            i = rng.randrange(1000)
            key = f"{i:05d}".encode()
            assert table.get(key) == str(i).encode()
    finally:
        table.close()


def test_bloom_filter_prunes_absent_keys(tmp_path: Path):
    entries = [(f"{i:04d}".encode(), b"v") for i in range(0, 1000, 2)]  # even keys only
    table = _write(tmp_path, entries)
    try:
        for i in range(1, 1000, 2):  # odd keys were never inserted
            key = f"{i:04d}".encode()
            with pytest.raises(KeyError):
                table.get(key)
    finally:
        table.close()


def test_min_max_key_and_range_pruning(tmp_path: Path):
    entries = [(f"{i:04d}".encode(), b"v") for i in range(100, 200)]
    table = _write(tmp_path, entries)
    try:
        assert table.min_key == b"0100"
        assert table.max_key == b"0199"
        assert not table.may_contain(b"0000")
        assert not table.may_contain(b"9999")
        assert table.may_contain(b"0150")
    finally:
        table.close()


def test_single_entry_table(tmp_path: Path):
    table = _write(tmp_path, [(b"only", b"value")])
    try:
        assert table.get(b"only") == b"value"
        with pytest.raises(KeyError):
            table.get(b"other")
    finally:
        table.close()
