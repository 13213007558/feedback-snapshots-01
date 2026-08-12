import random

import pytest

from lsm.skiplist import SkipList


def test_put_get_basic():
    sl = SkipList()
    sl.put(b"a", b"1")
    sl.put(b"b", b"2")
    assert sl.get(b"a") == b"1"
    assert sl.get(b"b") == b"2"
    with pytest.raises(KeyError):
        sl.get(b"c")


def test_overwrite_updates_value_not_count():
    sl = SkipList()
    sl.put(b"a", b"1")
    sl.put(b"a", b"2")
    assert len(sl) == 1
    assert sl.get(b"a") == b"2"


def test_tombstone_is_a_recorded_none_not_absence():
    sl = SkipList()
    sl.put(b"a", b"1")
    sl.put(b"a", None)
    assert b"a" in sl
    assert sl.get(b"a") is None
    with pytest.raises(KeyError):
        sl.get(b"never-inserted")


def test_iteration_is_sorted():
    random.seed(1)
    keys = [f"{i:05d}".encode() for i in range(500)]
    shuffled = keys[:]
    random.shuffle(shuffled)

    sl = SkipList()
    for key in shuffled:
        sl.put(key, key)

    assert [key for key, _ in sl] == sorted(keys)


def test_items_from_skips_earlier_keys():
    sl = SkipList()
    for i in range(20):
        sl.put(f"{i:03d}".encode(), b"v")
    result = [key for key, _ in sl.items_from(b"010")]
    assert result == sorted(result)
    assert result[0] == b"010"
    assert b"009" not in result


def test_approx_bytes_tracks_overwrites():
    sl = SkipList()
    sl.put(b"key", b"short")
    after_first = sl.approx_bytes
    sl.put(b"key", b"a much longer value than before")
    assert sl.approx_bytes > after_first
    sl.put(b"key", b"x")
    assert sl.approx_bytes < after_first


@pytest.mark.parametrize("n", [1, 2, 50, 1000])
def test_matches_dict_under_random_operations(n):
    random.seed(n)
    reference: dict[bytes, bytes] = {}
    sl = SkipList()
    keys = [f"k{i}".encode() for i in range(max(n // 5, 5))]

    for _ in range(n):
        key = random.choice(keys)
        if random.random() < 0.2:
            reference.pop(key, None)
            sl.put(key, None)
        else:
            value = str(random.random()).encode()
            reference[key] = value
            sl.put(key, value)

    for key in keys:
        if key in reference:
            assert sl.get(key) == reference[key]
        else:
            assert key not in sl or sl.get(key) is None
