import os
import struct
import subprocess
import sys
import textwrap

from cachelib import FileSystemCache
from cachelib.file import READ_DESERIALIZE_ERROR
from cachelib.file import READ_EXPIRED
from cachelib.file import READ_MISSING
from cachelib.file import READ_NULL
from cachelib.file import READ_UNREADABLE
from cachelib.file import READ_VALUE
from cachelib.file import ReadEvidence

# A second process performs an ordinary cache write, which reaches the
# file through the normal atomic ``os.replace`` path.
WRITER = textwrap.dedent(
    """
    import sys
    from cachelib import FileSystemCache

    cache = FileSystemCache(sys.argv[1], threshold=0)
    assert cache.set("race", "replacement-value", timeout=1000)
    """
)


class ControlledClock:
    def __init__(self, value=1000.0):
        self.value = value

    def __call__(self):
        return self.value


class RacingFileSystemCache(FileSystemCache):
    """Interleaves a callback after reading a selected key's header."""

    def __init__(self, cache_dir):
        self.clock = ControlledClock()
        super().__init__(cache_dir, threshold=0, time_func=self.clock)
        self.race_key = None
        self.after_header = None

    def _after_header_read(self, key, position):
        if key == self.race_key and self.after_header is not None:
            self.after_header()


def racing_cache(cache_dir):
    return RacingFileSystemCache(cache_dir)


def run_writer(cache_dir):
    subprocess.run(
        [sys.executable, "-c", WRITER, str(cache_dir)],
        check=True,
        capture_output=True,
    )


def force_header(cache, key, value):
    with open(cache._get_filename(key), "r+b") as f:
        f.seek(0)
        f.write(struct.pack("I", value))


def test_get_many_legacy_signature_order_and_type(tmpdir):
    cache = FileSystemCache(tmpdir, threshold=0)
    cache.set("a", 1)
    cache.set("b", None)
    legacy = cache.get_many("a", "b", "c")
    assert legacy == [1, None, None]
    assert isinstance(legacy, list)
    assert cache.get_many("c") == [None]


def test_get_many_with_evidence_is_list_compatible(tmpdir):
    cache = FileSystemCache(tmpdir, threshold=0)
    cache.set("a", 1)
    cache.set("b", None)
    result = cache.get_many("a", "b", "c", with_evidence=True)
    legacy = cache.get_many("a", "b", "c")
    assert result == legacy
    assert list(result) == legacy
    assert result[0] == 1
    assert result.values == [1, None, None]
    assert [item.position for item in result.evidence] == [0, 1, 2]
    assert [item.category for item in result.evidence] == [
        READ_VALUE,
        READ_NULL,
        READ_MISSING,
    ]


def test_evidence_distinguishes_null_expired_missing_bad_and_unreadable(tmpdir):
    cache = FileSystemCache(tmpdir, threshold=0)
    cache.set("value", "payload")
    cache.set("null", None)
    cache.set("expired", "gone", timeout=1)
    cache.set("corrupt", "gone")
    cache.set("unreadable", "gone")
    force_header(cache, "expired", 1)
    with open(cache._get_filename("corrupt"), "wb") as f:
        f.write(struct.pack("I", 0) + b"not a pickle")
    # A directory where the entry file should be makes open() fail.
    os_path = cache._get_filename("unreadable")
    os.remove(os_path)
    os.mkdir(os_path)

    result = cache.get_many_with_evidence(
        "value", "null", "expired", "absent", "corrupt", "unreadable"
    )
    assert list(result) == ["payload", None, None, None, None, None]
    assert [item.category for item in result.evidence] == [
        READ_VALUE,
        READ_NULL,
        READ_EXPIRED,
        READ_MISSING,
        READ_DESERIALIZE_ERROR,
        READ_UNREADABLE,
    ]
    for item in result.evidence:
        assert isinstance(item, ReadEvidence)
        assert item.category in {
            READ_VALUE,
            READ_NULL,
            READ_EXPIRED,
            READ_MISSING,
            READ_UNREADABLE,
            READ_DESERIALIZE_ERROR,
        }
    assert result.evidence[0].version
    assert result.evidence[0].size > 4
    assert result.evidence[2].expires_at == 1
    assert result.evidence[3].version is None
    assert result.evidence[4].error_type
    assert result.evidence[5].error_type


def test_evidence_ticket_has_no_key_or_business_value(tmpdir):
    cache = FileSystemCache(tmpdir, threshold=0)
    secret = "customer-42-secret"
    cache.set("account", secret)
    cache.set("null", None)
    result = cache.get_many_with_evidence("account", "null")
    rows = result.ticket()
    assert [row["position"] for row in rows] == [0, 1]
    assert [row["category"] for row in rows] == [READ_VALUE, READ_NULL]
    blob = repr(rows)
    assert secret not in blob
    assert "account" not in blob
    for row in rows:
        assert set(row) == {
            "position",
            "key",
            "category",
            "checked_at",
            "version",
            "size",
            "mtime_ns",
            "expires_at",
        }
    # The key marker is stable and reconcilable across batches.
    again = cache.get_many_with_evidence("account", "null").ticket()
    assert [row["key"] for row in again] == [row["key"] for row in rows]
    assert rows[0]["key"] != rows[1]["key"]


def test_evidence_comes_from_the_descriptor_that_was_read(tmpdir):
    cache = racing_cache(tmpdir)
    cache.set("race", "original", timeout=10)
    cache.race_key = "race"
    cache.after_header = lambda: (
        run_writer(tmpdir),
        setattr(cache.clock, "value", cache.clock.value + 200),
    )

    result = cache.get_many_with_evidence("race")
    evidence = result.evidence[0]
    assert list(result) == ["original"]
    assert evidence.category == READ_VALUE
    assert evidence.expires_at == 1010

    # The path now holds the second process's atomic replacement, so its
    # version clue differs from the one recorded for the read.
    now = cache.get_many_with_evidence("race")
    assert list(now) == ["replacement-value"]
    assert now.evidence[0].version != evidence.version


def test_truncated_header_is_unreadable_not_deserialize_error(tmpdir):
    cache = racing_cache(tmpdir)
    cache.set("short", "value")
    with open(cache._get_filename("short"), "wb") as f:
        f.write(b"\x01")

    result = cache.get_many_with_evidence("short")
    row = result.evidence[0]
    assert list(result) == [None]
    assert row.category == READ_UNREADABLE
    assert row.error_type == "EOFError"
    assert row.size == 1


def test_two_batches_in_a_row_do_not_leak_evidence(tmpdir):
    cache = racing_cache(tmpdir)
    cache.set("race", "first", timeout=10)
    cache.set("null", None)
    cache.set("expired", "old", timeout=1)
    cache.set("bad", "x")
    force_header(cache, "expired", 1)
    with open(cache._get_filename("bad"), "wb") as f:
        f.write(struct.pack("I", 0) + b"broken")

    first = cache.get_many_with_evidence("race", "null", "expired", "bad")
    assert list(first) == ["first", None, None, None]
    assert [row.category for row in first.evidence] == [
        READ_VALUE,
        READ_NULL,
        READ_EXPIRED,
        READ_DESERIALIZE_ERROR,
    ]

    # Round two: `race` is replaced after its header read, the clock is
    # advanced, `expired` is rewritten as fresh, and the bad sample stays.
    cache.race_key = "race"
    cache.after_header = lambda: (
        run_writer(tmpdir),
        setattr(cache.clock, "value", cache.clock.value + 200),
    )
    assert cache.set("null", None, timeout=1000)
    assert cache.set("expired", "fresh", timeout=1000)

    second = cache.get_many_with_evidence("race", "null", "expired", "bad")
    # The value still comes from the descriptor the reader actually
    # opened; the clock advance does not retroactively expire it.
    assert list(second) == ["first", None, "fresh", None]
    assert [row.category for row in second.evidence] == [
        READ_VALUE,
        READ_NULL,
        READ_VALUE,
        READ_DESERIALIZE_ERROR,
    ]
    # Rows are per-batch objects and versions track the read file.
    assert second.evidence[0].version == first.evidence[0].version
    assert second.evidence[2].version != first.evidence[2].version
    assert first.ticket() != second.ticket()

    sealed = cache.get_many_with_evidence("race")
    assert list(sealed) == ["replacement-value"]
    assert sealed.evidence[0].version != first.evidence[0].version


def test_clock_advance_between_open_and_check_classifies_expired(tmpdir):
    cache = racing_cache(tmpdir)
    cache.set("short", "lived", timeout=100)
    cache.race_key = "short"
    cache.after_header = lambda: setattr(cache.clock, "value", 2000.0)
    result = cache.get_many_with_evidence("short")
    assert list(result) == ["lived"]
    assert result.evidence[0].category == READ_VALUE

    # The next read is past the header's expiry, so it is reported as
    # expired rather than as a missing or null value.
    later = cache.get_many_with_evidence("short")
    assert list(later) == [None]
    assert later.evidence[0].category == READ_EXPIRED
    assert later.evidence[0].expires_at == 1100
