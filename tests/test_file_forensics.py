import os
import struct

from cachelib import BatchReadReport
from cachelib import FileSystemCache
from cachelib import ReadStatus


class FakeClock:
    """Deterministic stand-in for time.time shared by every cache call."""

    def __init__(self, start):
        self.current = float(start)

    def __call__(self):
        return self.current

    def advance(self, seconds):
        self.current += seconds


class RacedReplacingCache(FileSystemCache):
    """Replaces one key after its header is read, mirroring another process
    performing a normal atomic write while our read is in flight."""

    def __init__(self, *args, clock, race_key, replacement, **kwargs):
        super().__init__(*args, time_func=clock, **kwargs)
        self._clock = clock
        self._race_key = race_key
        self._replacement = replacement

    def _after_header_read(self, key, filename):
        if key != self._race_key:
            return
        # Advance the clock first so the old version is already expired at
        # the moment its header is evaluated, then let the other "process"
        # publish a fresh persistent version atomically.
        self._clock.advance(100)
        assert self.set(self._race_key, self._replacement, timeout=0)


def _evidence_by_position(report, keys):
    assert isinstance(report, BatchReadReport)
    assert len(report.evidence) == len(keys)
    return {position: item for position, item in enumerate(report.evidence)}


def _make_unreadable(cache, key):
    # Truncate to zero bytes: the four-byte header can no longer be parsed,
    # so the read is unreadable rather than a deserialization failure.
    with open(cache._get_filename(key), "wb"):
        pass


def _corrupt_payload(cache, key):
    # Keep a valid four-byte header so the failure happens in the payload.
    with open(cache._get_filename(key), "wb") as f:
        f.write(struct.pack("I", 0) + b"not-a-pickle-stream")


def test_forensic_batch_reads_classify_every_request_position(tmp_path):
    cache_dir = tmp_path / "cache"
    clock = FakeClock(10_000)
    cache = FileSystemCache(cache_dir, threshold=0, time_func=clock)

    # First batch: a normal value, a genuine None, an expiring entry, an
    # unreadable entry and a key that was never written.
    round_one_keys = [
        "key-alpha",
        "key-empty",
        "key-falsey",
        "key-expiring",
        "key-unreadable",
        "key-absent",
    ]
    cache.set("key-alpha", {"payload": "round-one"}, timeout=0)
    cache.set("key-empty", None, timeout=0)
    cache.set("key-falsey", False, timeout=0)
    cache.set("key-expiring", "stale", timeout=10)
    cache.set("key-unreadable", "locked", timeout=0)
    _make_unreadable(cache, "key-unreadable")

    clock.advance(50)
    round_one_legacy = cache.get_many(*round_one_keys)
    assert round_one_legacy == [
        {"payload": "round-one"},
        None,
        False,
        None,
        None,
        None,
    ]

    round_one = cache.get_many(*round_one_keys, evidence=True)
    assert round_one.values == round_one_legacy
    first_evidence = _evidence_by_position(round_one, round_one_keys)
    expected_first = [
        ReadStatus.ok,
        ReadStatus.ok,
        ReadStatus.ok,
        ReadStatus.expired,
        ReadStatus.unreadable,
        ReadStatus.missing,
    ]
    assert [item.status for item in round_one.evidence] == expected_first

    for position, key in enumerate(round_one_keys):
        item = first_evidence[position]
        assert item.key_marker == cache._key_marker(key)
        assert item.key_marker == os.path.basename(cache._get_filename(key))

    # Genuine None and False stay readable; only the missing entry lacks a
    # version, while readable entries retain the inspected file identity.
    assert first_evidence[1].status == ReadStatus.ok
    assert first_evidence[1].version is not None
    assert first_evidence[2].status == ReadStatus.ok
    assert first_evidence[2].version is not None
    expired_item = first_evidence[3]
    assert expired_item.expires_at == 10_010
    assert expired_item.observed_at == 10_050
    assert expired_item.version is not None
    assert first_evidence[4].version is None
    assert first_evidence[5].version is None
    assert all(item.error_type is None for item in round_one.evidence)

    # Mutate state between batches: one good entry becomes corrupt, one
    # missing entry appears, and a fresh broken sample is written.
    _corrupt_payload(cache, "key-alpha")
    cache.set("key-absent", "now-present", timeout=0)
    cache.set("key-broken", b"will-be-broken", timeout=0)
    _corrupt_payload(cache, "key-broken")

    # Same directory and clock lineage: this models another process acting on
    # the same cache store, not a fresh store that could fill evidence gaps.
    race_clock = FakeClock(clock.current)
    race_cache = RacedReplacingCache(
        cache_dir,
        threshold=0,
        clock=race_clock,
        race_key="key-raced",
        replacement={"payload": "round-two"},
    )
    race_cache.set("key-raced", {"payload": "round-one"}, timeout=10)
    old_version = os.stat(race_cache._get_filename("key-raced"))

    round_two_keys = [
        "key-raced",
        "key-empty",
        "key-broken",
        "key-alpha",
        "key-absent",
        "key-unreadable",
        "key-still-absent",
    ]
    round_two = race_cache.get_many(*round_two_keys, evidence=True)
    assert round_two.values == [
        None,
        None,
        None,
        None,
        "now-present",
        None,
        None,
    ]
    # After the forensic read completes, a plain read sees the freshly
    # published replacement; the evidence above still pins the old version.
    assert race_cache.get_many("key-raced") == [{"payload": "round-two"}]

    expected_second = [
        ReadStatus.expired,
        ReadStatus.ok,
        ReadStatus.deserialize_failed,
        ReadStatus.deserialize_failed,
        ReadStatus.ok,
        ReadStatus.unreadable,
        ReadStatus.missing,
    ]
    assert [item.status for item in round_two.evidence] == expected_second

    # The race evidence must describe the version inspected, not the new
    # file now reachable through the same path.
    raced_item = round_two.evidence[0]
    assert raced_item.version is not None
    assert raced_item.version.inode == old_version.st_ino
    assert raced_item.version.device == old_version.st_dev
    assert raced_item.version.size == old_version.st_size
    current_version = os.stat(race_cache._get_filename("key-raced"))
    assert current_version.st_ino != old_version.st_ino
    assert race_cache.get("key-raced") == {"payload": "round-two"}
    assert raced_item.observed_at == clock.current + 100

    broken_item = round_two.evidence[2]
    assert broken_item.error_type in {"UnpicklingError", "EOFError"}
    assert round_two.evidence[3].error_type in {"UnpicklingError", "EOFError"}
    assert all(
        item.error_type is None
        for position, item in enumerate(round_two.evidence)
        if position not in {2, 3}
    )

    # Batch isolation: the first report keeps its own classifications even
    # though alpha was corrupted and absent was filled in by batch two.
    assert [item.status for item in round_one.evidence] == expected_first
    assert round_one.values == round_one_legacy

    # Public ticket fields carry markers and version clues only: no key text,
    # no business payload and no serialized bytes.
    serialized_report = repr((round_one.evidence, round_two.evidence))
    for secret in ("round-one", "round-two", "stale", "not-a-pickle-stream"):
        assert secret not in serialized_report
    for key in (*round_one_keys, *round_two_keys):
        assert key not in serialized_report
    for item in (*round_one.evidence, *round_two.evidence):
        assert item.key_marker in serialized_report


def test_forensic_read_defaults_to_legacy_return_and_order(tmp_path):
    cache = FileSystemCache(tmp_path, threshold=0)
    cache.set("one", 1, timeout=0)
    cache.set("two", None, timeout=0)

    result = cache.get_many("two", "one", "missing")
    assert result == [None, 1, None]
    assert isinstance(result, list)

    report = cache.get_many("two", "one", "missing", evidence=True)
    assert report.values == [None, 1, None]
    assert [item.status for item in report.evidence] == [
        ReadStatus.ok,
        ReadStatus.ok,
        ReadStatus.missing,
    ]
