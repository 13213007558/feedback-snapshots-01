from pathlib import Path

from lsm.wal import WriteAheadLog


def test_append_and_replay_round_trip(tmp_path: Path):
    path = tmp_path / "wal.log"
    wal = WriteAheadLog(path)
    wal.append(b"a", b"1")
    wal.append(b"b", b"2")
    wal.append(b"a", None)  # delete
    wal.close()

    replayed = list(WriteAheadLog.replay(path))
    assert replayed == [(b"a", b"1"), (b"b", b"2"), (b"a", None)]


def test_replay_missing_file_yields_nothing(tmp_path: Path):
    assert list(WriteAheadLog.replay(tmp_path / "does-not-exist.log")) == []


def test_replay_stops_cleanly_at_truncated_tail(tmp_path: Path):
    """Simulates a crash mid-write: the last record's bytes never fully hit disk."""
    path = tmp_path / "wal.log"
    wal = WriteAheadLog(path)
    wal.append(b"a", b"1")
    wal.append(b"b", b"2")
    wal.close()

    good_bytes = path.read_bytes()
    wal2 = WriteAheadLog(path)
    wal2.append(b"c", b"3")
    wal2.close()
    full_bytes = path.read_bytes()

    # Truncate partway into the third record, as if the process died
    # mid-fwrite before the OS finished flushing it.
    partial_length = len(good_bytes) + (len(full_bytes) - len(good_bytes)) // 2
    path.write_bytes(full_bytes[:partial_length])

    replayed = list(WriteAheadLog.replay(path))
    assert replayed == [(b"a", b"1"), (b"b", b"2")]


def test_replay_stops_at_corrupted_checksum(tmp_path: Path):
    path = tmp_path / "wal.log"
    wal = WriteAheadLog(path)
    wal.append(b"a", b"1")
    wal.close()

    data = bytearray(path.read_bytes())
    # Flip a bit inside the payload without changing the length prefix,
    # so the corruption is only detectable via the CRC32.
    data[-1] ^= 0xFF
    path.write_bytes(bytes(data))

    assert list(WriteAheadLog.replay(path)) == []


def test_large_values_round_trip(tmp_path: Path):
    path = tmp_path / "wal.log"
    wal = WriteAheadLog(path)
    big_value = b"x" * 100_000
    wal.append(b"big", big_value)
    wal.close()

    assert list(WriteAheadLog.replay(path)) == [(b"big", big_value)]
