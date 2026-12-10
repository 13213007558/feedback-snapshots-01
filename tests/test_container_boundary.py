"""Regression: independent Avro containers must not merge across boundaries.

Several small Avro files are scanned as one merged stream.  A file whose tail
is damaged must not donate its follower's first records to the previous file:

* the first and last batch of every healthy file stay attributed to that file,
* a file with a missing/incomplete tail fails deterministically (block index,
  offset and byte stage) *before* any record of the next file is released,
* the next complete file yields exactly the records it yields when read alone,
* the pure-Python (``fastavro._read_py``) and accelerated (``fastavro._read``)
  entries agree on delivered counts and failure attribution,
* scanning a 64 MiB healthy sample does not grow resident memory materially.
"""

import resource
import sys
from io import BytesIO

import pytest

import fastavro
from fastavro import _read_py
from fastavro._read_common import (
    AvroBlockTruncatedError,
    AvroSyncMarkerMismatchError,
)
from fastavro.read import scan_containers

try:  # pragma: no cover - the Cython module is optional in some builds
    from fastavro._read import CYTHON_MODULE
except ImportError:  # pragma: no cover
    CYTHON_MODULE = None


SCHEMA = {
    "type": "record",
    "name": "ScanRow",
    "fields": [
        {"name": "id", "type": "long"},
        {"name": "source", "type": "string"},
    ],
}

# A fixed 16-byte marker shared by every file, so the recovery code cannot rely
# on random markers differing between containers.
SYNC_MARKER = b"--shared-sync!!!"
assert len(SYNC_MARKER) == 16

ENTRIES = [(fastavro, "cython"), (_read_py, "python")]
LABELS = {label: module for module, label in ENTRIES}
if CYTHON_MODULE is None:
    ENTRIES = [(fastavro, "python")]
    LABELS = {"python": fastavro}


def _make(name, count, codec="null", sync_interval=64, sync_marker=SYNC_MARKER):
    output = BytesIO()
    fastavro.writer(
        output,
        SCHEMA,
        ({"id": i, "source": name} for i in range(count)),
        codec=codec,
        sync_interval=sync_interval,
        sync_marker=sync_marker,
    )
    return output.getvalue()


def _collect(module, data, as_sequence=False):
    """Scan ``data`` and group outcomes by the container they belong to."""
    if as_sequence:
        sources = [BytesIO(part) for part in data]
    else:
        sources = [BytesIO(data)]
    grouped = {}
    for item in module.scan_containers(module.reader, sources):
        entry = grouped.setdefault(item.container_index, {"records": [], "failure": None})
        if item.failure is None:
            entry["records"].append(item.record)
        else:
            assert entry["failure"] is None, "one failure per container"
            entry["failure"] = item.failure
    return grouped


@pytest.fixture(scope="module")
def corpus():
    return {
        "A": _make("A", 48),
        "B": _make("B", 33),
        "C": _make("C", 17, codec="deflate"),
    }


@pytest.mark.parametrize("module,label", ENTRIES, ids=lambda value: getattr(value, "__name__", value))
def test_healthy_concatenation_keeps_ownership(module, label, corpus):
    A, B, C = corpus["A"], corpus["B"], corpus["C"]
    grouped = _collect(module, A + B + C)
    assert sorted(grouped) == [0, 1, 2]
    for index, source, expected in ((0, "A", 48), (1, "B", 33), (2, "C", 17)):
        records = grouped[index]["records"]
        assert len(records) == expected
        assert records[0]["source"] == source and records[0]["id"] == 0
        assert records[-1]["source"] == source and records[-1]["id"] == expected - 1
        assert grouped[index]["failure"] is None
    # The same files supplied one stream at a time must agree.
    assert _collect(module, (A, B, C), as_sequence=True) == grouped


@pytest.mark.parametrize("module,label", ENTRIES, ids=lambda value: getattr(value, "__name__", value))
def test_missing_tail_sync_fails_before_follower(module, label, corpus):
    A, B, C = corpus["A"], corpus["B"], corpus["C"]
    damaged = A[:-5] + B + C
    standalone = _collect(module, B)
    grouped = _collect(module, damaged)

    records = grouped[0]["records"]
    # Only verified A records were delivered; no B/C record leaked into A.
    assert all(row["source"] == "A" for row in records)
    assert len(records) > 0
    failure = grouped[0]["failure"]
    assert isinstance(failure, AvroSyncMarkerMismatchError)
    assert failure.stage == "sync"
    assert failure.block_index is not None
    assert failure.block_offset is not None

    assert len(grouped[1]["records"]) == len(standalone[0]["records"])
    assert grouped[1]["records"] == standalone[0]["records"]
    assert len(grouped[2]["records"]) == 17


@pytest.mark.parametrize("module,label", ENTRIES, ids=lambda value: getattr(value, "__name__", value))
def test_truncated_payload_fails_before_follower(module, label, corpus):
    A, B, C = corpus["A"], corpus["B"], corpus["C"]
    damaged = A[: len(A) - 60] + B + C
    grouped = _collect(module, damaged)
    records = grouped[0]["records"]
    assert all(row["source"] == "A" for row in records)
    failure = grouped[0]["failure"]
    assert isinstance(failure, AvroBlockTruncatedError)
    assert failure.block_index is not None
    assert failure.block_offset is not None
    assert len(grouped[1]["records"]) == 33
    assert len(grouped[2]["records"]) == 17


def test_entries_agree_on_failure_attribution(corpus):
    if CYTHON_MODULE is None:
        pytest.skip("Cython entry not available")
    A, B, C = corpus["A"], corpus["B"], corpus["C"]
    entries = []
    for module, _label in ENTRIES:
        grouped = _collect(module, A[:-5] + B + C)
        summary = {
            index: (
                len(entry["records"]),
                None if entry["failure"] is None else (
                    type(entry["failure"]).__name__,
                    entry["failure"].block_index,
                    entry["failure"].block_offset,
                    entry["failure"].stage,
                ),
            )
            for index, entry in grouped.items()
        }
        entries.append(summary)
    assert entries[0] == entries[1]


def _peak_rss_bytes():
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return value if sys.platform == "darwin" else value * 1024


def _rss_child(entry, data_dir):
    """Run one entry against a freshly built 64 MiB sample in a child process.

    Building the sample in the same process would inflate ``ru_maxrss`` before
    the baseline is taken, so the sample is written to disk once and only the
    scan is measured against a clean process.
    """
    module = LABELS[entry]
    import os

    path = os.path.join(data_dir, "large.avro")
    baseline = _peak_rss_bytes()
    count = 0
    with open(path, "rb") as source:
        for item in module.scan_containers(module.reader, [source]):
            assert item.failure is None
            count += 1
    peak = _peak_rss_bytes()
    print(f"EXTRA_BYTES={peak - baseline} RECORDS={count}")


def test_healthy_64_mib_scan_extra_rss(tmp_path):
    import os
    import subprocess

    total = 64 * 1024 * 1024
    payload = b"x" * 120
    # ~125 encoded bytes per row (varints + bytes length prefix).
    rows = (total // 125) + 1
    path = tmp_path / "large.avro"
    data = _make_large(rows, payload)
    path.write_bytes(data)
    assert len(data) >= total
    assert os.stat(path).st_size >= total
    for module, label in ENTRIES:
        result = subprocess.run(
            [
                sys.executable,
                __file__,
                "--rss-child",
                label,
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, (label, result.stdout, result.stderr)
        line = next(
            line for line in result.stdout.splitlines()
            if line.startswith("EXTRA_BYTES=")
        )
        values = dict(token.split("=", 1) for token in line.split())
        assert int(values["RECORDS"]) == rows
        assert int(values["EXTRA_BYTES"]) < 12 * 1024 * 1024, (label, values)


def _make_large(rows, payload):
    schema = {
        "type": "record",
        "name": "LargeRow",
        "fields": [
            {"name": "id", "type": "long"},
            {"name": "blob", "type": "bytes"},
        ],
    }
    output = BytesIO()
    fastavro.writer(
        output,
        schema,
        ({"id": i, "blob": payload} for i in range(rows)),
    )
    return output.getvalue()


if __name__ == "__main__":
    import sys as _sys

    if len(_sys.argv) > 1 and _sys.argv[1] == "--rss-child":
        _rss_child(_sys.argv[2], _sys.argv[3])
