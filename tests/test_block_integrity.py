"""Block-level integrity verdicts for the Avro container readers.

The acceptance scenario for SS-261208-B01:

* a small corpus with complete adjacent blocks and a damaged block whose
  declared record count still looks plausible;
* the pure-Python entry (``fastavro._read_py``) and the accelerated Cython
  entry (``fastavro`` / ``fastavro._read``) must give the same stable
  verdict and the same fault block number;
* records of already verified earlier blocks are delivered, while no
  object from a bad block is treated as successful;
* truncation, sync-marker mismatch and clean end of container are distinct
  outcomes;
* reading a valid 32 MiB sample block by block keeps extra RSS at or below
  12 MiB.

Run directly for a human-readable comparison::

    .venv/bin/python tests/test_block_integrity.py

It is also a normal pytest module.
"""

import json
import os
import resource
import subprocess
import sys
from io import BytesIO
from pathlib import Path

import fastavro
from fastavro import _read_py
from fastavro._read_common import (
    AvroBlockError,
    AvroBlockTruncatedError,
    AvroSyncMarkerMismatchError,
)
from fastavro.io.binary_encoder import BinaryEncoder
from fastavro._write_py import write_data, write_header

try:  # pytest package context
    from .conftest import is_testing_cython_modules
except ImportError:  # direct ``python tests/test_block_integrity.py`` run

    def is_testing_cython_modules():
        return hasattr(fastavro.read._read, "CYTHON_MODULE")


SCHEMA = {
    "type": "record",
    "name": "ImportBlock",
    "fields": [
        {"name": "id", "type": "long"},
        {"name": "note", "type": "string"},
    ],
}

SYNC_MARKER = b"0123456789abcdef"  # fastavro.SYNC_SIZE == 16

GROUP0 = [{"id": i, "note": f"note-{i}"} for i in (1, 2, 3)]
GROUP1 = [{"id": i, "note": f"note-{i}"} for i in (10, 11, 12, 13)]
GROUP2 = [{"id": i, "note": f"note-{i}"} for i in (20, 21)]

ALL_RECORDS = GROUP0 + GROUP1 + GROUP2
GOOD_BLOCK_COUNTS = [3, 4, 2]
FAULT_INDEX = 1
FAULT_NUMBER = 2
RSS_LIMIT_BYTES = 12 * 1024 * 1024
RSS_SAMPLE_BYTES = 32 * 1024 * 1024


def _parsed_schema():
    named = {}
    return fastavro.parse_schema(SCHEMA, named, _write_hint=False)


def encode_group(records, codec="null"):
    """Encode records as one block's uncompressed/compressed payload."""
    buf = BytesIO()
    encoder = BinaryEncoder(buf)
    schema = _parsed_schema()
    named = {}
    for record in records:
        write_data(encoder, record, schema, named, "", {})
    raw = buf.getvalue()
    if codec == "null":
        return raw
    if codec == "deflate":
        import zlib

        # Raw deflate payload, matching fastavro's deflate block writer.
        return zlib.compress(raw)[2:-4]
    raise ValueError(f"unsupported codec in test corpus: {codec}")


def build_container(path, blocks, codec="null", sync_marker=SYNC_MARKER):
    """Write a container from explicit block descriptions.

    ``blocks`` is a list of dicts with keys ``count``, ``payload`` and
    optional ``sync``. Returns structural offsets for surgery.
    """
    offsets = []
    with open(path, "wb") as out:
        encoder = BinaryEncoder(out)
        metadata = {
            "avro.schema": json.dumps(SCHEMA),
            "avro.codec": codec,
        }
        write_header(encoder, metadata, sync_marker)
        for block in blocks:
            count_offset = out.tell()
            encoder.write_long(block["count"])
            payload = block["payload"]
            encoder.write_long(len(payload))
            payload_start = out.tell()
            out.write(payload)
            sync_offset = out.tell()
            out.write(block.get("sync", sync_marker))
            block_end = out.tell()
            offsets.append(
                {
                    "count_offset": count_offset,
                    "payload_start": payload_start,
                    "sync_offset": sync_offset,
                    "block_end": block_end,
                }
            )
    return offsets


def build_corpus(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)

    p0 = encode_group(GROUP0)
    p1_full = encode_group(GROUP1)
    p1_short = encode_group(GROUP1[:2])
    p2 = encode_group(GROUP2)
    d0 = encode_group(GROUP0, "deflate")
    d1_short = encode_group(GROUP1[:2], "deflate")
    d2 = encode_group(GROUP2, "deflate")

    paths = {}

    paths["valid_null"] = directory / "valid_null.avro"
    build_container(
        paths["valid_null"],
        [
            {"count": 3, "payload": p0},
            {"count": 4, "payload": p1_full},
            {"count": 2, "payload": p2},
        ],
    )

    paths["valid_deflate"] = directory / "valid_deflate.avro"
    build_container(
        paths["valid_deflate"],
        [
            {"count": 3, "payload": d0},
            {"count": 4, "payload": encode_group(GROUP1, "deflate")},
            {"count": 2, "payload": d2},
        ],
        codec="deflate",
    )

    paths["damaged_count_null"] = directory / "damaged_count_null.avro"
    build_container(
        paths["damaged_count_null"],
        [
            {"count": 3, "payload": p0},
            # Declared count is plausible (4) but only two records are encoded.
            {"count": 4, "payload": p1_short},
            {"count": 2, "payload": p2},
        ],
    )

    paths["damaged_count_deflate"] = directory / "damaged_count_deflate.avro"
    build_container(
        paths["damaged_count_deflate"],
        [
            {"count": 3, "payload": d0},
            {"count": 4, "payload": d1_short},
            {"count": 2, "payload": d2},
        ],
        codec="deflate",
    )

    bad_sync = bytes([SYNC_MARKER[0] ^ 0xFF]) + SYNC_MARKER[1:]
    paths["bad_sync"] = directory / "bad_sync.avro"
    build_container(
        paths["bad_sync"],
        [
            {"count": 3, "payload": p0},
            {"count": 4, "payload": p1_full, "sync": bad_sync},
            {"count": 2, "payload": p2},
        ],
    )

    offsets = build_container(
        directory / "_valid_for_cuts.avro",
        [
            {"count": 3, "payload": p0},
            {"count": 4, "payload": p1_full},
            {"count": 2, "payload": p2},
        ],
    )
    valid_bytes = (directory / "_valid_for_cuts.avro").read_bytes()

    paths["truncated_midblock"] = directory / "truncated_midblock.avro"
    cut = offsets[FAULT_INDEX]["payload_start"] + 3
    paths["truncated_midblock"].write_bytes(valid_bytes[:cut])

    paths["truncated_first_block"] = directory / "truncated_first_block.avro"
    cut = offsets[0]["payload_start"] + 2
    paths["truncated_first_block"].write_bytes(valid_bytes[:cut])

    paths["only_block0"] = directory / "only_block0.avro"
    paths["only_block0"].write_bytes(valid_bytes[: offsets[0]["block_end"]])

    paths["header_only"] = directory / "header_only.avro"
    build_container(paths["header_only"], [])

    return paths


def entry_points():
    """Return ``(name, record_reader, block_reader)`` for both entries."""
    entries = [
        ("python", _read_py.reader, _read_py.block_reader),
    ]
    if is_testing_cython_modules():
        entries.insert(0, ("cython", fastavro.reader, fastavro.block_reader))
    return entries


def collect_records(record_reader, path):
    delivered = []
    error = None
    with open(path, "rb") as fo:
        reader = record_reader(fo)
        try:
            for record in reader:
                delivered.append(record)
        except AvroBlockError as exc:
            error = exc
    return delivered, error


def collect_blocks(block_reader, path):
    blocks = []
    error = None
    with open(path, "rb") as fo:
        reader = block_reader(fo)
        try:
            for block in reader:
                blocks.append(block)
        except AvroBlockError as exc:
            error = exc
    return blocks, error


def assert_fault_block(error, expected_index=FAULT_INDEX):
    assert isinstance(error, AvroBlockError)
    assert error.block_index == expected_index, error
    assert error.block_number == expected_index + 1, error
    assert f"index {expected_index}" in str(error)
    assert f"block {expected_index + 1}" in str(error)


def test_valid_corpus_delivers_all_records(tmp_path):
    paths = build_corpus(tmp_path)
    for name, record_reader, block_reader in entry_points():
        for corpus_name in ("valid_null", "valid_deflate"):
            delivered, error = collect_records(
                record_reader, paths[corpus_name]
            )
            assert error is None, (name, corpus_name, error)
            assert delivered == ALL_RECORDS, (name, corpus_name)

        blocks, error = collect_blocks(block_reader, paths["valid_null"])
        assert error is None, (name, error)
        assert [block.num_records for block in blocks] == GOOD_BLOCK_COUNTS
        assert [block.block_index for block in blocks] == [0, 1, 2]
        assert [block.block_number for block in blocks] == [1, 2, 3]
        assert list(blocks[0]) == GROUP0
        assert list(blocks[1]) == GROUP1
        assert list(blocks[2]) == GROUP2
        assert "block #2 (index 1)" in str(blocks[1])


def test_damaged_count_block_is_atomic_and_numbered(tmp_path):
    paths = build_corpus(tmp_path)
    for corpus_name in ("damaged_count_null", "damaged_count_deflate"):
        for name, record_reader, _block_reader in entry_points():
            delivered, error = collect_records(
                record_reader, paths[corpus_name]
            )
            assert delivered == GROUP0, (name, corpus_name, delivered)
            assert error is not None, (name, corpus_name)
            assert isinstance(error, AvroBlockTruncatedError), (name, error)
            assert isinstance(error, EOFError)
            assert_fault_block(error)
            assert error.declared_records == 4
            assert error.decoded_records == 2
            assert error.stage == "records"
            # The half-decoded objects of the bad block never surface.
            assert all(record["id"] not in (10, 11) for record in delivered)


def test_sync_mismatch_is_distinct_and_numbered(tmp_path):
    paths = build_corpus(tmp_path)
    for name, record_reader, _block_reader in entry_points():
        delivered, error = collect_records(record_reader, paths["bad_sync"])
        assert delivered == GROUP0, (name, delivered)
        assert isinstance(error, AvroSyncMarkerMismatchError), (name, error)
        assert isinstance(error, ValueError)
        assert not isinstance(error, AvroBlockTruncatedError)
        assert_fault_block(error)
        assert error.stage == "sync"
        assert error.expected_sync == SYNC_MARKER
        assert error.actual_sync != SYNC_MARKER
        assert "sync marker mismatch" in str(error)


def test_truncation_is_distinct_and_numbered(tmp_path):
    paths = build_corpus(tmp_path)
    for name, record_reader, _block_reader in entry_points():
        delivered, error = collect_records(
            record_reader, paths["truncated_midblock"]
        )
        assert delivered == GROUP0, (name, delivered)
        assert isinstance(error, AvroBlockTruncatedError), (name, error)
        assert_fault_block(error)
        assert error.stage == "payload"

        delivered_first, error_first = collect_records(
            record_reader, paths["truncated_first_block"]
        )
        assert delivered_first == [], (name, delivered_first)
        assert isinstance(error_first, AvroBlockTruncatedError)
        assert error_first.block_index == 0
        assert error_first.block_number == 1


def test_clean_end_is_normal_completion(tmp_path):
    paths = build_corpus(tmp_path)
    for name, record_reader, _block_reader in entry_points():
        delivered, error = collect_records(record_reader, paths["header_only"])
        assert error is None and delivered == [], (name, error)

        delivered, error = collect_records(
            record_reader, paths["only_block0"]
        )
        assert error is None, (name, error)
        assert delivered == GROUP0, (name, delivered)


def test_block_reader_reports_same_fault_block(tmp_path):
    paths = build_corpus(tmp_path)
    for name, _record_reader, block_reader in entry_points():
        blocks, error = collect_blocks(block_reader, paths["damaged_count_null"])
        assert error is not None and isinstance(error, AvroBlockTruncatedError)
        assert_fault_block(error)
        assert len(blocks) == 1
        assert blocks[0].block_index == 0
        assert list(blocks[0]) == GROUP0

        blocks, error = collect_blocks(block_reader, paths["bad_sync"])
        assert isinstance(error, AvroSyncMarkerMismatchError)
        assert_fault_block(error)
        assert len(blocks) == 1


def test_both_entries_agree_on_verdict(tmp_path):
    paths = build_corpus(tmp_path)
    scenario_files = [
        "valid_null",
        "valid_deflate",
        "damaged_count_null",
        "damaged_count_deflate",
        "bad_sync",
        "truncated_midblock",
        "truncated_first_block",
        "only_block0",
        "header_only",
    ]
    verdicts = {}
    for name, record_reader, _block_reader in entry_points():
        verdicts[name] = {}
        for scenario in scenario_files:
            delivered, error = collect_records(
                record_reader, paths[scenario]
            )
            if error is None:
                verdict = ("ok", None, None, None, [r["id"] for r in delivered])
            else:
                verdict = (
                    type(error).__name__,
                    error.block_index,
                    error.block_number,
                    error.stage,
                    [r["id"] for r in delivered],
                )
            verdicts[name][scenario] = verdict

    names = list(verdicts)
    if len(names) > 1:
        for scenario in scenario_files:
            baseline = verdicts[names[0]][scenario]
            for name in names[1:]:
                assert verdicts[name][scenario] == baseline, (
                    scenario,
                    name,
                    verdicts[name][scenario],
                    baseline,
                )


def test_public_writer_multi_block_roundtrip(tmp_path):
    schema = {
        "type": "record",
        "name": "PublicRoundTrip",
        "fields": [
            {"name": "id", "type": "long"},
            {"name": "text", "type": "string"},
        ],
    }
    records = [
        {"id": i, "text": f"row-{i}-" + ("x" * 24)} for i in range(300)
    ]
    path = tmp_path / "public_multi.avro"
    with open(path, "wb") as out:
        fastavro.writer(out, schema, records, sync_interval=512)

    for name, record_reader, block_reader in entry_points():
        delivered, error = collect_records(record_reader, path)
        assert error is None, (name, error)
        assert delivered == records, name

        blocks, error = collect_blocks(block_reader, path)
        assert error is None, (name, error)
        assert len(blocks) >= 2
        assert sum(block.num_records for block in blocks) == len(records)


def build_rss_sample(path, size_target=RSS_SAMPLE_BYTES):
    schema = {
        "type": "record",
        "name": "RssSample",
        "fields": [
            {"name": "id", "type": "long"},
            {"name": "blob", "type": "string"},
        ],
    }
    # ~250 encoded bytes per record; default sync_interval (16 KiB) keeps
    # each block around a few dozen records.
    records = [{"id": i, "blob": "y" * 240} for i in range(140_000)]
    with open(path, "wb") as out:
        fastavro.writer(out, schema, records)
    actual = Path(path).stat().st_size
    assert actual >= size_target, f"sample only {actual} bytes"
    return actual


def rss_worker(entry, path):
    if entry == "cython":
        from fastavro import block_reader as worker_block_reader
    else:
        from fastavro._read_py import block_reader as worker_block_reader

    baseline_peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    record_count = 0
    with open(path, "rb") as fo:
        for block in worker_block_reader(fo):
            record_count += sum(1 for _ in block)
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        extra_bytes = peak - baseline_peak  # ru_maxrss is in bytes on Darwin
    else:
        extra_bytes = (peak - baseline_peak) * 1024  # KiB -> bytes
    print(
        f"RSS_EXTRA_BYTES={extra_bytes} "
        f"RSS_PEAK_BYTES={peak} RECORDS={record_count} ENTRY={entry}",
        flush=True,
    )
    return extra_bytes, record_count


def run_rss_checks(directory):
    directory = Path(directory)
    sample = directory / "rss_32mib.avro"
    size = build_rss_sample(sample)
    results = {}
    for entry in ("cython", "python"):
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()),
             "--rss-worker", entry, str(sample)],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).resolve().parent.parent),
        )
        if proc.returncode != 0:
            raise AssertionError(
                f"RSS worker {entry} failed:\n"
                f"stdout={proc.stdout}\nstderr={proc.stderr}"
            )
        line = next(
            line for line in proc.stdout.splitlines()
            if line.startswith("RSS_EXTRA_BYTES=")
        )
        values = dict(
            token.split("=", 1) for token in line.split() if "=" in token
        )
        extra = int(values["RSS_EXTRA_BYTES"])
        records = int(values["RECORDS"])
        results[entry] = (extra, records)
        assert extra <= RSS_LIMIT_BYTES, (
            f"{entry}: extra RSS {extra / 1024 / 1024:.2f} MiB "
            f"exceeds 12 MiB limit (sample {size} bytes, {records} records)"
        )
    return size, results


def test_rss_32mib_streaming(tmp_path):
    size, results = run_rss_checks(tmp_path)
    for entry, (extra, records) in results.items():
        assert records == 140_000
        assert extra <= RSS_LIMIT_BYTES
        print(
            f"\n[RSS] {entry}: sample={size / 1024 / 1024:.1f} MiB "
            f"extra={extra / 1024 / 1024:.2f} MiB (limit 12 MiB)"
        )


def _main():
    if len(sys.argv) >= 2 and sys.argv[1] == "--rss-worker":
        entry = sys.argv[2]
        path = sys.argv[3]
        rss_worker(entry, path)
        return 0

    corpus_dir = Path(os.environ.get("TMPDIR", "/tmp")) / "b01" / "test-corpus"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    build_corpus(corpus_dir)
    print(f"small corpus: {corpus_dir}")

    test_functions = [
        obj
        for name, obj in sorted(globals().items())
        if name.startswith("test_") and callable(obj)
    ]
    failures = 0
    for test_fn in test_functions:
        if test_fn.__name__ == "test_rss_32mib_streaming":
            continue  # run separately with reporting below
        try:
            test_fn(corpus_dir)
            print(f"PASS {test_fn.__name__}")
        except Exception as exc:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL {test_fn.__name__}: {type(exc).__name__}: {exc}")

    try:
        size, results = run_rss_checks(corpus_dir)
        for entry, (extra, records) in results.items():
            print(
                f"PASS test_rss_32mib_streaming[{entry}]: "
                f"sample {size / 1024 / 1024:.1f} MiB, "
                f"extra RSS {extra / 1024 / 1024:.2f} MiB, records={records}"
            )
    except Exception as exc:  # noqa: BLE001
        failures += 1
        print(f"FAIL test_rss_32mib_streaming: {type(exc).__name__}: {exc}")

    if failures:
        print(f"\n{failures} check(s) failed")
        return 1
    print("\nAll block-integrity checks passed for both entry points.")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
