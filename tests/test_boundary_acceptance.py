"""Repeatable boundary acceptance for containerless (schemaless) reading.

This pins the behaviour described in SS-261208-B03:

* An old writer encodes a union whose selected branch is an enum carrying a
  legal symbol that the new reader no longer declares. The reader enum has a
  compatibility ``default``, so that *legal writer symbol* is resolved to the
  default.
* Corrupted records carry an out-of-domain index at one of the two index
  boundaries -- the union branch selector or the enum symbol index. Such
  records must be rejected deterministically. A negative index in particular
  must not silently wrap through Python's negative list indexing onto a tail
  writer symbol and then be masked by the reader default.
* Both decoding entries -- the Cython-backed ``fastavro.schemaless_reader``
  and the pure-Python ``fastavro._read_py.schemaless_reader`` -- must classify
  the failure identically and consume the same number of bytes.
* A record that is judged incomplete/corrupt must not affect the next complete
  record decoded in the same process (or the same stream when the caller
  advances to the consumed position).
* The healthy group keeps its throughput on the bare-record entry.

All wire bytes below are fixed and hand-encoded with the same zig-zag varint
rules as the Avro binary format; the healthy blobs are additionally asserted
to be byte-identical to :func:`fastavro.schemaless_writer` output.
"""

import time
from io import BytesIO

import pytest

import fastavro
from fastavro import _read_py
from fastavro.read import SchemaResolutionError


CYTHON_READER = fastavro.schemaless_reader
PYTHON_READER = _read_py.schemaless_reader
READERS = [CYTHON_READER, PYTHON_READER]
READER_IDS = ["cython_entry", "pure_python_entry"]

# Throughput floor for the healthy group. The pre-hardening C entry sustains
# well above 150k tiny records/s on the acceptance machine; the added index
# domain checks are a couple of integer comparisons per index, so the gate is
# deliberately conservative and only guards against gross regressions. The
# strict >= 90% before/after comparison is produced by
# ``benchmark/boundary_acceptance_perf.py``.
MIN_HEALTHY_RPS = 20_000


# Old writer schema: a record with a union field whose enum still knows the
# retired ``RETIRED_LEGACY`` symbol at writer index 2.
WRITER_SCHEMA = {
    "type": "record",
    "name": "Envelope",
    "namespace": "acceptance.b03",
    "fields": [
        {
            "name": "payload",
            "type": [
                "null",
                {
                    "type": "enum",
                    "name": "LegacyStatus",
                    "namespace": "acceptance.b03",
                    "symbols": ["ACTIVE", "PENDING", "RETIRED_LEGACY"],
                },
            ],
        }
    ],
}

# New reader schema: the enum lost the retired symbol but declares the
# compatibility default used for legal-but-unknown writer symbols.
READER_SCHEMA = {
    "type": "record",
    "name": "Envelope",
    "namespace": "acceptance.b03",
    "fields": [
        {
            "name": "payload",
            "type": [
                "null",
                {
                    "type": "enum",
                    "name": "LegacyStatus",
                    "namespace": "acceptance.b03",
                    "symbols": ["ACTIVE", "PENDING"],
                    "default": "PENDING",
                },
            ],
        }
    ],
}

READER_ENUM_DEFAULT = "PENDING"

# A non-union enum pair so the enum-index boundary is also exercised without
# a union selector in front of it.
DIRECT_ENUM_WRITER = {
    "type": "enum",
    "name": "DirectStatus",
    "symbols": ["A", "B", "RETIRED_DIRECT"],
}
DIRECT_ENUM_READER = {
    "type": "enum",
    "name": "DirectStatus",
    "symbols": ["A", "B"],
    "default": "B",
}


def zigzag_varint(value):
    """Encode a signed integer as an Avro zig-zag variable-length int."""
    if value >= 0:
        unsigned = (value << 1) & 0xFFFFFFFFFFFFFFFF
    else:
        unsigned = ((-value) << 1) - 1
    encoded = bytearray()
    while True:
        byte = unsigned & 0x7F
        unsigned >>= 7
        if unsigned:
            encoded.append(byte | 0x80)
        else:
            encoded.append(byte)
            break
    return bytes(encoded)


# name, fixed wire blob, writer record, expected decoded record
HEALTHY_RECORDS = [
    (
        "null_branch",
        b"\x00",
        {"payload": None},
        {"payload": None},
    ),
    (
        "known_active_symbol_preserved",
        zigzag_varint(1) + zigzag_varint(0),
        {"payload": "ACTIVE"},
        {"payload": "ACTIVE"},
    ),
    (
        "known_pending_symbol_preserved",
        zigzag_varint(1) + zigzag_varint(1),
        {"payload": "PENDING"},
        {"payload": "PENDING"},
    ),
    (
        "legal_retired_symbol_uses_compat_default",
        zigzag_varint(1) + zigzag_varint(2),
        {"payload": "RETIRED_LEGACY"},
        {"payload": READER_ENUM_DEFAULT},
    ),
]

# name, fixed wire blob, expected exception classification, stream position
# after the failed call (``BytesIO.tell()``), and the boundary it exercises.
BOUNDARY_FAILURES = [
    # --- union branch index boundary -------------------------------------
    (
        "union_index_empty_stream",
        b"",
        EOFError,
        0,
        "union",
    ),
    (
        "union_index_truncated_single_byte_varint",
        b"\x80",
        EOFError,
        1,
        "union",
    ),
    (
        "union_index_truncated_multibyte_varint",
        b"\x80\x80",
        EOFError,
        2,
        "union",
    ),
    (
        "union_index_negative_must_not_wrap",
        zigzag_varint(-1),
        SchemaResolutionError,
        1,
        "union",
    ),
    (
        "union_index_negative_two_must_not_wrap",
        zigzag_varint(-2),
        SchemaResolutionError,
        1,
        "union",
    ),
    (
        "union_index_out_of_writer_range",
        zigzag_varint(5),
        SchemaResolutionError,
        1,
        "union",
    ),
    # --- enum symbol index boundary (union selects the enum branch) -------
    (
        "enum_index_missing_after_union_selector",
        zigzag_varint(1),
        EOFError,
        1,
        "enum",
    ),
    (
        "enum_index_truncated_single_byte_varint",
        zigzag_varint(1) + b"\x80",
        EOFError,
        2,
        "enum",
    ),
    (
        "enum_index_truncated_multibyte_varint",
        zigzag_varint(1) + b"\x80\x80",
        EOFError,
        3,
        "enum",
    ),
    (
        "enum_index_negative_must_not_become_default",
        zigzag_varint(1) + zigzag_varint(-1),
        SchemaResolutionError,
        2,
        "enum",
    ),
    (
        "enum_index_out_of_writer_range",
        zigzag_varint(1) + zigzag_varint(9),
        SchemaResolutionError,
        2,
        "enum",
    ),
    (
        "enum_index_huge_out_of_writer_range",
        zigzag_varint(1) + zigzag_varint(100),
        SchemaResolutionError,
        3,
        "enum",
    ),
]


def _encode_with_writer(schema, record):
    stream = BytesIO()
    fastavro.schemaless_writer(stream, schema, record)
    return stream.getvalue()


def test_fixture_blobs_match_the_writer_schema():
    """The hand-built healthy blobs must be exactly what the real writer emits."""
    for name, blob, writer_record, _expected in HEALTHY_RECORDS:
        assert _encode_with_writer(WRITER_SCHEMA, writer_record) == blob, name


@pytest.mark.parametrize("reader", READERS, ids=READER_IDS)
@pytest.mark.parametrize(
    "name, blob, _writer_record, expected",
    HEALTHY_RECORDS,
    ids=[case[0] for case in HEALTHY_RECORDS],
)
def test_healthy_group_both_entries(reader, name, blob, _writer_record, expected):
    """Known symbols are preserved; only the legal unknown symbol takes default."""
    result = reader(BytesIO(blob), WRITER_SCHEMA, READER_SCHEMA)
    assert result == expected


def test_compat_default_is_limited_to_legal_unknown_writer_symbol():
    """The retired symbol is a valid writer index (2 of 3) and maps to default;
    every symbol the reader knows is returned verbatim by both entries."""
    retired_blob = dict(
        (case[0], case[1]) for case in HEALTHY_RECORDS
    )["legal_retired_symbol_uses_compat_default"]

    for reader in READERS:
        result = reader(BytesIO(retired_blob), WRITER_SCHEMA, READER_SCHEMA)
        assert result["payload"] == READER_ENUM_DEFAULT

        for symbol, index in (("ACTIVE", 0), ("PENDING", 1)):
            blob = zigzag_varint(1) + zigzag_varint(index)
            result = reader(BytesIO(blob), WRITER_SCHEMA, READER_SCHEMA)
            assert result["payload"] == symbol


@pytest.mark.parametrize("reader", READERS, ids=READER_IDS)
@pytest.mark.parametrize(
    "name, blob, exc_type, position, _boundary",
    BOUNDARY_FAILURES,
    ids=[case[0] for case in BOUNDARY_FAILURES],
)
def test_boundary_failures_are_classified_at_consumed_position(
    reader, name, blob, exc_type, position, _boundary
):
    bio = BytesIO(blob)
    with pytest.raises(exc_type) as exc_info:
        reader(bio, WRITER_SCHEMA, READER_SCHEMA)

    # The consumption position must point just past the offending index.
    assert bio.tell() == position, name

    if exc_type is SchemaResolutionError:
        message = str(exc_info.value)
        assert "out of range" in message, name
        assert "writer" in message, name
        # No malformed index may ever surface as the compatibility default.
        assert READER_ENUM_DEFAULT not in message


@pytest.mark.parametrize(
    "name, blob, exc_type, position, boundary",
    BOUNDARY_FAILURES,
    ids=[case[0] for case in BOUNDARY_FAILURES],
)
def test_two_entries_agree_on_classification_position_and_message(
    name, blob, exc_type, position, boundary
):
    """The Cython and pure-Python entries are two implementations of one
    contract: same exception class, same offset, same diagnostic."""
    outcomes = []
    for reader in READERS:
        bio = BytesIO(blob)
        try:
            value = reader(bio, WRITER_SCHEMA, READER_SCHEMA)
        except BaseException as exc:  # noqa: BLE001 - record the classification
            outcomes.append(("error", type(exc), bio.tell(), str(exc)))
        else:
            outcomes.append(("ok", value, bio.tell(), ""))

    cython_outcome, python_outcome = outcomes
    assert cython_outcome[0] == "error", (name, cython_outcome)
    assert python_outcome[0] == "error", (name, python_outcome)
    assert cython_outcome[1] is python_outcome[1] is exc_type, name
    assert cython_outcome[2] == python_outcome[2] == position, name
    assert cython_outcome[3] == python_outcome[3], name


def test_interleaved_entries_share_one_writer_schema_stream():
    """Alternate the two entries record-by-record over one concatenated stream
    produced from the single writer schema."""
    symbol_sequence = [
        None,
        "ACTIVE",
        "RETIRED_LEGACY",
        "PENDING",
        "ACTIVE",
        "RETIRED_LEGACY",
        None,
        "PENDING",
    ]

    chunks = []
    expected = []
    for symbol in symbol_sequence:
        writer_record = {"payload": symbol}
        chunks.append(_encode_with_writer(WRITER_SCHEMA, writer_record))
        if symbol == "RETIRED_LEGACY":
            expected.append({"payload": READER_ENUM_DEFAULT})
        else:
            expected.append({"payload": symbol})

    stream = b"".join(chunks)
    bio = BytesIO(stream)
    alternating_readers = [CYTHON_READER, PYTHON_READER]

    results = []
    for index in range(len(symbol_sequence)):
        reader = alternating_readers[index % 2]
        results.append(reader(bio, WRITER_SCHEMA, READER_SCHEMA))

    assert results == expected
    assert bio.tell() == len(stream)


@pytest.mark.parametrize("reader", READERS, ids=READER_IDS)
def test_failed_independent_record_does_not_poison_later_records(reader):
    """Malformed and healthy independent records are decoded from fresh buffers
    in one process; every healthy record after a failure still decodes."""
    healthy_blob = next(
        blob
        for name, blob, _record, expected in HEALTHY_RECORDS
        if name == "known_active_symbol_preserved"
    )
    bad_enum_blob = dict(
        (case[0], case[1]) for case in BOUNDARY_FAILURES
    )["enum_index_negative_must_not_become_default"]

    # Repeat the interleaved failure/health cycle to rule out leaked state.
    for _ in range(3):
        with pytest.raises(SchemaResolutionError):
            reader(BytesIO(bad_enum_blob), WRITER_SCHEMA, READER_SCHEMA)

        assert reader(
            BytesIO(healthy_blob), WRITER_SCHEMA, READER_SCHEMA
        ) == {"payload": "ACTIVE"}

        with pytest.raises(EOFError):
            reader(BytesIO(b"\x02"), WRITER_SCHEMA, READER_SCHEMA)

        assert reader(
            BytesIO(healthy_blob), WRITER_SCHEMA, READER_SCHEMA
        ) == {"payload": "ACTIVE"}


@pytest.mark.parametrize("reader", READERS, ids=READER_IDS)
def test_same_stream_recovers_at_consumed_boundary(reader):
    """A corrupt record sandwiched between complete records raises at the exact
    offset where its index ended; continuing the same stream from that offset
    decodes the next complete record."""
    active_blob = zigzag_varint(1) + zigzag_varint(0)
    bad_enum_record = zigzag_varint(1) + zigzag_varint(-1)  # 2 bytes
    bad_union_record = zigzag_varint(-1)  # 1 byte

    # Enum-index corruption: the failing call consumes exactly the 2-byte
    # record fragment before raising.
    stream = active_blob + bad_enum_record + active_blob
    bio = BytesIO(stream)
    assert reader(bio, WRITER_SCHEMA, READER_SCHEMA) == {"payload": "ACTIVE"}
    assert bio.tell() == len(active_blob)
    with pytest.raises(SchemaResolutionError):
        reader(bio, WRITER_SCHEMA, READER_SCHEMA)
    assert bio.tell() == len(active_blob) + len(bad_enum_record)
    assert reader(bio, WRITER_SCHEMA, READER_SCHEMA) == {"payload": "ACTIVE"}
    assert bio.tell() == len(stream)

    # Union-branch corruption: the failing call consumes the selector byte.
    stream = active_blob + bad_union_record + active_blob
    bio = BytesIO(stream)
    assert reader(bio, WRITER_SCHEMA, READER_SCHEMA) == {"payload": "ACTIVE"}
    with pytest.raises(SchemaResolutionError):
        reader(bio, WRITER_SCHEMA, READER_SCHEMA)
    assert bio.tell() == len(active_blob) + len(bad_union_record)
    assert reader(bio, WRITER_SCHEMA, READER_SCHEMA) == {"payload": "ACTIVE"}


@pytest.mark.parametrize("reader", READERS, ids=READER_IDS)
def test_direct_enum_boundary_also_rejects_bad_indices(reader):
    """The enum index boundary is enforced for a bare enum schema too."""
    # Legal writer-only symbol (index 2) -> reader default B.
    assert reader(
        BytesIO(zigzag_varint(2)), DIRECT_ENUM_WRITER, DIRECT_ENUM_READER
    ) == "B"
    # Known symbols are preserved.
    assert reader(BytesIO(zigzag_varint(0)), DIRECT_ENUM_WRITER, DIRECT_ENUM_READER) == "A"
    # Negative / out-of-range indices are rejected, never defaulted.
    for index in (-1, 3, 99):
        with pytest.raises(SchemaResolutionError):
            reader(BytesIO(zigzag_varint(index)), DIRECT_ENUM_WRITER, DIRECT_ENUM_READER)
    with pytest.raises(EOFError):
        reader(BytesIO(b"\x80"), DIRECT_ENUM_WRITER, DIRECT_ENUM_READER)


def test_skip_path_rejects_corrupt_union_index_when_field_is_projected_away():
    """When the reader drops a writer union field, decoding goes through
    ``skip_union``; the same writer-index domain check applies there."""
    writer_schema = {
        "type": "record",
        "name": "Projection",
        "fields": [
            {"name": "keep", "type": "int"},
            {"name": "dropped_union", "type": ["null", DIRECT_ENUM_WRITER]},
        ],
    }
    reader_schema = {
        "type": "record",
        "name": "Projection",
        "fields": [{"name": "keep", "type": "int"}],
    }

    # keep=1 encodes as zigzag(1)=0x02; the dropped union selector is a bad
    # negative index (0x01 decodes to -1).
    blob = zigzag_varint(1) + zigzag_varint(-1)
    for reader in READERS:
        bio = BytesIO(blob)
        with pytest.raises(SchemaResolutionError):
            reader(bio, writer_schema, reader_schema)
        assert bio.tell() == len(blob)


def test_healthy_group_throughput_floor():
    """Smoke guard: the hardened bare-record entry stays fast on the healthy
    group. The relative >= 90% criterion vs the pre-hardening entry is measured
    by ``benchmark/boundary_acceptance_perf.py``."""
    healthy_blobs = [case[1] for case in HEALTHY_RECORDS]
    record_count = 10_000
    stream = b"".join(
        healthy_blobs[index % len(healthy_blobs)] for index in range(record_count)
    )

    # Warm up schema parsing and caches.
    warm = BytesIO(stream)
    CYTHON_READER(warm, WRITER_SCHEMA, READER_SCHEMA)

    best_seconds = float("inf")
    for _ in range(3):
        bio = BytesIO(stream)
        start = time.perf_counter()
        for _ in range(record_count):
            CYTHON_READER(bio, WRITER_SCHEMA, READER_SCHEMA)
        best_seconds = min(best_seconds, time.perf_counter() - start)

    records_per_second = record_count / best_seconds
    assert records_per_second >= MIN_HEALTHY_RPS, (
        f"healthy throughput {records_per_second:.0f} records/s below "
        f"floor {MIN_HEALTHY_RPS}"
    )


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
