"""Cross-entry consistency for MessagePack Timestamp decoding.

The task contract (SS-261208-B05):

* Short wire samples built from one independent reference instant cover all
  three valid timestamp representations (timestamp32/64/96), including the
  precision each return form should keep (``timestamp=`` 0 Timestamp exact
  nanoseconds, 1 float seconds, 2 int nanoseconds, 3 UTC datetime with
  microsecond resolution).
* Truncated timestamp extension fields and nanosecond fields outside
  ``0..999_999_999`` are rejected in every mode and by both the default
  (C extension) entry ``msgpack`` and the pure-Python entry
  ``msgpack.fallback``.
* In a streaming batch a bad record invokes no ``ext_hook`` callback and no
  phantom next record is produced; the ``Unpacker.tell()`` error position is
  identical between the two entries and recovery resumes at the real next
  record boundary.
* Negative-second legal legacy timestamp96 data keeps reading.
"""

import datetime
import struct

import pytest

import msgpack
from msgpack import fallback
from msgpack.ext import Timestamp

UTC = datetime.timezone.utc
EPOCH = datetime.datetime(1970, 1, 1, tzinfo=UTC)

# Independent reference point: 2026-12-09T12:34:56Z.  The whole-second part
# is derived with plain datetime integer arithmetic so the expectations do not
# rely on the msgpack implementation under test.
REF_DT = datetime.datetime(2026, 12, 9, 12, 34, 56, tzinfo=UTC)
REF_SEC = (REF_DT - EPOCH).days * 86400 + (REF_DT - EPOCH).seconds
REF_NS = 246_813_579

BACKENDS = [msgpack, fallback]
MODES = (0, 1, 2, 3)


def wire32(seconds):
    return b"\xd6\xff" + struct.pack(">I", seconds)


def wire64(seconds, nanoseconds):
    return b"\xd7\xff" + struct.pack(">Q", (nanoseconds << 34) | seconds)


def wire96(seconds, nanoseconds):
    return b"\xc7\x0c\xff" + struct.pack(">Iq", nanoseconds, seconds)


# The same whole-second reference instant encoded in all three wire forms.
REFERENCE_FORMS = [
    ("timestamp32", wire32(REF_SEC)),
    ("timestamp64", wire64(REF_SEC, 0)),
    ("timestamp96", wire96(REF_SEC, 0)),
]

# Fractional reference carried by the two forms that have a nanosecond field.
NANO_FORMS = [
    ("timestamp64", wire64(REF_SEC, REF_NS)),
    ("timestamp96", wire96(REF_SEC, REF_NS)),
]

# Truncated timestamp extension fields: the declared frame is longer than the
# bytes supplied.  Every mode/entry must reject them as invalid input.
TRUNCATED_SAMPLES = [
    b"\xd6\xff",
    b"\xd6\xff\x00",
    b"\xd6\xff\x00\x00",
    b"\xd6\xff\x00\x00\x00",
    b"\xd7\xff\x00\x00\x00",
    b"\xc7\x0c\xff\x00\x00\x00\x00\x00",
]

# Complete ext frames with typecode -1 but payload lengths that are not
# 4/8/12 (including ext8 length 0 and the fixext1/2 forms).
BAD_LENGTH_SAMPLES = [
    b"\xd4\xff\x00",
    b"\xd5\xff\x00\x00",
    b"\xc7\x00\xff",
    b"\xc7\x03\xff\x00\x00\x00",
    b"\xc7\x05\xff" + b"\x00" * 5,
]

# Nanosecond fields that violate the spec range (>= 1_000_000_000).
BAD_NANO_SAMPLES = [
    wire64(REF_SEC, 1_000_000_000),
    wire96(REF_SEC, 1_000_000_000),
    b"\xd7\xff" + b"\xff" * 8,
    b"\xc7\x0c\xff" + b"\xff" * 12,
]

# The inclusive upper bound is legal and must keep its full precision.
VALID_NANO_BOUNDARY = [
    wire64(REF_SEC, 999_999_999),
    wire96(REF_SEC, 999_999_999),
]


def assert_time_value(actual, mode):
    if mode == 0:
        assert actual == Timestamp(REF_SEC, REF_NS)
    elif mode == 1:
        assert actual == pytest.approx(REF_SEC + REF_NS / 1e9, abs=1e-6)
    elif mode == 2:
        assert actual == REF_SEC * 10**9 + REF_NS
    else:
        assert actual == REF_DT.replace(microsecond=REF_NS // 1000)


@pytest.mark.parametrize("module", BACKENDS, ids=["c-or-default", "pure-python"])
@pytest.mark.parametrize(
    "name,data", REFERENCE_FORMS, ids=["timestamp32", "timestamp64", "timestamp96"]
)
def test_three_valid_forms_share_reference_instant(module, name, data):
    assert module.unpackb(data, timestamp=0) == Timestamp(REF_SEC, 0)
    assert module.unpackb(data, timestamp=2) == REF_SEC * 10**9
    assert module.unpackb(data, timestamp=3) == REF_DT
    assert module.unpackb(data, timestamp=1) == pytest.approx(float(REF_SEC), abs=1e-9)


@pytest.mark.parametrize("module", BACKENDS, ids=["c-or-default", "pure-python"])
@pytest.mark.parametrize("name,data", NANO_FORMS, ids=["timestamp64-ns", "timestamp96-ns"])
@pytest.mark.parametrize("mode", MODES)
def test_nanosecond_precision_per_return_form(module, name, data, mode):
    assert_time_value(module.unpackb(data, timestamp=mode), mode)


@pytest.mark.parametrize("module", BACKENDS, ids=["c-or-default", "pure-python"])
def test_negative_seconds_legacy_data_still_reads(module):
    # Pre-epoch fractional instant: -2.3 s is encoded as seconds=-3 plus
    # 700_000_000 nanoseconds (the spec's negative-seconds convention).
    data = wire96(-3, 700_000_000)

    assert module.unpackb(data, timestamp=0) == Timestamp(-3, 700_000_000)
    assert module.unpackb(data, timestamp=2) == -2_300_000_000
    assert module.unpackb(data, timestamp=1) == pytest.approx(-2.3, abs=1e-12)
    assert module.unpackb(data, timestamp=3) == datetime.datetime(
        1969, 12, 31, 23, 59, 57, 700_000, tzinfo=UTC
    )
    # The legacy record round-trips through the packer unchanged in meaning.
    packed = module.Packer().pack(Timestamp(-3, 700_000_000))
    assert module.unpackb(packed) == Timestamp(-3, 700_000_000)


@pytest.mark.parametrize("module", BACKENDS, ids=["c-or-default", "pure-python"])
@pytest.mark.parametrize("data", VALID_NANO_BOUNDARY)
def test_nanosecond_upper_boundary_is_valid(module, data):
    ts = module.unpackb(data, timestamp=0)
    assert ts.nanoseconds == 999_999_999
    assert module.unpackb(data, timestamp=2) == ts.seconds * 10**9 + 999_999_999


@pytest.mark.parametrize("module", BACKENDS, ids=["c-or-default", "pure-python"])
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("data", BAD_NANO_SAMPLES + BAD_LENGTH_SAMPLES + TRUNCATED_SAMPLES)
def test_invalid_timestamp_records_rejected_in_all_modes(module, mode, data):
    with pytest.raises(ValueError):
        module.unpackb(data, timestamp=mode)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("data", BAD_NANO_SAMPLES + BAD_LENGTH_SAMPLES + TRUNCATED_SAMPLES)
def test_error_verdict_and_message_aligned_across_entries(mode, data):
    def outcome(module):
        try:
            module.unpackb(data, timestamp=mode)
        except ValueError as exc:
            return type(exc).__name__, str(exc)
        raise AssertionError("expected ValueError from both entries")

    assert outcome(msgpack) == outcome(fallback)


def _recording_ext_hook(calls):
    def ext_hook(code, data):
        calls.append((code, bytes(data)))
        return msgpack.ExtType(code, bytes(data))

    return ext_hook


def _drive_batch(module, data, *, mode=0, use_iteration=False):
    calls = []
    unpacker = module.Unpacker(timestamp=mode, ext_hook=_recording_ext_hook(calls))
    unpacker.feed(data)

    values = []
    errors = []
    positions = []
    while True:
        try:
            if use_iteration:
                value = next(unpacker)
            else:
                value = unpacker.unpack()
        except StopIteration:
            break
        except module.OutOfData:
            break
        except Exception as exc:  # noqa: BLE001 - batch consumer records the fault
            errors.append(exc)
            positions.append(unpacker.tell())
            continue
        values.append(value)

    return values, errors, positions, calls, unpacker


GOOD_INT_RECORD = b"\x2a"  # positive fixint 42
BAD_NANO_RECORD = wire64(REF_SEC, 1_000_000_000)
GOOD_TIME_RECORD = wire96(REF_SEC, REF_NS)

BAD_START = len(GOOD_INT_RECORD)
BAD_END_POSITION = BAD_START + len(BAD_NANO_RECORD)
BATCH_STREAM = GOOD_INT_RECORD + BAD_NANO_RECORD + GOOD_TIME_RECORD


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("use_iteration", [False, True], ids=["unpack-loop", "iterator"])
def test_bad_record_batch_has_no_callback_or_phantom_and_matching_position(mode, use_iteration):
    runs = {}
    for module in BACKENDS:
        values, errors, positions, calls, _ = _drive_batch(
            module, BATCH_STREAM, mode=mode, use_iteration=use_iteration
        )
        runs[module.__name__] = (values, errors, positions, calls)

        # The timestamp code (-1) is handled internally; ext_hook must never
        # see the bad record (or any timestamp record in this stream).
        assert calls == []
        assert len(errors) == 1
        assert isinstance(errors[0], ValueError)
        # tell() points at the first byte after the failed record, i.e. the
        # start of the real following record.
        assert positions == [BAD_END_POSITION]
        # The good record before the fault is delivered...
        assert values[0] == 42
        # ...and the good timestamp after the fault is delivered as the real
        # next record -- never a trailing byte re-parsed as a phantom.
        assert len(values) == 2
        assert_time_value(values[1], mode)

    default_run = runs["msgpack"]
    pure_run = runs["msgpack.fallback"]
    assert [type(e) for e in default_run[1]] == [type(e) for e in pure_run[1]]
    assert default_run[2] == pure_run[2] == [BAD_END_POSITION]
    assert default_run[3] == pure_run[3] == []
    if mode != 1:
        assert default_run[0] == pure_run[0]


@pytest.mark.parametrize("module", BACKENDS, ids=["c-or-default", "pure-python"])
@pytest.mark.parametrize("use_iteration", [False, True], ids=["unpack-loop", "iterator"])
def test_solo_bad_record_ends_at_boundary_without_phantom(module, use_iteration):
    values, errors, positions, calls, unpacker = _drive_batch(
        module, BAD_NANO_RECORD, use_iteration=use_iteration
    )
    assert values == []
    assert calls == []
    assert len(errors) == 1
    assert positions == [len(BAD_NANO_RECORD)]

    # One more read hits end-of-data; it must not surface the failed record's
    # last byte as a synthetic negative fixint.
    with pytest.raises((module.OutOfData, StopIteration)):
        if use_iteration:
            next(unpacker)
        else:
            unpacker.unpack()
    assert unpacker.tell() == len(BAD_NANO_RECORD)


@pytest.mark.parametrize("module", BACKENDS, ids=["c-or-default", "pure-python"])
def test_truncated_stream_is_resumable_after_more_feed(module):
    # A truncated timestamp32 frame raises OutOfData while more bytes are
    # missing; feeding the remainder lets the same Unpacker finish the record.
    unpacker = module.Unpacker(timestamp=0)
    unpacker.feed(b"\xd6\xff\x00\x00")  # d6 + code + 2 of 4 payload bytes
    with pytest.raises(module.OutOfData):
        unpacker.unpack()
    unpacker.feed(b"\x00\x00")  # remaining two payload bytes (seconds = 0)
    assert unpacker.unpack() == Timestamp(0, 0)
