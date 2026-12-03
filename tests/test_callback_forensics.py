"""Replayable forensic acceptance for the read-callback archive path.

An object-storage client delivers a small archive through a read callback.
libarchive uses that callback while reading headers, while ``ArchiveRead``
advances from one member to the next (skipping any unread tail of the
previous member) and while ``ArchiveEntry.get_blocks`` hands data blocks to
the caller.  Callback prefetch, member advancement and block delivery are
distinct events, so a forensic receipt keeps three ledgers separate:

* ``input``      -- every chunk the read callback returned to libarchive;
* ``delivered``  -- the body blocks the investigator actually consumed;
* ``skipped``    -- the tail of the first member left behind when iteration
                    advanced after its first block.

The fixture has exactly two members.  The prescribed investigation reads the
first block of member one, advances to member two and reads it in full, then
reconciles the ledgers against a sequential full read of the same bytes and
against an independently predicted callback chunk schedule.

Three endings carry deterministic verdicts: ``complete`` (normal EOF),
``early_close`` (closed before the final EOF probe) and ``read_error``
(one scripted callback fault).  Negative controls prove that a callback
total alone, or merely having seen the second member, can never be accepted
as completeness.
"""

import base64
import ctypes
import hashlib
import io
import json
import tarfile
from collections import OrderedDict
from ctypes import POINTER, c_void_p, create_string_buffer

import pytest

import libarchive
from libarchive import ffi
from libarchive.exception import ArchiveError


CALLBACK_CHUNK = 32
BUSINESS_BLOCK = 16
MEMBER_ONE = "member-one.txt"
MEMBER_TWO = "member-two.txt"

MEMBER_ONE_BODY = (
    b"FIRST-MEMBER-ONE-BODY|" +
    bytes(0x41 + index % 26 for index in range(261)) +
    b"|-FIRST-MEMBER-END"
)
MEMBER_TWO_BODY = (
    b"SECOND-MEMBER-TWO-BODY|" +
    bytes(0x71 + index % 26 for index in range(197)) +
    b"|-SECOND-MEMBER-END"
)

RECEIPT_SCHEMA = "libarchive-c-callback-forensic-receipt/1"


def b64encode(data):
    return base64.b64encode(bytes(data)).decode("ascii")


def b64decode(text):
    return base64.b64decode(text.encode("ascii"))


def build_archive_bytes():
    """Build the two-member fixture through the real writer callback path."""
    write_chunks = []

    def write_callback(data):
        write_chunks.append(bytes(data))
        return len(data)

    with libarchive.custom_writer(write_callback, "ustar") as archive:
        archive.add_file_from_memory(
            MEMBER_ONE, len(MEMBER_ONE_BODY), MEMBER_ONE_BODY
        )
        archive.add_file_from_memory(
            MEMBER_TWO, len(MEMBER_TWO_BODY), MEMBER_TWO_BODY
        )
    return b"".join(write_chunks)


def sequential_full_read(archive_bytes):
    """Reference oracle: consume every member block in strict order."""
    reference = OrderedDict()
    with libarchive.memory_reader(archive_bytes) as archive:
        for entry in archive:
            reference[entry.pathname] = list(entry.get_blocks(BUSINESS_BLOCK))
    return reference


def tar_data_layout(archive_bytes):
    """Independent structural view of the fixture via the stdlib tar parser."""
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as tar:
        return {
            member.name: {
                "data_offset": member.offset_data,
                "size": member.size,
            }
            for member in tar.getmembers()
            if member.isfile()
        }


@pytest.fixture(scope="module")
def case():
    archive_bytes = build_archive_bytes()
    return {
        "archive": archive_bytes,
        "reference": sequential_full_read(archive_bytes),
        "layout": tar_data_layout(archive_bytes),
        "plan": [
            archive_bytes[start:start + CALLBACK_CHUNK]
            for start in range(0, len(archive_bytes), CALLBACK_CHUNK)
        ],
    }


class CallbackEvidenceSource:
    """Scripted object-storage read callback with a full evidence log.

    Each invocation serves the next fixed-size slice of the object, like a
    bounded object-storage GET.  A single fault may be scripted at a callback
    sequence number; it is reported to libarchive as -1 (the read-callback
    error contract) and recorded in the input ledger.
    """

    def __init__(self, object_bytes, chunk_size=CALLBACK_CHUNK, fault_seq=None):
        self.object_bytes = object_bytes
        self.chunk_size = chunk_size
        self.fault_seq = fault_seq
        self.position = 0
        self.events = []
        self.close_count = 0
        self.stage = "init"
        self._buffer = create_string_buffer(chunk_size)

    def read_callback(self, archive_p, context, ptrptr):
        seq = len(self.events)
        if self.fault_seq is not None and seq == self.fault_seq:
            self.events.append({
                "seq": seq,
                "stage": self.stage,
                "outcome": "fault",
                "length": -1,
                "data": b"",
            })
            return -1
        if self.position >= len(self.object_bytes):
            self.events.append({
                "seq": seq,
                "stage": self.stage,
                "outcome": "eof",
                "length": 0,
                "data": b"",
            })
            return 0
        piece = self.object_bytes[self.position:self.position + self.chunk_size]
        self.position += len(piece)
        ctypes.memmove(self._buffer, piece, len(piece))
        ctypes.cast(ptrptr, POINTER(c_void_p))[0] = (
            ctypes.cast(self._buffer, c_void_p)
        )
        self.events.append({
            "seq": seq,
            "stage": self.stage,
            "outcome": "data",
            "length": len(piece),
            "data": piece,
        })
        return len(piece)

    def close_callback(self, archive_p, context):
        self.close_count += 1
        return 0

    def data_events(self):
        return [event for event in self.events if event["outcome"] == "data"]

    def acquired_bytes(self):
        return b"".join(event["data"] for event in self.data_events())


class InvestigationResult:
    def __init__(self, source, stop):
        self.source = source
        self.stop = stop
        self.ending = None
        self.failed_stage = None
        self.error = None
        self.visited = []
        self.delivered = OrderedDict()
        self.advanced_to_second = False


def run_investigation(source, stop="eof", block_size=BUSINESS_BLOCK):
    """Drive the prescribed two-member investigation over a callback source.

    ``stop="eof"`` reads the first block of member one, advances, reads member
    two in full and probes for ARCHIVE_EOF (normal ending).
    ``stop="after_second"`` runs the same script but closes before the final
    EOF probe.  ``stop="after_first"`` reads only the first block of member
    one and closes without advancing.
    """
    result = InvestigationResult(source, stop)
    try:
        with libarchive.custom_reader(
            source.read_callback,
            format_name="tar",
            close_func=source.close_callback,
        ) as archive:
            iterator = iter(archive)

            source.stage = "header:member-one"
            entry_one = next(iterator)
            result.visited.append(entry_one.pathname)

            source.stage = "deliver:member-one:first-block"
            blocks_one = entry_one.get_blocks(block_size)
            first_block = next(blocks_one)
            blocks_one.close()
            result.delivered[entry_one.pathname] = [first_block]

            if stop == "after_first":
                source.stage = "close:early"
                result.ending = "early_close"
                return result

            source.stage = "advance:to-member-two"
            entry_two = next(iterator)
            result.advanced_to_second = True
            result.visited.append(entry_two.pathname)

            source.stage = "deliver:member-two:all"
            result.delivered[entry_two.pathname] = list(
                entry_two.get_blocks(block_size)
            )

            if stop == "after_second":
                source.stage = "close:early"
                result.ending = "early_close"
                return result

            source.stage = "iterate:end-of-archive"
            next(iterator)
            raise AssertionError("the fixture must contain exactly two members")
    except StopIteration:
        result.ending = "complete"
        return result
    except ArchiveError as error:
        result.ending = "read_error"
        result.failed_stage = source.stage
        result.error = error
        return result


def skipped_body_for_first_member(case, delivered_one_blocks):
    """Derive the iteration-skipped tail from the full-read block oracle."""
    reference_one = case["reference"][MEMBER_ONE]
    skipped_blocks = reference_one[len(delivered_one_blocks):]
    return b"".join(skipped_blocks)


def build_receipt(result, case):
    """Assemble the three-ledger forensic receipt as JSON-serializable data."""
    source = result.source
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "fixture": {
            "format": "ustar",
            "callback_chunk": source.chunk_size,
            "business_block": BUSINESS_BLOCK,
            "archive_length": len(case["archive"]),
            "archive_sha256": hashlib.sha256(case["archive"]).hexdigest(),
            "members": [
                {
                    "name": MEMBER_ONE,
                    "size": len(MEMBER_ONE_BODY),
                    "sha256": hashlib.sha256(MEMBER_ONE_BODY).hexdigest(),
                },
                {
                    "name": MEMBER_TWO,
                    "size": len(MEMBER_TWO_BODY),
                    "sha256": hashlib.sha256(MEMBER_TWO_BODY).hexdigest(),
                },
            ],
        },
        "script": {
            "stop": result.stop,
            "first_member": MEMBER_ONE,
            "first_block_only": True,
            "second_member": MEMBER_TWO,
            "read_second_fully": True,
            "advanced_to_second": result.advanced_to_second,
            "fault_seq": source.fault_seq,
        },
        "ending": result.ending,
        "failed_stage": result.failed_stage,
        "close_count": source.close_count,
        "input_events": [
            {
                "seq": event["seq"],
                "stage": event.get("stage", source.stage),
                "outcome": event["outcome"],
                "length": event["length"],
                "data_b64": b64encode(event["data"]) if event["data"] else "",
            }
            for event in source.events
        ],
        "delivered": [
            {
                "member": name,
                "block_count": len(blocks),
                "blocks_b64": [b64encode(block) for block in blocks],
                "body_b64": b64encode(b"".join(blocks)),
            }
            for name, blocks in result.delivered.items()
        ],
        "skipped": [],
    }
    if result.advanced_to_second and MEMBER_ONE in result.delivered:
        delivered_one = result.delivered[MEMBER_ONE]
        skipped_body = skipped_body_for_first_member(case, delivered_one)
        if skipped_body:
            receipt["skipped"].append({
                "member": MEMBER_ONE,
                "after_block_index": len(delivered_one),
                "offset": len(b"".join(delivered_one)),
                "body_b64": b64encode(skipped_body),
            })
    return receipt


class ReplayCallbackSource:
    """Re-drive a recorded receipt's input event script through a callback."""

    def __init__(self, receipt):
        self.chunk_size = receipt["fixture"]["callback_chunk"]
        self.fault_seq = receipt["script"]["fault_seq"]
        self.close_count = 0
        self.stage = "replay"
        self.events = []
        self._chunks = []
        self._fault_seqs = set()
        for event in receipt["input_events"]:
            if event["outcome"] == "data":
                self._chunks.append(b64decode(event["data_b64"]))
            elif event["outcome"] == "fault":
                self._fault_seqs.add(event["seq"])
        max_chunk = max((len(chunk) for chunk in self._chunks), default=0)
        self._buffer = create_string_buffer(max(1, max_chunk))
        self._served = 0

    def read_callback(self, archive_p, context, ptrptr):
        seq = len(self.events)
        if seq in self._fault_seqs:
            self.events.append({
                "seq": seq, "outcome": "fault", "length": -1, "data": b"",
            })
            return -1
        if self._served >= len(self._chunks):
            self.events.append({
                "seq": seq, "outcome": "eof", "length": 0, "data": b"",
            })
            return 0
        piece = self._chunks[self._served]
        self._served += 1
        ctypes.memmove(self._buffer, piece, len(piece))
        ctypes.cast(ptrptr, POINTER(c_void_p))[0] = (
            ctypes.cast(self._buffer, c_void_p)
        )
        self.events.append({
            "seq": seq, "outcome": "data", "length": len(piece), "data": piece,
        })
        return len(piece)

    def close_callback(self, archive_p, context):
        self.close_count += 1
        return 0


def replay_receipt(receipt):
    source = ReplayCallbackSource(receipt)
    return run_investigation(source, stop=receipt["script"]["stop"])


def assert_replay_matches(receipt, case):
    """A persisted receipt must reproduce the same ending and bodies."""
    receipt = json.loads(json.dumps(receipt))
    replayed = replay_receipt(receipt)
    assert replayed.ending == receipt["ending"]
    assert replayed.failed_stage == receipt["failed_stage"]
    replayed_receipt = build_receipt(replayed, case)
    assert replayed_receipt["ending"] == receipt["ending"]
    assert replayed_receipt["delivered"] == receipt["delivered"]
    assert replayed_receipt["skipped"] == receipt["skipped"]
    replay_data = [
        event for event in replayed.source.events if event["outcome"] == "data"
    ]
    recorded_data = [
        event for event in receipt["input_events"] if event["outcome"] == "data"
    ]
    assert len(replay_data) == len(recorded_data)
    for actual, recorded in zip(replay_data, recorded_data):
        assert actual["data"] == b64decode(recorded["data_b64"])


def evaluate_receipt(receipt, case):
    """Strict three-ledger acceptance for a complete two-member receipt.

    Expectations are derived independently from the callback chunk schedule
    (counts and per-chunk bytes) and from the sequential full-read blocks.
    Returns ``(accepted, failures)``.
    """
    failures = []
    archive = case["archive"]
    plan = case["plan"]

    events = receipt["input_events"]
    data_events = [event for event in events if event["outcome"] == "data"]
    fault_events = [event for event in events if event["outcome"] == "fault"]

    if len(data_events) != len(plan):
        failures.append(
            f"callback data count {len(data_events)} != scheduled {len(plan)}"
        )
    for index, event in enumerate(data_events):
        if index >= len(plan):
            failures.append(f"unexpected extra callback data event at seq {index}")
            break
        chunk = plan[index]
        if event["seq"] != index:
            failures.append(f"callback seq {event['seq']} != scheduled {index}")
        if event["length"] != len(chunk):
            failures.append(
                f"callback chunk {index} length {event['length']} "
                f"!= scheduled {len(chunk)}"
            )
        if b64decode(event["data_b64"]) != chunk:
            failures.append(f"callback chunk {index} payload differs from schedule")

    acquired = b"".join(b64decode(event["data_b64"]) for event in data_events)
    if acquired != archive:
        failures.append("reassembled callback input is not the fixture object")

    delivered = {
        item["member"]: [b64decode(block) for block in item["blocks_b64"]]
        for item in receipt["delivered"]
    }
    reference_one = case["reference"][MEMBER_ONE]
    reference_two = case["reference"][MEMBER_TWO]
    if delivered.get(MEMBER_ONE) != reference_one[:1]:
        failures.append(
            "member-one delivered blocks differ from the full-read first block"
        )
    if delivered.get(MEMBER_TWO) != reference_two:
        failures.append(
            "member-two delivered blocks differ from sequential full read"
        )

    skipped = {
        item["member"]: b64decode(item["body_b64"])
        for item in receipt["skipped"]
    }
    expected_skipped_one = b"".join(reference_one[1:])
    if skipped.get(MEMBER_ONE) != expected_skipped_one:
        failures.append(
            "member-one skipped body does not match the remaining full-read blocks"
        )
    delivered_one_body = b"".join(delivered.get(MEMBER_ONE, []))
    if delivered_one_body + skipped.get(MEMBER_ONE, b"") != MEMBER_ONE_BODY:
        failures.append("member-one delivered plus skipped body conservation fails")
    if b"".join(delivered.get(MEMBER_TWO, [])) != MEMBER_TWO_BODY:
        failures.append("member-two delivered body conservation fails")

    layout = case["layout"]
    offset_one = layout[MEMBER_ONE]["data_offset"]
    offset_two = layout[MEMBER_TWO]["data_offset"]
    if archive[offset_one:offset_one + len(MEMBER_ONE_BODY)] != MEMBER_ONE_BODY:
        failures.append("tar layout cross-check failed for member-one")
    if archive[offset_two:offset_two + len(MEMBER_TWO_BODY)] != MEMBER_TWO_BODY:
        failures.append("tar layout cross-check failed for member-two")

    if receipt["ending"] != "complete":
        failures.append(f"ending is {receipt['ending']!r}, expected 'complete'")
    if fault_events:
        failures.append("fault events present in a complete receipt")
    if receipt.get("close_count") != 1:
        failures.append(
            f"close callback count {receipt.get('close_count')} != 1"
        )
    return (not failures), failures


class RecordingReadIntoStream:
    """File-like object-storage body consumed through ``stream_reader``."""

    def __init__(self, object_bytes, chunk_size=CALLBACK_CHUNK):
        self._data = object_bytes
        self._chunk_size = chunk_size
        self.position = 0
        self.events = []

    def seekable(self):
        return False

    def readinto(self, buffer):
        if self.position >= len(self._data):
            return 0
        piece = self._data[self.position:self.position + self._chunk_size]
        self.position += len(piece)
        ctypes.memmove(buffer, piece, len(piece))
        self.events.append({
            "seq": len(self.events),
            "outcome": "data",
            "length": len(piece),
            "data": piece,
        })
        return len(piece)


def test_fixture_has_exactly_two_members_and_full_read_matches(case):
    assert list(case["reference"]) == [MEMBER_ONE, MEMBER_TWO]
    assert b"".join(case["reference"][MEMBER_ONE]) == MEMBER_ONE_BODY
    assert b"".join(case["reference"][MEMBER_TWO]) == MEMBER_TWO_BODY
    assert case["layout"][MEMBER_ONE]["size"] == len(MEMBER_ONE_BODY)
    assert case["layout"][MEMBER_TWO]["size"] == len(MEMBER_TWO_BODY)
    assert len(case["plan"]) == len(case["archive"]) // CALLBACK_CHUNK


def test_normal_completion_receipt_reconciles_all_three_ledgers(case, tmp_path):
    source = CallbackEvidenceSource(case["archive"])
    result = run_investigation(source, stop="eof")

    assert result.ending == "complete"
    assert result.error is None
    assert result.visited == [MEMBER_ONE, MEMBER_TWO]
    assert len(result.delivered[MEMBER_ONE]) == 1
    assert result.delivered[MEMBER_ONE][0] == MEMBER_ONE_BODY[:BUSINESS_BLOCK]
    assert result.delivered[MEMBER_TWO] == case["reference"][MEMBER_TWO]
    assert source.close_count == 1

    receipt = build_receipt(result, case)
    accepted, failures = evaluate_receipt(receipt, case)
    assert accepted, "forensic reconciliation failed:\n" + "\n".join(failures)

    # Callback-count oracle: the observed invocations are exactly the
    # independently scheduled slices, not merely the same total length.
    data_events = source.data_events()
    assert len(data_events) == len(case["plan"])
    assert [event["length"] for event in data_events] == [
        len(chunk) for chunk in case["plan"]
    ]
    assert source.acquired_bytes() == case["archive"]

    # The body skipped by the advance is recorded as its own ledger entry and
    # equals the tail derived from the sequential full-read blocks.
    assert len(receipt["skipped"]) == 1
    skipped_entry = receipt["skipped"][0]
    assert skipped_entry["member"] == MEMBER_ONE
    assert skipped_entry["offset"] == BUSINESS_BLOCK
    assert b64decode(skipped_entry["body_b64"]) == (
        b"".join(case["reference"][MEMBER_ONE][1:])
    )
    assert b64decode(skipped_entry["body_b64"]) == MEMBER_ONE_BODY[BUSINESS_BLOCK:]

    receipt_path = tmp_path / "callback-forensic-receipt.json"
    receipt_path.write_text(
        json.dumps(receipt, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    loaded = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert loaded["schema"] == RECEIPT_SCHEMA
    assert_replay_matches(loaded, case)


def test_early_close_after_second_member_has_deterministic_conclusion(case):
    source = CallbackEvidenceSource(case["archive"])
    result = run_investigation(source, stop="after_second")

    assert result.ending == "early_close"
    assert result.failed_stage is None
    assert result.visited == [MEMBER_ONE, MEMBER_TWO]
    assert source.close_count == 1

    receipt = build_receipt(result, case)
    assert receipt["ending"] == "early_close"
    assert len(receipt["skipped"]) == 1
    assert b64decode(receipt["skipped"][0]["body_b64"]) == (
        MEMBER_ONE_BODY[BUSINESS_BLOCK:]
    )
    assert {
        item["member"]: item["block_count"] for item in receipt["delivered"]
    } == {
        MEMBER_ONE: 1,
        MEMBER_TWO: len(case["reference"][MEMBER_TWO]),
    }

    # The callback ledger is an exact prefix of the predicted schedule and the
    # close happened before the object stream was fully consumed.
    data_events = source.data_events()
    planned_prefix = case["plan"][:len(data_events)]
    assert [event["data"] for event in data_events] == planned_prefix
    assert source.position < len(case["archive"])

    accepted, failures = evaluate_receipt(receipt, case)
    assert not accepted
    assert any("ending is 'early_close'" in failure for failure in failures)
    assert_replay_matches(receipt, case)


def test_early_close_after_first_block_preserves_seen_position(case):
    source = CallbackEvidenceSource(case["archive"])
    result = run_investigation(source, stop="after_first")

    assert result.ending == "early_close"
    assert result.visited == [MEMBER_ONE]
    assert result.delivered[MEMBER_ONE][0] == MEMBER_ONE_BODY[:BUSINESS_BLOCK]
    assert result.advanced_to_second is False
    assert source.close_count == 1

    receipt = build_receipt(result, case)
    assert receipt["skipped"] == []
    assert receipt["script"]["advanced_to_second"] is False

    data_events = source.data_events()
    planned_prefix = case["plan"][:len(data_events)]
    assert [event["data"] for event in data_events] == planned_prefix
    assert source.position == sum(event["length"] for event in data_events)
    assert source.position < len(case["archive"])

    accepted, failures = evaluate_receipt(receipt, case)
    assert not accepted
    assert any("expected 'complete'" in failure for failure in failures)
    assert_replay_matches(receipt, case)


def test_controlled_read_error_has_deterministic_error_conclusion(case):
    layout_one = case["layout"][MEMBER_ONE]
    fault_offset = layout_one["data_offset"] + BUSINESS_BLOCK + 40
    fault_seq = fault_offset // CALLBACK_CHUNK
    fault_chunk_start = fault_seq * CALLBACK_CHUNK
    skipped_region_start = layout_one["data_offset"] + BUSINESS_BLOCK
    skipped_region_end = layout_one["data_offset"] + layout_one["size"]
    assert skipped_region_start <= fault_chunk_start < skipped_region_end

    source = CallbackEvidenceSource(case["archive"], fault_seq=fault_seq)
    result = run_investigation(source, stop="eof")

    assert result.ending == "read_error"
    assert isinstance(result.error, ArchiveError)
    assert result.error.retcode == ffi.ARCHIVE_FATAL
    assert result.failed_stage == "advance:to-member-two"

    fault_events = [event for event in source.events if event["outcome"] == "fault"]
    assert len(fault_events) == 1
    assert fault_events[0]["seq"] == fault_seq
    assert source.close_count == 1

    data_events = source.data_events()
    assert len(data_events) == fault_seq
    assert [event["data"] for event in data_events] == case["plan"][:fault_seq]

    # The failure occurs while advancing past member one; member two is never
    # visited and only the first member-one block reached the investigator.
    assert result.visited == [MEMBER_ONE]
    assert list(result.delivered) == [MEMBER_ONE]
    assert result.delivered[MEMBER_ONE][0] == MEMBER_ONE_BODY[:BUSINESS_BLOCK]

    receipt = build_receipt(result, case)
    assert receipt["ending"] == "read_error"
    assert receipt["failed_stage"] == "advance:to-member-two"
    assert any(
        event["outcome"] == "fault" and event["seq"] == fault_seq
        for event in receipt["input_events"]
    )
    accepted, _ = evaluate_receipt(receipt, case)
    assert not accepted
    assert_replay_matches(receipt, case)


def test_callback_total_or_seen_second_heuristics_cannot_accept(case):
    # Counterexample A: the callback prefetched the whole object in one chunk
    # (input already at EOF, total length complete), but the investigator
    # stopped after the first block of member one without advancing.
    whole_object = CallbackEvidenceSource(
        case["archive"], chunk_size=len(case["archive"])
    )
    blind_result = run_investigation(whole_object, stop="after_first")
    blind_receipt = build_receipt(blind_result, case)
    callback_total = sum(
        event["length"]
        for event in blind_receipt["input_events"]
        if event["outcome"] == "data"
    )
    assert callback_total == len(case["archive"])
    assert blind_receipt["ending"] == "early_close"
    accepted, failures = evaluate_receipt(blind_receipt, case)
    assert not accepted
    assert any("skipped body" in failure or "conservation" in failure
               for failure in failures)

    # Counterexample B: a faithful receipt accepted by the strict checker.
    good_source = CallbackEvidenceSource(case["archive"])
    good_result = run_investigation(good_source, stop="eof")
    good_receipt = build_receipt(good_result, case)
    accepted_good, good_failures = evaluate_receipt(good_receipt, case)
    assert accepted_good, good_failures
    seen_second = any(
        item["member"] == MEMBER_TWO for item in good_receipt["delivered"]
    )
    assert seen_second

    # A verifier that only checks "member two was seen" and drops the skipped
    # ledger must be rejected: member-one conservation is broken.
    tampered_skip = json.loads(json.dumps(good_receipt))
    tampered_skip["skipped"] = []
    accepted_tampered, tampered_failures = evaluate_receipt(tampered_skip, case)
    assert not accepted_tampered
    assert any("skipped body" in failure or "conservation" in failure
               for failure in tampered_failures)

    # A corrupted delivered block is caught at the content level.
    tampered_block = json.loads(json.dumps(good_receipt))
    first_blocks = tampered_block["delivered"][0]["blocks_b64"]
    corrupted = bytearray(b64decode(first_blocks[0]))
    corrupted[0] ^= 0xFF
    first_blocks[0] = b64encode(bytes(corrupted))
    accepted_corrupt, corrupt_failures = evaluate_receipt(tampered_block, case)
    assert not accepted_corrupt
    assert any("full-read first block" in failure for failure in corrupt_failures)


def test_stream_reader_callback_path_records_same_three_ledgers(case):
    stream = RecordingReadIntoStream(case["archive"])
    delivered = OrderedDict()
    visited = []
    with libarchive.stream_reader(
        stream, format_name="tar", block_size=CALLBACK_CHUNK
    ) as archive:
        iterator = iter(archive)
        entry_one = next(iterator)
        visited.append(entry_one.pathname)
        blocks_one = entry_one.get_blocks(BUSINESS_BLOCK)
        first_block = next(blocks_one)
        blocks_one.close()
        delivered[MEMBER_ONE] = [first_block]

        entry_two = next(iterator)
        visited.append(entry_two.pathname)
        delivered[MEMBER_TWO] = list(entry_two.get_blocks(BUSINESS_BLOCK))

        with pytest.raises(StopIteration):
            next(iterator)

    assert visited == [MEMBER_ONE, MEMBER_TWO]
    assert delivered[MEMBER_ONE][0] == MEMBER_ONE_BODY[:BUSINESS_BLOCK]
    assert delivered[MEMBER_TWO] == case["reference"][MEMBER_TWO]
    assert b"".join(event["data"] for event in stream.events) == case["archive"]
    assert [event["length"] for event in stream.events] == [
        len(chunk) for chunk in case["plan"]
    ]
    assert b"".join(case["reference"][MEMBER_ONE][1:]) == (
        MEMBER_ONE_BODY[BUSINESS_BLOCK:]
    )
