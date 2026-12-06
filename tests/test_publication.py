import json
import os
import pathlib
import xml.etree.ElementTree as ET

import pytest

import Evtx.Publication as publication
import Evtx.Views as e_views
from Evtx.Evtx import Evtx
from Evtx.Publication import (
    CheckpointMismatch,
    FailWrite,
    LocalXmlSink,
    SourceMismatch,
    load_checkpoint,
    publish,
)
from fixtures import system_path

EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def read_committed(sink):
    """Read every committed fragment and parse the manifest as the success list."""
    fragments = {}
    for path in sorted(sink.incoming_dir.glob("*.xml")):
        fragments[path.name] = path.read_text(encoding="utf-8")
    entries = []
    with open(sink.manifest_path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                entries.append(json.loads(line))
    return fragments, entries


def record_numbers_from_xml(fragments):
    numbers = []
    for name, xml in sorted(fragments.items()):
        root = ET.fromstring(xml)
        numbers.append(int(root.find(EVENT_NS + "System/" + EVENT_NS + "EventRecordID").text))
    return numbers


def manifest_numbers(entries):
    return [entry["record_number"] for entry in entries]


def report_numbers(report):
    return report.committed[0].record_number, report.committed[-1].record_number


def corrupt_chunk(source, target, chunk_index):
    """Flip one byte in chunk data so the data checksum no longer matches."""
    data = bytearray(pathlib.Path(source).read_bytes())
    chunk_offset = 0x1000 + chunk_index * 0x10000
    data[chunk_offset + 0x300] ^= 0xFF
    target.write_bytes(bytes(data))


def test_injected_partial_write_stops_at_previous_record(tmp_path):
    source = system_path()
    sink = LocalXmlSink(tmp_path / "sink", fail_write=FailWrite(chunk_index=1, record_index=0))
    checkpoint_path = tmp_path / "checkpoint.json"

    report = publish(source, sink, checkpoint_path=checkpoint_path)

    assert report.status == "write_failed"
    assert report.first_attempt is not None
    assert (report.first_attempt.chunk_index, report.first_attempt.record_index) == (0, 0)
    failure = report.failures[0]
    assert failure.status == "write_failed"
    assert failure.chunk_verified is True
    assert failure.partial_bytes is not None
    assert (failure.position.chunk_index, failure.position.record_index) == (1, 0)
    assert failure.position.record_offset == 0x200
    assert failure.position.chunk_offset == 0x11000
    assert failure.position.record_number == 12202

    fragments, entries = read_committed(sink)
    assert "0001-00000-12202.xml" not in fragments
    assert not sink.fragment_path(report.failures[0].position).exists()

    partial = sink.staging_path(report.failures[0].position)
    assert partial.exists()
    assert partial.stat().st_size == report.failures[0].partial_bytes
    with pytest.raises(ET.ParseError):
        ET.fromstring(partial.read_text(encoding="utf-8"))

    # the failure record coordinates and bytes agree with the real source record
    with Evtx(source) as log:
        source_record = list(list(log.chunks())[1].records())[0]
        source_xml = source_record.xml()
        source_record_number = source_record.record_num()
        source_record_offset = source_record.chunk_offset()
    assert failure.position.record_number == source_record_number
    assert failure.position.record_offset == source_record_offset
    assert failure.xml_bytes == len(source_xml.encode("utf-8"))
    assert failure.xml_sha256 == publication._sha256_bytes(source_xml.encode("utf-8"))
    assert partial.read_bytes() == source_xml.encode("utf-8")[: failure.partial_bytes]

    checkpoint = load_checkpoint(checkpoint_path)
    assert checkpoint is not None
    assert checkpoint.record_number == entries[-1]["record_number"]
    assert (checkpoint.chunk_index, checkpoint.record_index) == (0, 152)
    assert checkpoint.chunk_offset == entries[-1]["chunk_offset"]
    assert checkpoint.record_offset == entries[-1]["record_offset"]
    assert checkpoint.source_sha256 == report.source_sha256

    # chunk 0 is fully committed exactly once, chunk 1 has no committed record.
    assert len(entries) == 153
    assert manifest_numbers(entries) == list(range(12049, 12049 + 153))
    assert len(entries) == len(fragments)
    rebuilt = record_numbers_from_xml(fragments)
    assert rebuilt == manifest_numbers(entries)
    assert report.committed[-1].record_number == 12201
    assert report.chunks[0].status == "verified"
    assert report.chunks[1].status == "verified"
    assert report.chunks[1].committed_count == 0


def test_retry_from_checkpoint_duplicates_nothing(tmp_path):
    source = system_path()
    root = tmp_path / "sink"
    first = LocalXmlSink(root, fail_write=FailWrite(chunk_index=1, record_index=0))
    checkpoint_path = tmp_path / "checkpoint.json"
    first_report = publish(source, first, checkpoint_path=checkpoint_path)
    first_fragments, first_entries = read_committed(first)
    assert first_report.status == "write_failed"

    # same source log, same receiver, fresh sink instance: resume from the saved checkpoint.
    retry = LocalXmlSink(root)
    retry_report = publish(source, retry, checkpoint_path=checkpoint_path)

    assert retry_report.status == "completed"
    assert retry_report.resumed_from is not None
    assert retry_report.first_attempt is not None
    assert (retry_report.first_attempt.chunk_index, retry_report.first_attempt.record_index) == (1, 0)
    assert retry_report.resumed_from.record_number == 12201
    assert retry_report.resumed_from.manifest_entries == 153
    assert retry_report.manifest_recovered_entries == 0

    fragments, entries = read_committed(retry)
    assert len(fragments) == len(entries)
    assert len(entries) == 1601
    assert manifest_numbers(entries)[len(first_entries):] == list(range(12202, 13650))
    assert report_numbers(report=retry_report) == (12202, 13649)

    # the final complete record from attempt one appears exactly once
    last_first_run = first_entries[-1]
    assert last_first_run["record_number"] == 12201
    assert manifest_numbers(entries).count(12201) == 1
    assert fragments[last_first_run["fragment"]] == first_fragments[last_first_run["fragment"]]
    assert not retry.staging_path(retry_report.committed[0]).exists()
    assert retry.find_entry(retry_report.committed[0]) == entries[len(first_entries)]
    assert first.find_entry(first_report.failures[0].position) is None

    # no record was delivered twice anywhere in the combined manifest
    numbers = manifest_numbers(entries)
    assert len(numbers) == len(set(numbers))

    # source coordinates in both runs resolve to real chunk boundaries in the log
    expected_sha = publication.sha256_file(source)
    chunk_offsets = {}
    record_numbers = {}
    with Evtx(source) as log:
        for index, chunk in enumerate(log.chunks()):
            chunk_offsets[index] = chunk.offset()
            for record in chunk.records():
                record_numbers[(index, record.chunk_offset())] = record.record_num()
    for entry in entries:
        assert entry["source_sha256"] == expected_sha
        assert entry["chunk_offset"] == chunk_offsets[entry["chunk_index"]]
        assert (entry["chunk_index"], entry["record_offset"]) in record_numbers
        assert entry["record_number"] == record_numbers[(entry["chunk_index"], entry["record_offset"])]
        assert entry["record_offset"] >= 0x200


def test_later_unverified_chunk_preserves_two_chunk_prefix(tmp_path):
    source = tmp_path / "system-corrupt.evtx"
    corrupt_chunk(system_path(), source, 2)
    sink = LocalXmlSink(tmp_path / "sink")
    checkpoint_path = tmp_path / "checkpoint.json"

    report = publish(source, sink, checkpoint_path=checkpoint_path)

    assert report.status == "chunk_unverified"
    assert [chunk.chunk_index for chunk in report.chunks] == [0, 1, 2]
    assert [chunk.status for chunk in report.chunks] == [
        "verified",
        "verified",
        "chunk_verification_failed",
    ]
    assert report.chunks[2].data_checksum_ok is False
    assert report.chunks[2].magic_ok is True
    assert [chunk.committed_count for chunk in report.chunks] == [153, 183, 0]
    assert report.failures == []
    assert report_numbers(report) == (12049, 12384)
    assert len(report.committed) == 336

    entries = sink.manifest_entries()
    assert manifest_numbers(entries) == list(range(12049, 12385))
    checkpoint = load_checkpoint(checkpoint_path)
    assert checkpoint is not None
    assert (checkpoint.chunk_index, checkpoint.record_index, checkpoint.record_number) == (1, 182, 12384)

    # resume: verified prefix is skipped, the unverified chunk is never traversed.
    retry = LocalXmlSink(tmp_path / "sink")
    retry_report = publish(source, retry, checkpoint_path=checkpoint_path)
    assert retry_report.status == "chunk_unverified"
    # the run starts at the checkpoint's chunk, re-verifies it, skips its
    # committed prefix, and never traverses the unverified chunk.
    assert [chunk.chunk_index for chunk in retry_report.chunks] == [1, 2]
    assert retry_report.chunks[0].committed_count == 0
    assert retry_report.committed == []
    assert retry_report.first_attempt is None
    assert manifest_numbers(retry.manifest_entries()) == list(range(12049, 12385))


def test_report_is_serializable(tmp_path):
    source = system_path()
    sink = LocalXmlSink(tmp_path / "sink", fail_write=FailWrite(chunk_index=1, record_index=0))
    report = publish(source, sink, checkpoint_path=tmp_path / "checkpoint.json")
    value = report.to_dict()
    assert json.loads(json.dumps(value))["status"] == "write_failed"
    assert value["failures"][0]["position"]["chunk_offset"] == 0x11000
    assert value["failures"][0]["position"]["record_index"] == 0
    assert value["chunks"][1]["data_checksum_ok"] is True


def test_unverified_chunk_preserves_verified_prefix(tmp_path):
    source = tmp_path / "system-corrupt.evtx"
    corrupt_chunk(system_path(), source, 1)
    sink = LocalXmlSink(tmp_path / "sink")
    checkpoint_path = tmp_path / "checkpoint.json"

    report = publish(source, sink, checkpoint_path=checkpoint_path)

    assert report.status == "chunk_unverified"
    assert [chunk.status for chunk in report.chunks] == ["verified", "chunk_verification_failed"]
    assert report.chunks[1].verified is False
    assert report.chunks[1].expected_record_count == 183
    assert report.chunks[1].committed_count == 0
    assert report.failures == []
    assert report.committed[-1].record_number == 12201
    assert len(report.committed) == 153
    assert report_numbers(report) == (12049, 12201)

    entries = sink.manifest_entries()
    assert manifest_numbers(entries) == list(range(12049, 12049 + 153))
    checkpoint = load_checkpoint(checkpoint_path)
    assert checkpoint is not None
    assert checkpoint.record_number == 12201

    # The verified prefix is durable even though the rest of the log is not.
    retry = LocalXmlSink(tmp_path / "sink")
    retry_report = publish(source, retry, checkpoint_path=checkpoint_path)
    assert retry_report.status == "chunk_unverified"
    assert retry_report.first_attempt is None
    assert len(retry.manifest_entries()) == 153

    # The corrupt chunk is reported as unverified (not as a write failure):
    # its magic is intact, but its data checksum no longer matches.
    assert report.chunks[1].magic_ok is True
    assert report.chunks[1].data_checksum_ok is False


def test_chunk_verify_is_reported_separately_from_write_failure(tmp_path):
    source = system_path()
    sink = LocalXmlSink(tmp_path / "sink", fail_write=FailWrite(chunk_index=1, record_index=1))
    report = publish(source, sink, checkpoint_path=tmp_path / "checkpoint.json")

    assert report.status == "write_failed"
    failure = report.failures[0]
    assert failure.status == "write_failed"
    assert failure.chunk_verified is True
    assert failure.partial_bytes is not None
    assert report.chunks[1].status == "verified"
    assert report.chunks[1].data_checksum_ok is True

    # attempt three of chunk 1 is not reached: the previous record was the last commit.
    assert report.committed[-1].record_number == 12202


def test_checkpoint_must_describe_manifest_entry(tmp_path):
    source = system_path()
    sink = LocalXmlSink(tmp_path / "sink")
    checkpoint_path = tmp_path / "checkpoint.json"
    publish(source, sink, checkpoint_path=checkpoint_path, max_chunks=1)
    checkpoint = load_checkpoint(checkpoint_path)

    # same manifest prefix, but the checkpoint names a different record
    with open(checkpoint_path, "w", encoding="utf-8") as f:
        value = checkpoint.to_dict()
        value["record_number"] = 9999
        json.dump(value, f)

    with pytest.raises(CheckpointMismatch):
        publish(source, sink, checkpoint_path=checkpoint_path, max_chunks=1)


def test_checkpoint_must_match_manifest(tmp_path):
    source = system_path()
    sink = LocalXmlSink(tmp_path / "sink")
    checkpoint_path = tmp_path / "checkpoint.json"
    publish(source, sink, checkpoint_path=checkpoint_path, max_chunks=1)
    checkpoint = load_checkpoint(checkpoint_path)

    # a checkpoint that claims manifest entries the receiver does not have
    with open(checkpoint_path, "w", encoding="utf-8") as f:
        value = checkpoint.to_dict()
        value["manifest_entries"] = 999
        json.dump(value, f)

    with pytest.raises(CheckpointMismatch):
        publish(source, sink, checkpoint_path=checkpoint_path, max_chunks=1)

    # a checkpoint from another source is rejected before any record is written.
    with pytest.raises(SourceMismatch):
        other = tmp_path / "other.evtx"
        other.write_bytes(b"\x00" * 16)
        publish(other, sink, checkpoint_path=checkpoint_path, max_chunks=1)


def test_lost_checkpoint_recovers_from_manifest(tmp_path):
    source = system_path()
    root = tmp_path / "sink"
    sink = LocalXmlSink(root)
    checkpoint_path = tmp_path / "checkpoint.json"
    first = publish(source, sink, checkpoint_path=checkpoint_path, max_chunks=1)
    assert first.status == "partial"

    # simulate a crash after the manifest append but before the checkpoint rename
    checkpoint_path.unlink()

    retry = LocalXmlSink(root)
    retry_report = publish(source, retry, checkpoint_path=checkpoint_path)
    assert retry_report.status == "completed"
    assert retry_report.resumed_from is None
    assert retry_report.manifest_recovered_entries == 153
    assert retry_report.first_attempt is not None
    assert (retry_report.first_attempt.chunk_index, retry_report.first_attempt.record_index) == (1, 0)

    entries = retry.manifest_entries()
    assert len(entries) == 1601
    assert manifest_numbers(entries)[153:] == list(range(12202, 13650))
    assert manifest_numbers(entries).count(12201) == 1


def test_serialization_failure_does_not_advance_checkpoint(tmp_path, data_path):
    source = os.path.join(data_path, "dns_log_malformed.evtx")
    sink = LocalXmlSink(tmp_path / "sink")
    checkpoint_path = tmp_path / "checkpoint.json"

    report = publish(source, sink, checkpoint_path=checkpoint_path)

    assert report.status == "serialization_failed"
    assert len(report.failures) == 1
    failure = report.failures[0]
    assert failure.chunk_verified is True
    assert (failure.position.chunk_index, failure.position.record_index) == (0, 1)
    assert report.committed and report.committed[-1].record_index == 0
    checkpoint = load_checkpoint(checkpoint_path)
    assert checkpoint is not None
    assert (checkpoint.chunk_index, checkpoint.record_index) == (0, 0)


def test_xml_fragments_match_field_serialization(tmp_path):
    source = system_path()
    sink = LocalXmlSink(tmp_path / "sink")
    report = publish(source, sink, checkpoint_path=tmp_path / "checkpoint.json", max_chunks=1)
    assert report.status == "partial"

    entries = sink.manifest_entries()
    with Evtx(source) as log:
        records = list(list(log.chunks())[0].records())
        expected = [record.xml() for record in records]
    assert len(entries) == len(records)

    for entry, xml in zip(entries, expected):
        committed_xml = sink.fragment_path(
            publication.RecordPosition(
                source_path=entry["source_path"],
                source_sha256=entry["source_sha256"],
                chunk_index=entry["chunk_index"],
                chunk_offset=entry["chunk_offset"],
                record_index=entry["record_index"],
                record_offset=entry["record_offset"],
                record_number=entry["record_number"],
            )
        ).read_text(encoding="utf-8")
        assert committed_xml == xml
        assert committed_xml.startswith("<Event ")
        assert publication._sha256_bytes(committed_xml.encode("utf-8")) == entry["xml_sha256"]

    document = e_views.XML_HEADER + "<Events>\n" + "".join(
        sink.fragment_path(
            publication.RecordPosition(
                source_path=entry["source_path"],
                source_sha256=entry["source_sha256"],
                chunk_index=entry["chunk_index"],
                chunk_offset=entry["chunk_offset"],
                record_index=entry["record_index"],
                record_offset=entry["record_offset"],
                record_number=entry["record_number"],
            )
        ).read_text(encoding="utf-8")
        for entry in entries[:8]
    ) + "</Events>"
    ET.fromstring(document)
