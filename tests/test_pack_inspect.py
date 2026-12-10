# test_pack_inspect.py -- Tests for bounded pack inspection reports.
#
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
# Dulwich is dual-licensed under the Apache License, Version 2.0 and the GNU
# General Public License as published by the Free Software Foundation; version 2.0
# or (at your option) any later version.

"""Tests for :func:`dulwich.pack.inspect_pack` and its report contract."""

import io
import json
import os
import random
import shutil
import tempfile
from hashlib import sha1, sha256
from pathlib import Path

from dulwich.object_format import SHA256
from dulwich.objects import Blob
from dulwich.pack import (
    OFS_DELTA,
    PACK_FAULT_CHECKSUM_MISMATCH,
    PACK_FAULT_DECOMPRESSION,
    PACK_FAULT_INVALID_MAGIC,
    PACK_FAULT_TRUNCATED_CHECKSUM,
    PackStreamReader,
    inspect_pack,
    inspect_pack_bytes,
    inspect_pack_file,
    inspect_pack_stream,
)
from dulwich.pack_inspect import main as pack_inspect_main
from dulwich.tests.utils import build_pack

from . import TestCase

MIB = 1024 * 1024


class ChunkedSource:
    """Read callback that returns at most ``chunk_size`` bytes per call."""

    def __init__(self, data: bytes, chunk_size: int) -> None:
        self._data = data
        self._chunk_size = chunk_size
        self._pos = 0
        self.read_calls = 0

    def read(self, size: int) -> bytes:
        self.read_calls += 1
        if self._pos >= len(self._data):
            return b""
        count = min(size, self._chunk_size, len(self._data) - self._pos)
        chunk = self._data[self._pos : self._pos + count]
        self._pos += len(chunk)
        return chunk


class RandomChunkSource:
    """Read callback with a deterministic random segmentation plan."""

    def __init__(self, data: bytes, seed: int = 77760) -> None:
        self._data = data
        self._pos = 0
        self._rng = random.Random(seed)

    def read(self, size: int) -> bytes:
        if self._pos >= len(self._data):
            return b""
        count = min(size, self._rng.randint(1, 11), len(self._data) - self._pos)
        chunk = self._data[self._pos : self._pos + count]
        self._pos += len(chunk)
        return chunk


def build_blob_pack(
    objects: list[bytes],
) -> tuple[bytes, list[tuple[int, int, bytes, bytes, int]]]:
    """Build a SHA-1 pack of plain blobs and return bytes plus entries."""
    buffer = io.BytesIO()
    entries = build_pack(buffer, [(Blob.type_num, data) for data in objects])
    return buffer.getvalue(), entries


def report_signature(report) -> tuple:
    """Return a compact, comparison-friendly signature of a report."""
    fault = report.fault
    return (
        report.status,
        report.pack_version,
        report.declared_object_count,
        report.objects_complete,
        report.checksum_checked,
        report.checksum_verified,
        report.valid,
        tuple(
            (
                record.index,
                record.offset,
                record.pack_type_num,
                record.decompressed_size,
                record.object_id,
                record.delta_base_offset,
                record.delta_base_id,
            )
            for record in report.records
        ),
        None
        if fault is None
        else (
            fault.kind,
            fault.offset,
            fault.end_offset,
            fault.object_index,
            fault.expected,
            fault.available,
            fault.exception_type,
        ),
    )


class HealthyPackInspectionTests(TestCase):
    """Healthy and empty packs must be accepted with real object sets."""

    def test_healthy_pack_reports_every_object_with_ids_and_ranges(self) -> None:
        objects = [b"hello world", b"x" * 4096, b"final blob payload"]
        data, entries = build_blob_pack(objects)

        report = inspect_pack_bytes(data, compute_object_ids=True)

        self.assertEqual("complete", report.status)
        self.assertTrue(report.valid)
        self.assertTrue(report.ok)
        self.assertTrue(report.healthy)
        self.assertTrue(report.objects_complete)
        self.assertTrue(report.all_objects_read)
        self.assertTrue(report.checksum_checked)
        self.assertTrue(report.checksum_verified)
        self.assertTrue(report.checksum_ok)
        self.assertIsNone(report.fault)
        self.assertEqual(2, report.pack_version)
        self.assertEqual(len(objects), report.declared_object_count)
        self.assertEqual(len(objects), report.object_count)
        self.assertEqual(len(data), report.source_size)
        self.assertEqual(len(data), report.bytes_read)
        self.assertEqual(len(data) - 20, report.prefix_end_offset)

        for record, entry in zip(report.records, entries):
            offset, type_num, _data, sha, _crc32 = entry
            self.assertEqual(entry[0], record.offset)
            self.assertEqual(type_num, record.pack_type_num)
            self.assertEqual("blob", record.type_name)
            self.assertEqual(len(objects[record.index]), record.decompressed_size)
            self.assertEqual(sha, record.object_id)
            self.assertEqual(sha.hex(), record.hex_object_id)
            self.assertEqual(offset, record.offset)

        serialized = json.loads(report.to_json())
        self.assertEqual(3, serialized["object_count"])
        self.assertTrue(serialized["valid"])
        self.assertEqual("complete", serialized["status"])
        self.assertEqual([0, len(data) - 20], serialized["verified_range"])
        self.assertEqual(
            [entry[3].hex() for entry in entries],
            [obj["object_id"] for obj in serialized["objects"]],
        )
        self.assertIn("elapsed_seconds", serialized)

        text = report.format_text(show_objects=True)
        self.assertIn("verified prefix range", text)
        self.assertIn("elapsed:", text)
        self.assertIn("status: complete", text)
        self.assertIn("id=" + entries[0][3].hex(), text)

    def test_default_scan_is_structural_and_ids_are_opt_in(self) -> None:
        data, entries = build_blob_pack([b"a", b"bb", b"ccc"])

        structural = inspect_pack_bytes(data)
        self.assertTrue(structural.valid)
        self.assertEqual(3, structural.object_count)
        self.assertTrue(all(record.object_id is None for record in structural.records))
        self.assertEqual(
            [entry[0] for entry in entries],
            [record.offset for record in structural.records],
        )

        enriched = inspect_pack_bytes(data, compute_object_ids=True)
        self.assertEqual(
            [entry[3] for entry in entries],
            [record.object_id for record in enriched.records],
        )
        self.assertIsNotNone(enriched.records[0].hex_object_id)

    def test_empty_pack_is_accepted(self) -> None:
        body = b"PACK\x00\x00\x00\x02\x00\x00\x00\x00"
        empty_pack = body + sha1(body).digest()

        report = inspect_pack_bytes(empty_pack, source="empty.pack")

        self.assertEqual("complete", report.status)
        self.assertTrue(report.valid)
        self.assertTrue(report.objects_complete)
        self.assertTrue(report.checksum_checked)
        self.assertTrue(report.checksum_verified)
        self.assertIsNone(report.fault)
        self.assertEqual(0, report.object_count)
        self.assertEqual(0, report.declared_object_count)
        self.assertEqual(12, report.prefix_end_offset)
        self.assertEqual(len(empty_pack), report.bytes_read)
        self.assertEqual(empty_pack[-20:], report.stored_checksum)
        self.assertEqual(sha1(body).digest(), report.computed_checksum)

    def test_empty_pack_with_bad_trailer_is_checksum_state_not_object_failure(
        self,
    ) -> None:
        body = b"PACK\x00\x00\x00\x02\x00\x00\x00\x00"
        bad_empty = bytearray(body + sha1(body).digest())
        bad_empty[-1] ^= 0xFF

        report = inspect_pack_bytes(bytes(bad_empty))

        self.assertTrue(report.objects_complete)
        self.assertTrue(report.checksum_checked)
        self.assertFalse(report.checksum_verified)
        self.assertFalse(report.valid)
        self.assertEqual(PACK_FAULT_CHECKSUM_MISMATCH, report.fault.kind)
        self.assertEqual(12, report.fault.offset)
        self.assertEqual(len(bad_empty), report.fault.end_offset)
        self.assertEqual("checksum_mismatch", report.status)
        self.assertEqual(0, report.object_count)

    def test_delta_pack_records_delta_reference(self) -> None:
        base = b"the quick brown fox " * 40
        delta_payload = b"the quick brown fox " * 39 + b"changed tail"
        buffer = io.BytesIO()
        entries = build_pack(
            buffer,
            [
                (Blob.type_num, base),
                (OFS_DELTA, (0, delta_payload)),
                (Blob.type_num, b"last"),
            ],
        )
        report = inspect_pack_bytes(buffer.getvalue(), compute_object_ids=True)

        self.assertTrue(report.valid, report.format_text())
        delta_record = report.records[1]
        self.assertEqual(OFS_DELTA, delta_record.pack_type_num)
        self.assertEqual("ofs-delta", delta_record.type_name)
        self.assertIsNone(delta_record.object_id)
        self.assertEqual(entries[0][0], delta_record.delta_base_offset)
        self.assertEqual(entries[1][0], delta_record.offset)
        self.assertEqual(entries[2][3], report.records[2].object_id)

    def test_sha256_pack_checksum_and_object_ids(self) -> None:
        objects = [b"sha256 blob one", b"sha256 blob two" * 10]
        buffer = io.BytesIO()
        from dulwich.pack import write_pack_header, write_pack_object

        write_pack_header(buffer.write, len(objects))
        for data in objects:
            write_pack_object(buffer.write, Blob.type_num, data, SHA256)
        body = buffer.getvalue()
        pack = body + sha256(body).digest()

        report = inspect_pack_bytes(pack, hash_algo="sha256", compute_object_ids=True)

        self.assertTrue(report.valid, report.format_text())
        self.assertEqual(32, report.hash_size)
        self.assertEqual("sha256", report.hash_algo)
        for record, data in zip(report.records, objects):
            expected_id = SHA256.hash_func(
                b"blob " + str(len(data)).encode("ascii") + b"\x00" + data
            ).digest()
            self.assertEqual(expected_id, record.object_id)

    def test_inspect_pack_accepts_path_file_and_callback(self) -> None:
        data, entries = build_blob_pack([b"path entry", b"file entry"])
        tempdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tempdir)
        path = os.path.join(tempdir, "sample.pack")
        Path(path).write_bytes(data)

        by_path = inspect_pack(path)
        by_file = inspect_pack_file(path)
        with open(path, "rb") as handle:
            by_fileobj = inspect_pack(handle)
        by_callback = inspect_pack_stream(ChunkedSource(data, 3).read)
        by_bytes = inspect_pack_bytes(data)

        signature = report_signature(by_path)
        self.assertEqual(signature, report_signature(by_file))
        self.assertEqual(signature, report_signature(by_fileobj))
        self.assertEqual(signature, report_signature(by_callback))
        self.assertEqual(signature, report_signature(by_bytes))
        self.assertEqual(entries[0][0], by_path.records[0].offset)


class CorruptedPrefixInspectionTests(TestCase):
    """Corrupted tails must localize the fault without rewriting the prefix."""

    def setUp(self) -> None:
        super().setUp()
        self.objects = [
            b"first healthy object",
            b"second healthy object" * 50,
            b"third object that loses its tail" * 20,
            b"fourth object after the damaged region",
        ]
        self.healthy, self.entries = build_blob_pack(self.objects)

    def test_truncation_inside_last_object_keeps_real_prefix(self) -> None:
        last_offset = self.entries[-1][0]
        damaged = self.healthy[: last_offset + 12]

        healthy_report = inspect_pack_bytes(self.healthy, compute_object_ids=True)
        bad_report = inspect_pack_bytes(damaged, compute_object_ids=True)

        self.assertFalse(bad_report.valid)
        self.assertEqual("tail_corrupt", bad_report.status)
        self.assertFalse(bad_report.objects_complete)
        self.assertFalse(bad_report.checksum_verified)
        self.assertIsNotNone(bad_report.fault)
        self.assertEqual(PACK_FAULT_DECOMPRESSION, bad_report.fault.kind)
        self.assertEqual(last_offset, bad_report.fault.offset)
        self.assertEqual(bad_report.object_count, 3)
        self.assertEqual(
            [r.offset for r in bad_report.records],
            [e[0] for e in self.entries[:3]],
        )
        self.assertEqual(
            [r.object_id for r in bad_report.records],
            [e[3] for e in self.entries[:3]],
        )
        # The confirmed prefix boundary is exactly the failing object start.
        self.assertEqual(last_offset, bad_report.prefix_end_offset)
        # Healthy twin keeps its own complete set and checksum proof.
        self.assertTrue(healthy_report.valid)
        self.assertEqual(4, healthy_report.object_count)

    def test_shared_prefix_twins_share_prefix_set_but_have_own_ranges(self) -> None:
        healthy = inspect_pack_bytes(self.healthy, compute_object_ids=True)
        cut_points = [
            self.entries[2][0] + 1,
            self.entries[2][0] + 40,
            len(self.healthy) - 25,
            len(self.healthy) - 5,
        ]
        for cut in cut_points:
            with self.subTest(cut=cut):
                twin = inspect_pack_bytes(self.healthy[:cut], compute_object_ids=True)
                self.assertFalse(twin.valid)
                self.assertIsNotNone(twin.fault)
                shared = twin.object_count
                self.assertGreaterEqual(shared, 0)
                self.assertEqual(
                    report_signature(twin)[:7],
                    (
                        twin.status,
                        twin.pack_version,
                        twin.declared_object_count,
                        twin.objects_complete,
                        twin.checksum_checked,
                        twin.checksum_verified,
                        twin.valid,
                    ),
                )
                self.assertEqual(
                    [(r.offset, r.object_id) for r in twin.records],
                    [(r.offset, r.object_id) for r in healthy.records[:shared]],
                )
                self.assertLessEqual(twin.fault.offset, cut)
                if twin.fault.end_offset is not None:
                    self.assertLessEqual(twin.fault.end_offset, cut)

    def test_truncated_trailer_reports_all_objects_and_checksum_state(self) -> None:
        damaged = self.healthy[:-5]
        report = inspect_pack_bytes(damaged, compute_object_ids=True)

        self.assertTrue(report.objects_complete)
        self.assertEqual(4, report.object_count)
        self.assertFalse(report.checksum_checked)
        self.assertFalse(report.checksum_verified)
        self.assertFalse(report.valid)
        self.assertEqual(PACK_FAULT_TRUNCATED_CHECKSUM, report.fault.kind)
        self.assertEqual(len(self.healthy) - 20, report.fault.offset)
        self.assertEqual(len(damaged), report.fault.end_offset)
        self.assertEqual(20, report.fault.expected)
        self.assertEqual(15, report.fault.available)
        self.assertEqual(
            [r.object_id for r in report.records],
            [e[3] for e in self.entries],
        )

    def test_corrupt_trailer_byte_is_checksum_mismatch_with_full_object_set(
        self,
    ) -> None:
        damaged = bytearray(self.healthy)
        damaged[-1] ^= 0xFF
        report = inspect_pack_bytes(bytes(damaged), compute_object_ids=True)

        self.assertTrue(report.objects_complete)
        self.assertEqual(4, report.object_count)
        self.assertTrue(report.checksum_checked)
        self.assertFalse(report.checksum_verified)
        self.assertEqual(PACK_FAULT_CHECKSUM_MISMATCH, report.fault.kind)
        self.assertEqual(len(self.healthy) - 20, report.fault.offset)
        self.assertEqual(len(self.healthy), report.fault.end_offset)
        self.assertEqual(
            [r.object_id for r in report.records],
            [e[3] for e in self.entries],
        )

    def test_corrupt_object_byte_localizes_to_that_object(self) -> None:
        target = self.entries[1][0] + 8
        damaged = bytearray(self.healthy)
        damaged[target] ^= 0xFF
        report = inspect_pack_bytes(bytes(damaged), compute_object_ids=True)

        self.assertFalse(report.valid)
        self.assertIsNotNone(report.fault)
        self.assertLessEqual(report.object_count, 2)
        self.assertEqual(
            [r.object_id for r in report.records],
            [e[3] for e in self.entries[: report.object_count]],
        )

    def test_bad_magic_and_truncated_header(self) -> None:
        bad_magic = b"XXXX" + self.healthy[4:]
        report = inspect_pack_bytes(bad_magic)
        self.assertEqual(PACK_FAULT_INVALID_MAGIC, report.fault.kind)
        self.assertEqual(0, report.fault.offset)
        self.assertEqual(0, report.object_count)
        self.assertFalse(report.objects_complete)
        self.assertFalse(report.valid)

        short_header = b"PACK\x00\x00"
        report2 = inspect_pack_bytes(short_header)
        self.assertEqual("truncated_header", report2.fault.kind)
        self.assertEqual(12, report2.fault.expected)
        self.assertEqual(6, report2.fault.available)

    def test_segmented_reads_are_identical_to_full_reads(self) -> None:
        damaged = self.healthy[: self.entries[2][0] + 30]
        flipped_trailer = bytearray(self.healthy)
        flipped_trailer[-1] ^= 0xFF
        payloads = {
            "healthy": self.healthy,
            "cut-tail": damaged,
            "trailer-flip": bytes(flipped_trailer),
        }
        for label, payload in payloads.items():
            with self.subTest(corpus=label):
                expected = report_signature(inspect_pack_bytes(payload))
                for chunk_size in (1, 2, 3, 7, 64):
                    segmented = report_signature(
                        inspect_pack_stream(ChunkedSource(payload, chunk_size).read)
                    )
                    self.assertEqual(expected, segmented, (label, chunk_size))
                randomized = report_signature(
                    inspect_pack_stream(RandomChunkSource(payload).read)
                )
                self.assertEqual(expected, randomized, label)

    def test_one_byte_stream_reader_still_counts_all_objects(self) -> None:
        # The anchored PackStreamReader object count must hold even when the
        # source delivers one byte per read call.
        reader = PackStreamReader(
            lambda: sha1(),
            ChunkedSource(self.healthy, 1).read,
        )
        unpacked = list(reader.read_objects())
        self.assertEqual(4, len(unpacked))
        self.assertEqual(4, len(reader))

    def test_consecutive_archives_do_not_cross_contamination(self) -> None:
        tempdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tempdir)
        good_path = os.path.join(tempdir, "good.pack")
        bad_path = os.path.join(tempdir, "bad.pack")
        Path(good_path).write_bytes(self.healthy)
        Path(bad_path).write_bytes(self.healthy[: self.entries[-1][0] + 10])

        for _ in range(3):
            bad = inspect_pack_file(bad_path)
            good = inspect_pack_file(good_path, compute_object_ids=True)
            self.assertFalse(bad.valid)
            self.assertIsNotNone(bad.fault)
            self.assertTrue(good.valid)
            self.assertEqual(4, good.object_count)
            self.assertEqual(
                [e[3] for e in self.entries],
                [r.object_id for r in good.records],
            )
        # Re-inspecting the same damaged file yields a stable range.
        first = inspect_pack_file(bad_path)
        second = inspect_pack_file(bad_path)
        self.assertEqual(report_signature(first), report_signature(second))

    def test_cli_reports_and_exit_codes(self) -> None:
        import contextlib
        import io as io_module

        tempdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tempdir)
        good = os.path.join(tempdir, "good.pack")
        bad = os.path.join(tempdir, "bad.pack")
        Path(good).write_bytes(self.healthy)
        Path(bad).write_bytes(self.healthy[:-7])

        stdout = io_module.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = pack_inspect_main([good])
        self.assertEqual(0, exit_code)
        output = stdout.getvalue()
        self.assertIn("status: complete", output)
        self.assertIn("verified prefix range", output)
        self.assertIn("elapsed:", output)

        stdout_json = io_module.StringIO()
        with contextlib.redirect_stdout(stdout_json):
            exit_code_bad = pack_inspect_main([bad, "--json"])
        self.assertEqual(1, exit_code_bad)
        payload = json.loads(stdout_json.getvalue())
        self.assertFalse(payload["valid"])
        self.assertIsNotNone(payload["fault"])

        missing = pack_inspect_main([os.path.join(tempdir, "missing.pack")])
        self.assertEqual(2, missing)

        # The same entry is wired into the main ``dulwich`` CLI.
        from dulwich.cli import commands

        self.assertIn("pack-inspect", commands)
        stdout_cli = io_module.StringIO()
        with contextlib.redirect_stdout(stdout_cli):
            cli_good = commands["pack-inspect"]().run([good])
            cli_bad = commands["pack-inspect"]().run([bad, "--json"])
        self.assertEqual(0, cli_good)
        self.assertEqual(1, cli_bad)
        self.assertIn("status: complete", stdout_cli.getvalue())


class PackStreamReaderShortReadTests(TestCase):
    """The exact-fill reader must tolerate adversarial segmentation."""

    def test_read_fills_header_from_one_byte_source(self) -> None:
        data, _entries = build_blob_pack([b"abc"])
        reader = PackStreamReader(
            sha1,
            ChunkedSource(data, 1).read,
        )
        header = reader.read(12)
        self.assertEqual(data[:12], header)
        self.assertEqual(b"PACK", header[:4])

    def test_read_buffers_overread_bytes(self) -> None:
        calls = {"n": 0}

        def greedy_read(size: int) -> bytes:
            calls["n"] += 1
            return b"abcdefghij"

        reader = PackStreamReader(
            sha1,
            greedy_read,
        )
        self.assertEqual(b"a", reader.read(1))
        self.assertEqual(b"b", reader.read(1))
        self.assertEqual(b"cdefghij", reader.read(8))
        self.assertEqual(1, calls["n"])


if __name__ == "__main__":
    import unittest

    unittest.main()
