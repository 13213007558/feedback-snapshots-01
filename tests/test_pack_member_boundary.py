# test_pack_member_boundary.py -- Regression tests for incomplete local zlib members.
# Copyright (C) 2026 Dulwich contributors
#
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
# Dulwich is dual-licensed under the Apache License, Version 2.0 and the GNU
# General Public License as published by the Free Software Foundation; version 2.0
# or (at your option) any later version. You can redistribute it and/or
# modify it under the terms of either of these two licenses.
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# You should have received a copy of the licenses; if not, see
# <http://www.gnu.org/licenses/> for a copy of the GNU General Public License
# and <http://www.apache.org/licenses/LICENSE-2.0> for a copy of the Apache
# License, Version 2.0.
#
"""Regression tests for incomplete local zlib member location protection.

A pack previewer must attribute a member's successful read to that member's
own range and object digest. A short (truncated) tail may only fail the
owning member; independently locatable healthy members must return identical
digests through random access and sequential scans, and repeated opens of a
bad archive must not retain resources.
"""

import os
import shutil
import tempfile
import unittest
import zlib

from dulwich.errors import ChecksumMismatch
from dulwich.object_format import DEFAULT_OBJECT_FORMAT
from dulwich.objects import Blob
from dulwich.pack import (
    PackData,
    PackStreamReader,
    load_pack_index,
    obj_sha,
    take_msb_bytes_at,
    unpack_object_at,
    write_pack,
    write_pack_index,
)

OF = DEFAULT_OBJECT_FORMAT
OID = OF.oid_length


def _deterministic_bytes(seed: int, size: int) -> bytes:
    state = seed & 0xFFFFFFFF
    out = bytearray(size)
    for i in range(size):
        state = (state * 1664525 + 1013904223) & 0xFFFFFFFF
        out[i] = (state >> 16) & 0xFF
    return bytes(out)


def _make_blobs() -> list[Blob]:
    specs = [
        (b"member-A\n", 6000, 101),
        (b"member-B-middle\n", 220_000, 202),
        (b"member-C\n", 14_000, 303),
    ]
    blobs = []
    for prefix, size, seed in specs:
        blob = Blob()
        blob.data = prefix + _deterministic_bytes(seed, size)
        blobs.append(blob)
    return blobs


def _write_good_pack(tempdir: str, blobs: list[Blob], tag: str) -> tuple[str, str]:
    base = os.path.join(tempdir, tag)
    write_pack(base, blobs, OF, deltify=False, compression_level=6)
    return base + ".pack", base + ".idx"


def _craft_truncated_middle(
    good_pack: str, good_idx: str, blobs: list[Blob], tempdir: str
) -> tuple[str, str, dict[bytes, bytes], list[tuple[bytes, int]]]:
    """Build a pack whose middle zlib member has a short tail.

    The successor member is relaid out immediately after the truncated middle
    and the index is rewritten with the actual offsets and a consistent pack
    trailer, so the successor stays independently locatable.
    """
    with open(good_pack, "rb") as handle:
        data = handle.read()
    good_index = load_pack_index(good_idx, OF)
    try:
        entries = sorted(good_index.iterentries(), key=lambda entry: entry[1])

        spans = []
        for _sha, offset, _crc in entries:
            _unpacked, end = unpack_object_at(data, offset, OF.hash_func)
            spans.append((offset, end))
    finally:
        good_index.close()
    starts = [start for start, _end in spans]
    ranges = []
    for i, (start, end) in enumerate(spans):
        member_end = starts[i + 1] if i + 1 < len(spans) else len(data) - OID
        ranges.append((start, member_end))

    mid = 1
    mid_start, mid_end = ranges[mid]
    _raw, zlib_start, _crc = take_msb_bytes_at(data, mid_start)
    mid_header = data[mid_start:zlib_start]
    mid_zlib = data[zlib_start:mid_end]
    short_mid_zlib = mid_zlib[: int(len(mid_zlib) * 0.4)]

    bad = data[:mid_start] + mid_header + short_mid_zlib + data[mid_end:]
    shift = len(short_mid_zlib) - len(mid_zlib)
    bad_offsets = [
        start if i <= mid else start + shift for i, (start, _end) in enumerate(spans)
    ]

    bad_content = bad[:-OID]
    trailer = OF.hash_func(bad_content).digest()
    bad = bad_content + trailer

    bad_pack = os.path.join(tempdir, "truncated.pack")
    bad_idx = os.path.join(tempdir, "truncated.idx")
    with open(bad_pack, "wb") as handle:
        handle.write(bad)

    bad_entries = []
    expected = {}
    for i, (sha, _offset, _crc) in enumerate(entries):
        blob_hex = blobs[i].id
        raw_sha = bytes.fromhex(blob_hex.decode())
        region = (
            mid_header + short_mid_zlib
            if i == mid
            else data[ranges[i][0] : ranges[i][1]]
        )
        bad_entries.append((raw_sha, bad_offsets[i], zlib.crc32(region) & 0xFFFFFFFF))
        expected[raw_sha] = blobs[i].data

    with open(bad_idx, "wb") as handle:
        write_pack_index(handle, sorted(bad_entries), trailer)

    return bad_pack, bad_idx, expected, sorted(bad_entries, key=lambda entry: entry[1])


class TruncatedZlibMemberBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.mkdtemp(prefix="pack-boundary-")
        self.addCleanup(shutil.rmtree, self.tempdir, ignore_errors=True)
        self.blobs = _make_blobs()
        self.good_pack, self.good_idx = _write_good_pack(
            self.tempdir, self.blobs, "good"
        )
        (
            self.bad_pack,
            self.bad_idx,
            self.expected,
            self.bad_entries,
        ) = _craft_truncated_middle(
            self.good_pack, self.good_idx, self.blobs, self.tempdir
        )
        with open(self.bad_pack, "rb") as handle:
            self.bad_data = handle.read()
        bad_index = load_pack_index(self.bad_idx, OF)
        self.index_entries = sorted(bad_index.iterentries(), key=lambda entry: entry[1])
        bad_index.close()

    def _boundaries(self) -> list[tuple[int, int]]:
        return [
            (
                offset,
                self.index_entries[i + 1][1]
                if i + 1 < len(self.index_entries)
                else len(self.bad_data) - OID,
            )
            for i, (_sha, offset, _crc) in enumerate(self.index_entries)
        ]

    def test_truncated_middle_fails_only_own_member(self) -> None:
        for buffer_size in (1, 4, 64, 4096, 65536):
            for i, (sha, offset, _crc) in enumerate(self.index_entries):
                if i == 1:
                    with self.assertRaises(zlib.error):
                        unpack_object_at(
                            self.bad_data,
                            offset,
                            OF.hash_func,
                            zlib_bufsize=buffer_size,
                        )
                    continue
                unpacked, _end = unpack_object_at(
                    self.bad_data,
                    offset,
                    OF.hash_func,
                    zlib_bufsize=buffer_size,
                )
                content = b"".join(unpacked.decomp_chunks)
                self.assertEqual(unpacked.sha(), sha)
                self.assertEqual(content, self.expected[sha])

        with PackData(self.bad_pack, OF) as pack_data:
            for i, (sha, offset, _crc) in enumerate(self.index_entries):
                if i == 1:
                    with self.assertRaises(zlib.error):
                        pack_data.get_object_at(offset)
                else:
                    type_num, obj = pack_data.get_object_at(offset)
                    chunks = obj if isinstance(obj, list) else obj[1]
                    self.assertEqual(obj_sha(type_num, chunks, OF.hash_func), sha)
                    self.assertEqual(type_num, Blob.type_num)

    def test_member_range_bound_is_its_own_endpoint(self) -> None:
        boundaries = self._boundaries()
        for i, (sha, offset, _crc) in enumerate(self.index_entries):
            _start, end = boundaries[i]
            if i == 1:
                with self.assertRaises(zlib.error) as context:
                    unpack_object_at(self.bad_data, offset, OF.hash_func, end=end)
                self.assertIn("own range", str(context.exception))
                continue
            unpacked, member_end = unpack_object_at(
                self.bad_data, offset, OF.hash_func, end=end
            )
            self.assertEqual(member_end, end)
            self.assertEqual(unpacked.sha(), sha)

    def test_verify_sha_binds_member_summary(self) -> None:
        healthy_sha, healthy_offset, _crc = self.index_entries[2]
        unpacked, _end = unpack_object_at(
            self.bad_data,
            healthy_offset,
            OF.hash_func,
            verify_sha=healthy_sha,
        )
        self.assertEqual(unpacked.sha(), healthy_sha)

        with self.assertRaises(ChecksumMismatch):
            unpack_object_at(
                self.bad_data,
                healthy_offset,
                OF.hash_func,
                verify_sha=b"\x00" * OID,
            )

        mid_sha, mid_offset, _crc = self.index_entries[1]
        with self.assertRaises(zlib.error):
            unpack_object_at(
                self.bad_data, mid_offset, OF.hash_func, verify_sha=mid_sha
            )

    def test_random_and_sequential_healthy_digests_match(self) -> None:
        with open(self.good_pack, "rb") as handle:
            good_data = handle.read()
        good_index = load_pack_index(self.good_idx, OF)
        try:
            random_digests = {
                sha.hex(): unpack_object_at(good_data, offset, OF.hash_func)[0]
                .sha()
                .hex()
                for sha, offset, _crc in good_index.iterentries()
            }
        finally:
            good_index.close()

        with open(self.good_pack, "rb") as handle:
            reader = PackStreamReader(OF.hash_func, handle.read)
            stream_digests = {
                unpacked.sha().hex(): unpacked.sha().hex()
                for unpacked in reader.read_objects()
            }
        self.assertEqual(stream_digests, random_digests)

        with PackData(self.good_pack, OF) as pack_data:
            sequential_digests = {
                unpacked.sha().hex(): unpacked.sha().hex()
                for unpacked in pack_data.iter_unpacked()
            }
        self.assertEqual(sequential_digests, random_digests)

        bounded_digests = {}
        bounded_index = load_pack_index(self.good_idx, OF)
        try:
            entries = sorted(bounded_index.iterentries(), key=lambda entry: entry[1])
            for i, (sha, offset, _crc) in enumerate(entries):
                end = (
                    entries[i + 1][1] if i + 1 < len(entries) else len(good_data) - OID
                )
                unpacked, member_end = unpack_object_at(
                    good_data, offset, OF.hash_func, end=end
                )
                self.assertEqual(member_end, end)
                bounded_digests[unpacked.sha().hex()] = unpacked.sha().hex()
        finally:
            bounded_index.close()
        self.assertEqual(bounded_digests, random_digests)

    def test_repeated_bad_archive_opens_keep_healthy_members(self) -> None:
        for _ in range(100):
            with PackData(self.bad_pack, OF) as pack_data:
                for i, (_sha, offset, _crc) in enumerate(self.index_entries):
                    if i == 1:
                        with self.assertRaises(zlib.error):
                            pack_data.get_unpacked_object_at(offset)
                    else:
                        unpacked = pack_data.get_unpacked_object_at(offset)
                        self.assertTrue(unpacked.sha())


if __name__ == "__main__":
    unittest.main()
