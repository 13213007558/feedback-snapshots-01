from __future__ import annotations

import gzip
import io
import tarfile
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from dissect.util import cpio

if TYPE_CHECKING:
    from tarfile import TarFile


def absolute_path(filename: str) -> Path:
    return Path(__file__).parent / filename


def _verify_archive(archive: TarFile) -> None:
    assert sorted(archive.getnames()) == sorted(
        [f"dir/file_{i}" for i in range(1, 101)] + ["large-file", "small-file", "symlink-1", "symlink-2"]
    )

    small_file = archive.getmember("small-file")
    assert small_file.name == "small-file"
    assert small_file.size == 9
    assert small_file.isfile()
    assert archive.extractfile(small_file).read() == b"contents\n"

    large_file = archive.getmember("large-file")
    assert large_file.name == "large-file"
    assert large_file.size == 0x3FC000
    assert small_file.isfile()
    assert archive.extractfile(large_file).read() == b"".join([bytes([i] * 4096) for i in range(255)]) * 4

    symlink_1 = archive.getmember("symlink-1")
    assert symlink_1.issym()
    assert symlink_1.size == 0
    assert symlink_1.linkname == "small-file"

    symlink_2 = archive.getmember("symlink-2")
    assert symlink_2.issym()
    assert symlink_1.size == 0
    assert symlink_2.linkname == "dir/file_69"


@pytest.mark.parametrize(
    ("path", "format"),
    [
        ("_data/bin.cpio.gz", cpio.FORMAT_CPIO_BIN),
        ("_data/odc.cpio.gz", cpio.FORMAT_CPIO_ODC),
        ("_data/hpbin.cpio.gz", cpio.FORMAT_CPIO_HPBIN),
        ("_data/hpodc.cpio.gz", cpio.FORMAT_CPIO_HPODC),
        ("_data/newc.cpio.gz", cpio.FORMAT_CPIO_NEWC),
        ("_data/crc.cpio.gz", cpio.FORMAT_CPIO_CRC),
    ],
)
def test_cpio_formats(path: str, format: int) -> None:
    # With explicit format
    archive = cpio.open(absolute_path(path), format=format)
    _verify_archive(archive)

    # Autodetect format
    archive = cpio.open(absolute_path(path))
    _verify_archive(archive)

    # From fileobj using CpioFile class
    with gzip.GzipFile(absolute_path(path), "rb") as fh:
        archive = cpio.CpioFile(fileobj=fh)
        _verify_archive(archive)


GROUP_BODY = b"GROUP-BODY\n"
GROUP_INO = 0x1234
GROUP_NAMES = ("a", "b", "c")
EMPTY_INO = 0x99


def _newc_member(name: str, data: bytes = b"", ino: int = GROUP_INO, nlink: int = 3, mode: int = 0o100644) -> bytes:
    """Encode one legal newc member; ``nlink > 1`` makes it a member of a hard link group."""
    namesize = len(name.encode()) + 1
    header = b"070701" + b"".join(
        f"{value:08x}".encode() for value in (ino, mode, 0, 0, nlink, 0x12345678, len(data), 0, 0, 0, 0, namesize, 0)
    )
    body = header + name.encode() + b"\0"
    body += b"\0" * (-len(body) % 4) + data + b"\0" * (-len(data) % 4)
    return body


def _newc_archive(carrier: str) -> bytes:
    """Three names share one inode; only ``carrier`` holds the body. ``empty`` is an independent empty file."""
    members = [_newc_member(name, GROUP_BODY if name == carrier else b"") for name in GROUP_NAMES]
    members.append(_newc_member("empty", b"", ino=EMPTY_INO, nlink=1))
    members.append(_newc_member("TRAILER!!!", ino=0, nlink=1))
    return b"".join(members)


class ForwardOnlyStream:
    """A legal file object that only moves forward, like a tape or a decompressing stream."""

    def __init__(self, data: bytes) -> None:
        self._data = io.BytesIO(data)
        self.reads: list[tuple[int, int]] = []

    def read(self, size: int = -1) -> bytes:
        start = self._data.tell()
        data = self._data.read(size)
        self.reads.append((start, len(data)))
        return data

    def tell(self) -> int:
        return self._data.tell()

    def seek(self, pos: int, whence: int = io.SEEK_SET) -> int:
        if whence != io.SEEK_SET or pos < self._data.tell():
            raise tarfile.StreamError("seeking backwards is not allowed")
        return self._data.seek(pos)

    def seekable(self) -> bool:
        return False


@pytest.mark.parametrize(
    ("carrier", "expected_carrier", "expected_name_only"),
    [
        ("a", "a", ["b", "c"]),
        ("c", "c", ["a", "b"]),
    ],
)
def test_cpio_hardlink_seekable_evidence(carrier: str, expected_carrier: str, expected_name_only: list[str]) -> None:
    # Both fixtures are legal newc archives; only the position of the body differs.
    data = _newc_archive(carrier)
    archive = cpio.open(fileobj=io.BytesIO(data), format=cpio.FORMAT_CPIO_NEWC)
    evidence = cpio.CpioEvidence(archive)

    kinds = {member.name: evidence.kind(member).value for member in evidence.walk()}
    assert kinds["empty"] == "empty"
    assert kinds[carrier] == "carrier"
    for name in GROUP_NAMES:
        if name != carrier:
            assert kinds[name] == "name_only"

    # Extracting a name-only member legitimately returns the carrier's bytes.
    results = {name: evidence.extract(name) for name in (*GROUP_NAMES, "empty")}
    for name in GROUP_NAMES:
        assert results[name].body is cpio.BodyStatus.PRESENT
        assert results[name].data == GROUP_BODY
        assert results[name].source == carrier
        assert results[name].offset == archive.getmember(carrier).offset_data
    assert results["empty"].body is cpio.BodyStatus.EMPTY
    assert results["empty"].data == b""

    summary = evidence.summary()
    assert summary["empty"] == ["empty"]
    assert summary["carriers"] == [expected_carrier]
    assert summary["name_only"] == expected_name_only
    assert summary["groups"] == [{"inode": GROUP_INO, "names": list(GROUP_NAMES), "carriers": [carrier]}]
    assert summary["unconfirmed"] == []


def test_cpio_hardlink_zero_length_is_not_empty_file() -> None:
    data = _newc_archive("c")
    archive = cpio.open(fileobj=io.BytesIO(data), format=cpio.FORMAT_CPIO_NEWC)

    # A raw listing cannot tell a name-only hard link record from a genuine empty file: both
    # have size zero. The link count and inode are what separate them.
    group_members = [archive.getmember(name) for name in GROUP_NAMES]
    assert [member.size for member in group_members] == [0, 0, len(GROUP_BODY)]
    assert all(member.nlink == 3 and member.ino == GROUP_INO for member in group_members)
    assert archive.getmember("empty").nlink == 1
    assert archive.getmember("empty").ino == EMPTY_INO
    assert archive.extractfile("a").read() == b""
    assert archive.extractfile("empty").read() == b""

    evidence = cpio.CpioEvidence(archive)
    assert evidence.kind("a").value == "name_only"
    assert evidence.kind("b").value == "name_only"
    assert evidence.kind("c").value == "carrier"
    assert evidence.kind("empty").value == "empty"
    assert evidence.extract("a").body is cpio.BodyStatus.PRESENT
    assert evidence.extract("empty").body is cpio.BodyStatus.EMPTY


def test_cpio_hardlink_sequential_stops_before_carrier() -> None:
    data = _newc_archive("c")
    stream = ForwardOnlyStream(data)
    archive = cpio.open(fileobj=stream, mode="r|", format=cpio.FORMAT_CPIO_NEWC, bufsize=16)
    evidence = cpio.CpioEvidence(archive, stream.reads)
    assert evidence.sequential

    # The pass ends at the genuine empty file and never reaches the carrier.
    for member in evidence.walk():
        if member.name == "a":
            assert evidence.extract("a").body is cpio.BodyStatus.UNCONFIRMED
    assert evidence.complete

    summary = evidence.summary()
    assert summary["complete"] is True
    assert summary["empty"] == ["empty"]
    assert summary["delivered"] == {}
    assert [entry["name"] for entry in summary["unconfirmed"]] == ["a"]
    assert summary["unconfirmed"][0]["note"]


def test_cpio_hardlink_sequential_requested_carrier() -> None:
    data = _newc_archive("c")
    stream = ForwardOnlyStream(data)
    archive = cpio.open(fileobj=stream, mode="r|", format=cpio.FORMAT_CPIO_NEWC, bufsize=16)
    evidence = cpio.CpioEvidence(archive, stream.reads)

    requested = {}
    for member in evidence.walk():
        if member.name in ("a", "c", "empty"):
            requested[member.name] = evidence.extract(member)

    # "a" was requested before its carrier arrived and is not silently resolved; "c" delivers
    # its body; "empty" is confirmed empty independently of the group.
    assert requested["a"].body is cpio.BodyStatus.UNCONFIRMED
    assert requested["a"].recheck_at is None
    assert "carrier" in requested["a"].note
    assert requested["c"].body is cpio.BodyStatus.PRESENT
    assert requested["c"].source == "c"
    assert requested["c"].data == GROUP_BODY
    assert requested["c"].ranges == ((requested["c"].offset, len(GROUP_BODY)),)
    assert requested["empty"].body is cpio.BodyStatus.EMPTY

    # The carrier was actually read in this pass and its body is the group's body, so a
    # repeated request for the alias can now be resolved from that retained read.
    rechecked = evidence.extract("a")
    assert rechecked.body is cpio.BodyStatus.PRESENT
    assert rechecked.source == "c"
    assert rechecked.data == GROUP_BODY

    summary = evidence.summary()
    assert summary["delivered"] == {"c": [(requested["c"].offset, len(GROUP_BODY))]}
    assert summary["unconfirmed"] == []


def test_cpio_hardlink_sequential_carrier_first() -> None:
    data = _newc_archive("a")
    stream = ForwardOnlyStream(data)
    archive = cpio.open(fileobj=stream, mode="r|", format=cpio.FORMAT_CPIO_NEWC, bufsize=8)
    evidence = cpio.CpioEvidence(archive, stream.reads)

    for member in evidence.walk():
        if member.name in GROUP_NAMES:
            result = evidence.extract(member)
            assert result.body is cpio.BodyStatus.PRESENT
            assert result.source == "a"
            assert result.data == GROUP_BODY

    summary = evidence.summary()
    assert summary["carriers"] == ["a"]
    assert summary["unconfirmed"] == []
