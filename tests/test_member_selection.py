# Consistency between listing, targeted extraction and per-member checks.
#
# The archives under test mix an empty directory, an empty file and real
# members in a single solid folder.  Listing (getnames/list), reading by name
# (extract with targets) and checking members by index (testzip, files[i])
# must agree on every member.  Valid empty entries keep their normal type,
# while an incomplete or contradictory files info section fails with
# Bad7zFile instead of inventing plausible members or shifting the stream
# mapping onto the next member's data.

import hashlib
import io
import os
import random

import pytest

import py7zr
from py7zr.archiveinfo import Header, SignatureHeader
from py7zr.exceptions import Bad7zFile
from py7zr.member import MemberType

MEMBERS = {
    "real0.bin": bytes(range(256)) * 4,
    "real1.bin": bytes(range(255, -1, -1)) * 5,
    "real2.bin": b"\xa5" * 1536,
}
ALL_NAMES = ["emptydir", "emptyfile"] + list(MEMBERS)


def _rewrite_header(image: bytes, mutate) -> bytes:
    """Parse the header of a plain-header archive, mutate it and re-serialize."""
    fp = io.BytesIO(image)
    sig = SignatureHeader.retrieve(fp)
    afterheader = fp.tell()
    fp.seek(sig.nextheaderofs, os.SEEK_CUR)
    header = Header.retrieve(fp, io.BytesIO(fp.read(sig.nextheadersize)), afterheader, None)
    mutate(header)
    packed = image[afterheader : afterheader + sig.nextheaderofs]
    out = io.BytesIO()
    new_sig = SignatureHeader()
    new_sig._write_skeleton(out)
    base = out.tell()
    out.write(packed)
    header_pos, header_len, header_crc = header.write(out, base, encoded=False, encrypted=False)
    new_sig.nextheaderofs = header_pos - base
    new_sig.calccrc(header_len, header_crc)
    new_sig.write(out)
    return out.getvalue()


def _build_mixed_archive(mutate=None) -> bytes:
    """Build a small archive holding an empty dir, an empty file and real members.

    py7zr stores an empty file as a 0-byte solid member, so the header is
    rewritten to the layout 7-Zip produces: both empty entries become true
    empty streams and the empty file's substream is dropped.
    """
    raw = io.BytesIO()
    with py7zr.SevenZipFile(raw, "w") as archive:
        archive.set_encoded_header_mode(False)
        archive.writestr(b"", "emptyfile")
        for name, data in MEMBERS.items():
            archive.writestr(data, name)

    def make_true_empty_streams(header) -> None:
        files_info = header.files_info
        files_info.files.insert(
            0,
            {
                "emptystream": True,
                "filename": "emptydir",
                "attributes": MemberType.DIRECTORY.attributes(),
                "lastwritetime": files_info.files[0]["lastwritetime"],
            },
        )
        files_info.files[1]["emptystream"] = True
        files_info.emptyfiles = [False, True]  # emptydir is a directory, emptyfile is a file
        subinfo = header.main_streams.substreamsinfo
        subinfo.num_unpackstreams_folders[0] -= 1
        subinfo.unpacksizes.pop(0)
        subinfo.digestsdefined.pop(0)
        subinfo.digests.pop(0)
        if mutate is not None:
            mutate(header)

    return _rewrite_header(raw.getvalue(), make_true_empty_streams)


def _drop_empty_stream_section(header) -> None:
    """Make every entry claim stream data, contradicting the streams info."""
    for file_info in header.files_info.files:
        file_info["emptystream"] = False
    header.files_info.emptyfiles = []


class _ReadTracker(io.BytesIO):
    """BytesIO that records the byte ranges served to the extractor."""

    def __init__(self, image: bytes):
        super().__init__(image)
        self.ranges: list[tuple[int, int]] = []

    def read(self, size: int = -1) -> bytes:
        pos = self.tell()
        data = super().read(size)
        if data:
            self.ranges.append((pos, pos + len(data)))
        return data

    def reset(self) -> None:
        self.ranges.clear()


@pytest.mark.unit
def test_empty_members_keep_their_type():
    with py7zr.SevenZipFile(io.BytesIO(_build_mixed_archive()), "r") as archive:
        files = list(archive.files)
        assert [f.filename for f in files] == ALL_NAMES
        assert files[0].is_directory and files[0].emptystream
        assert files[1].is_file and files[1].emptystream and not files[1].is_directory
        for f in files[2:]:
            assert f.is_file and not f.emptystream and not f.is_directory
        # list() reports the same types for the same members
        listed = archive.list()
        assert [info.filename for info in listed] == ALL_NAMES
        assert [info.is_directory for info in listed] == [True, False, False, False, False]
        assert listed[1].uncompressed == 0
        for info, data in zip(listed[2:], MEMBERS.values()):
            assert info.uncompressed == len(data)


@pytest.mark.unit
def test_list_read_and_check_agree_per_member():
    with py7zr.SevenZipFile(io.BytesIO(_build_mixed_archive()), "r") as archive:
        assert archive.getnames() == ALL_NAMES
        # per-index view and per-name view describe the same member
        for index, name in enumerate(ALL_NAMES):
            assert archive.files[index].filename == name
            assert archive.list()[index].filename == name
            assert archive.getinfo(name).filename == name
        # every member passes the CRC check
        assert archive.testzip() is None
        # reading each member by name yields its own bytes
        for name, data in MEMBERS.items():
            factory = py7zr.io.BytesIOFactory(limit=1024)
            archive.extract(targets=[name], factory=factory)
            assert factory.get(name).read() == data
        factory = py7zr.io.BytesIOFactory(limit=1024)
        archive.extract(targets=["emptyfile"], factory=factory)
        assert factory.get("emptyfile").read() == b""


@pytest.mark.unit
def test_repeated_single_member_extraction_reads_and_hashes():
    image = _build_mixed_archive()
    tracker = _ReadTracker(image)
    with py7zr.SevenZipFile(tracker, "r") as archive:
        pack_start = archive.pack_data_start
        pack_end = pack_start + archive.header.main_streams.packinfo.packpositions[-1]
        # take one member at a time, twice per member, on the same archive object
        for name in ALL_NAMES[1:] * 2:
            factory = py7zr.io.BytesIOFactory(limit=2048)
            tracker.reset()
            archive.extract(targets=[name], factory=factory)
            digest = hashlib.sha256(factory.get(name).read()).hexdigest()
            expected = hashlib.sha256(MEMBERS[name]).hexdigest() if name in MEMBERS else hashlib.sha256(b"").hexdigest()
            assert digest == expected
            if name in MEMBERS:
                # every read served during extraction stays inside the packed stream
                assert tracker.ranges, name
                for start, end in tracker.ranges:
                    assert pack_start <= start < end <= pack_end, (name, start, end)
                # a solid folder is always decoded from its first packed byte
                assert tracker.ranges[0][0] == pack_start
            else:
                # an empty entry never consumes stream data
                assert tracker.ranges == []


@pytest.mark.unit
def test_contradictory_files_info_fails_consistently():
    image = _build_mixed_archive(mutate=_drop_empty_stream_section)
    for _ in range(3):
        # listing, reading by name and checking all fail with the same scoped
        # error, and no member data is consumed before the contradiction is
        # reported: the archive is rejected while the header is parsed.
        with pytest.raises(Bad7zFile, match="more non-empty files than the streams info contains"):
            with py7zr.SevenZipFile(io.BytesIO(image), "r") as archive:
                archive.getnames()
        with pytest.raises(Bad7zFile, match="more non-empty files than the streams info contains"):
            with py7zr.SevenZipFile(io.BytesIO(image), "r") as archive:
                archive.extract(targets=["real0.bin"], factory=py7zr.io.NullIOFactory())
        with pytest.raises(Bad7zFile, match="more non-empty files than the streams info contains"):
            with py7zr.SevenZipFile(io.BytesIO(image), "r") as archive:
                archive.testzip()


@pytest.mark.unit
def test_truncated_name_section_fails_consistently():
    def truncate_name_section(header) -> None:
        # the writer emits a NAME property only for entries that still have a
        # name, so the section ends after the first of five names
        for file_info in header.files_info.files[1:]:
            del file_info["filename"]

    image = _build_mixed_archive(mutate=truncate_name_section)
    for _ in range(3):
        with pytest.raises(Bad7zFile):
            with py7zr.SevenZipFile(io.BytesIO(image), "r") as archive:
                archive.getnames()


@pytest.mark.unit
def test_single_stream_without_substreams_info_is_consistent():
    # SubStreamsInfo may be omitted when every folder holds a single stream;
    # listing, reading by name and checking must still agree.
    raw = io.BytesIO()
    with py7zr.SevenZipFile(raw, "w") as archive:
        archive.set_encoded_header_mode(False)
        archive.writestr(MEMBERS["real0.bin"], "real0.bin")

    def drop_substreams_info(header) -> None:
        header.main_streams.substreamsinfo = None

    image = _rewrite_header(raw.getvalue(), drop_substreams_info)
    with py7zr.SevenZipFile(io.BytesIO(image), "r") as archive:
        assert archive.getnames() == ["real0.bin"]
        assert archive.files[0].is_file and not archive.files[0].emptystream
        assert archive.testzip() is None
        factory = py7zr.io.BytesIOFactory(limit=1024)
        archive.extract(targets=["real0.bin"], factory=factory)
        assert factory.get("real0.bin").read() == MEMBERS["real0.bin"]


@pytest.mark.misc
def test_sparse_selection_memory_stays_below_10_mib(tmp_path):
    """Extracting 100 spread-out members must not buffer the whole folder."""
    import gc
    import threading
    import time

    import psutil

    rnd = random.Random(20261208)
    path = tmp_path.joinpath("many.7z")
    with py7zr.SevenZipFile(path, "w") as archive:
        for i in range(400):
            archive.writestr(rnd.randbytes(32 * 1024), f"member{i:04d}.bin")
    assert path.stat().st_size > 10 * 1024 * 1024  # the packed folder alone exceeds the budget
    targets = [f"member{i:04d}.bin" for i in range(0, 400, 4)]
    assert len(targets) == 100

    process = psutil.Process(os.getpid())
    gc.collect()
    base = process.memory_info().rss
    peak = base
    watching = True

    def watch() -> None:
        nonlocal peak
        while watching:
            peak = max(peak, process.memory_info().rss)
            time.sleep(0.001)

    watcher = threading.Thread(target=watch, daemon=True)
    watcher.start()
    try:
        with py7zr.SevenZipFile(str(path), "r") as archive:
            archive.extract(targets=targets, factory=py7zr.io.NullIOFactory())
    finally:
        watching = False
        watcher.join()
    assert peak - base < 10 * 1024 * 1024
