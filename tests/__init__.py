import asyncio
import binascii
import functools
import hashlib
import os
import pathlib
import shutil
import subprocess
from datetime import datetime, timezone

import pytest

import py7zr

try:
    import libarchive.public as LAPublic
except ImportError:
    LAPublic = None

testdata_path = os.path.join(os.path.dirname(__file__), "data")
os.umask(0o022)


def check_output(expected, tmpdir):
    for exp in expected:
        if isinstance(tmpdir, str):
            target = pathlib.Path(tmpdir).joinpath(exp["filename"])
        else:
            target = tmpdir.joinpath(exp["filename"])
        if os.name == "posix":
            if exp.get("mode", None):
                assert target.stat().st_mode == exp["mode"], "%s, actual: %d, expected: %d" % (
                    exp["filename"],
                    target.stat().st_mode,
                    exp["mode"],
                )
        if exp.get("mtime", None):
            assert target.stat().st_mtime == exp["mtime"], "%s, actual: %d, expected: %d" % (
                exp["filename"],
                target.stat().st_mtime,
                exp["mtime"],
            )
        m = hashlib.sha256()
        m.update(target.open("rb").read())
        assert m.digest() == binascii.unhexlify(exp["digest"]), "Fails digest for %s" % exp["filename"]


def decode_all(archive, expected, tmpdir):
    for i, file_info in enumerate(archive.files):
        assert file_info.lastwritetime is not None
        assert file_info.filename is not None
    archive.extractall(path=tmpdir)
    archive.close()
    check_output(expected, tmpdir)


async def aio7zr(archive, path):
    loop = asyncio.get_event_loop()
    sevenzip = py7zr.SevenZipFile(archive)
    partial_py7zr = functools.partial(sevenzip.extractall, path=path)
    loop.run_in_executor(None, partial_py7zr)
    loop.run_in_executor(None, sevenzip.close)


def ltime(dt_utc):
    return dt_utc.replace(tzinfo=timezone.utc).astimezone(tz=None).strftime("%Y-%m-%d %H:%M:%S")


def ltime2(y, m, d, h, min, s):
    return ltime(datetime(y, m, d, h, min, s))


def p7zip_test(archive):
    if shutil.which("7z"):
        result = subprocess.run(["7z", "t", archive.as_posix()], stdout=subprocess.PIPE)
        if result.returncode != 0:
            print(result.stdout)
            pytest.fail("7z command report error")


def libarchive_extract(archive, tmpdir):
    if LAPublic:
        if not tmpdir.exists():
            tmpdir.mkdir(parents=True)
        with LAPublic.file_reader(str(archive)) as e:
            for entry in e:
                if entry.filetype.IFDIR:
                    tmpdir.joinpath(entry.pathname).mkdir(parents=True)
                elif entry.filetype.IFLNK:
                    tmpdir.joinpath(entry.pathname).link_to(entry.symlink_targetpath)
                else:
                    with tmpdir.joinpath(entry.pathname).open(mode="wb") as f:
                        for block in entry.get_blocks():
                            f.write(block)


def synthetic_main_header(dummy_size: int) -> bytes:
    """Build a minimal valid main header: one empty-stream file plus a DUMMY
    property of ``dummy_size`` bytes.

    The result is cheap to parse (a single file, no streams) while still
    occupying ``dummy_size`` bytes once decoded, which makes it useful for
    exercising large encoded headers without large parse structures.
    """
    import io as _io

    import py7zr.archiveinfo

    buf = _io.BytesIO()
    buf.write(b"\x01")  # PROPERTY.HEADER
    buf.write(b"\x05")  # PROPERTY.FILES_INFO
    buf.write(b"\x01")  # numfiles = 1
    buf.write(b"\x0e")  # PROPERTY.EMPTY_STREAM
    buf.write(b"\x01\x80")  # property size 1, bitset: file 0 has an empty stream
    buf.write(b"\x19")  # PROPERTY.DUMMY
    py7zr.archiveinfo.write_uint64(buf, dummy_size)
    buf.write(b"\x00" * dummy_size)
    buf.write(b"\x00")  # PROPERTY.END of files_info
    buf.write(b"\x00")  # PROPERTY.END of header
    return buf.getvalue()


def compress_header(inner_header: bytes) -> bytes:
    """Compress a main header the way the encoded-header writer does."""
    import lzma

    return lzma.compress(inner_header, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "preset": 6}])


def build_encoded_header_archive(packed: bytes, folders, packpos: int = 0) -> bytes:
    """Build a 7z file whose header is stored as an encoded header.

    :param packed: bytes of the packed streams region (everything between the
        signature header and the next header)
    :param folders: list of ``(packsize, unpacksize)`` pairs, one per folder of
        the encoded header; ``(0, 0)`` describes an adjacent empty segment
    :param packpos: offset of the first packed stream within ``packed``
    """
    import io as _io

    import py7zr.archiveinfo
    from py7zr.helpers import calculate_crc32
    from py7zr.properties import DEFAULT_FILTERS

    streams = py7zr.archiveinfo.HeaderStreamsInfo()
    streams.packinfo.packpos = packpos
    streams.packinfo.numstreams = len(folders)
    streams.packinfo.packsizes = [packsize for packsize, _ in folders]
    streams.packinfo.enable_digests = False
    streams.packinfo.crcs = [0] * len(folders)
    streams.unpackinfo.numfolders = len(folders)
    for _, unpacksize in folders:
        folder = py7zr.archiveinfo.Folder()
        folder.prepare_coderinfo(DEFAULT_FILTERS.ENCODED_HEADER_FILTER)
        folder.unpacksizes = [unpacksize]
        streams.unpackinfo.folders.append(folder)
    buf = _io.BytesIO()
    streams.write(buf)
    nextheader = buf.getvalue()
    sig = py7zr.archiveinfo.SignatureHeader()
    sig.nextheaderofs = len(packed)
    sig.calccrc(len(nextheader), calculate_crc32(nextheader))
    out = _io.BytesIO()
    sig.write(out)
    out.seek(32)
    out.write(packed)
    out.write(nextheader)
    return out.getvalue()
