"""Tests for the distinct failure statuses of encrypted archives.

A healthy archive with valid credentials extracts every member.  A header
that is provably damaged raises ``Bad7zFile``, a body that ends before the
declared packed data raises ``TruncatedArchiveError``, and every other
credential/encrypted-data anomaly that cannot be told apart from a wrong
password raises the single stable ``DecryptionError``.  Failures never
leave a usable half-written file behind.
"""

import io
import os
import pathlib
import struct
import zlib

import pytest

import py7zr
import py7zr.archiveinfo
import py7zr.cli
import py7zr.compressor
import py7zr.properties
from py7zr import Bad7zFile, DecryptionError, SevenZipFile, TruncatedArchiveError

testdata_path = pathlib.Path(os.path.dirname(__file__)).joinpath("data")

PASSWORD = "secret"
MEMBERS = {f"file{i}.txt": (f"content-{i}-" + "x" * 500).encode() for i in range(5)}


def _build_encrypted_archive() -> bytes:
    buf = io.BytesIO()
    with SevenZipFile(buf, "w", password=PASSWORD) as archive:
        for name, data in MEMBERS.items():
            archive.writestr(data, name)
    return buf.getvalue()


def _craft_body_truncated(raw: bytes) -> bytes:
    """Remove the tail of the packed file data while keeping the directory.

    The encoded header stream and the next header are shifted down and the
    encoded header pack position is adjusted, so the directory stays
    readable but the declared packed data is no longer fully present.
    """
    nextheaderofs = struct.unpack("<Q", raw[12:20])[0]
    nextheadersize = struct.unpack("<Q", raw[20:28])[0]
    header = raw[32 + nextheaderofs : 32 + nextheaderofs + nextheadersize]
    # py7zr writes: kEncodedHeader, kPackInfo, then packpos as a varint.
    assert header[0] == 0x17 and header[1] == 0x06
    packpos = header[2]
    assert 0 < packpos < 0x80
    removed = packpos // 2
    new_packpos = packpos - removed
    new_header = bytes([header[0], header[1], new_packpos]) + header[3:]
    cut_at = 32 + packpos - removed
    truncated = raw[:cut_at] + raw[cut_at + removed :]
    new_nextheaderofs = nextheaderofs - removed
    start_header = struct.pack("<QQI", new_nextheaderofs, nextheadersize, zlib.crc32(new_header))
    return (
        truncated[:8]
        + struct.pack("<I", zlib.crc32(start_header))
        + start_header
        + truncated[32 : 32 + new_nextheaderofs]
        + new_header
    )


@pytest.mark.files
def test_healthy_encrypted_archive_extracts_all_members(tmp_path):
    archive_path = tmp_path / "healthy.7z"
    archive_path.write_bytes(_build_encrypted_archive())
    out = tmp_path / "out"
    with SevenZipFile(archive_path, "r", password=PASSWORD) as archive:
        assert sorted(archive.getnames()) == sorted(MEMBERS)
        archive.extractall(path=out)
    for name, data in MEMBERS.items():
        assert (out / name).read_bytes() == data


@pytest.mark.files
def test_wrong_password_raises_unified_status_and_leaves_no_partial_file(tmp_path):
    archive_path = tmp_path / "healthy.7z"
    archive_path.write_bytes(_build_encrypted_archive())
    out = tmp_path / "out"
    out.mkdir()
    with SevenZipFile(archive_path, "r", password="not-the-password") as archive:
        with pytest.raises(DecryptionError):
            archive.extractall(path=out)
    leftover = [p for p in out.rglob("*") if p.is_file()]
    assert leftover == []


@pytest.mark.files
def test_damaged_header_has_its_own_status(tmp_path):
    raw = bytearray(_build_encrypted_archive())
    nextheaderofs = struct.unpack("<Q", raw[12:20])[0]
    nextheadersize = struct.unpack("<Q", raw[20:28])[0]
    # Corrupt the header content so its CRC no longer matches.
    for i in range(32 + nextheaderofs, 32 + nextheaderofs + nextheadersize):
        raw[i] ^= 0xFF
    archive_path = tmp_path / "badheader.7z"
    archive_path.write_bytes(bytes(raw))
    with pytest.raises(Bad7zFile) as excinfo:
        SevenZipFile(archive_path, "r", password=PASSWORD)
    assert type(excinfo.value) is Bad7zFile


@pytest.mark.files
def test_truncated_body_has_its_own_status(tmp_path):
    raw = _build_encrypted_archive()
    archive_path = tmp_path / "truncated.7z"
    archive_path.write_bytes(_craft_body_truncated(raw))
    with pytest.raises(TruncatedArchiveError):
        with SevenZipFile(archive_path, "r", password=PASSWORD) as archive:
            archive.extractall(path=tmp_path / "out")


@pytest.mark.files
def test_truncated_body_is_distinguished_from_decryption_failure(tmp_path):
    raw = _build_encrypted_archive()
    archive_path = tmp_path / "truncated.7z"
    archive_path.write_bytes(_craft_body_truncated(raw))
    try:
        with SevenZipFile(archive_path, "r", password=PASSWORD) as archive:
            archive.extractall(path=tmp_path / "out")
    except Exception as e:  # noqa: BLE001 - inspect the exact status
        assert isinstance(e, TruncatedArchiveError)
        assert not isinstance(e, DecryptionError)
        assert type(e) is not Bad7zFile
    else:
        pytest.fail("truncated archive extracted without error")


@pytest.mark.unit
def test_physical_eof_mid_packed_stream_raises_truncated():
    # A source that ends while the header declares more packed data is a
    # truncated body, regardless of compression or encryption.
    coders = [
        {"method": py7zr.properties.CompressionMethod.LZMA2, "properties": b"\x10", "numinstreams": 1, "numoutstreams": 1}
    ]
    decompressor = py7zr.compressor.SevenZipDecompressor(coders, packsize=100, unpacksizes=[100], crc=None)
    with pytest.raises(TruncatedArchiveError):
        decompressor.decompress(io.BytesIO(b""), max_length=10)


@pytest.mark.files
def test_header_encrypted_archive_wrong_password_raises_unified_status():
    with pytest.raises(DecryptionError):
        with SevenZipFile(testdata_path.joinpath("encrypted_3.7z").open(mode="rb"), password="wrong") as archive:
            archive.extractall()


@pytest.mark.cli
def test_cli_extract_truncated_archive_reports_truncation(tmp_path, capsys, monkeypatch):
    import getpass

    monkeypatch.setattr(getpass, "getpass", lambda: PASSWORD)
    archive_path = tmp_path / "truncated.7z"
    archive_path.write_bytes(_craft_body_truncated(_build_encrypted_archive()))
    cli = py7zr.cli.Cli()
    result = cli.run(["x", "--password", str(archive_path), str(tmp_path / "out")])
    assert result == 1
    assert capsys.readouterr().out == "The archive is truncated and its data is incomplete. ABORT.\n"


@pytest.mark.cli
def test_cli_extract_wrong_password_reports_unified_status(tmp_path, capsys, monkeypatch):
    import getpass

    monkeypatch.setattr(getpass, "getpass", lambda: "not-the-password")
    archive_path = tmp_path / "healthy.7z"
    archive_path.write_bytes(_build_encrypted_archive())
    cli = py7zr.cli.Cli()
    result = cli.run(["x", "--password", str(archive_path), str(tmp_path / "out")])
    assert result == 1
    assert capsys.readouterr().out == "The archive is corrupted, or password is wrong. ABORT.\n"
