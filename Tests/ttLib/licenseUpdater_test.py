import hashlib
import io
import os
import struct

import pytest

from fontTools.ttLib import TTFont, TTLibError, newTable
from fontTools.ttLib import sfnt
from fontTools.ttLib.licenseUpdater import (
    LICENSE_DESCRIPTION_NAME_ID,
    LICENSE_INFO_URL_NAME_ID,
    updateLicense,
    updateLicenseInFont,
    updateLicenseRecords,
)
from fontTools.ttLib.sfnt import SFNTReader, calcChecksum

DATA_DIR = os.path.join(os.path.abspath(os.path.dirname(__file__)), "data")
TTX = os.path.join(DATA_DIR, "TestTTF-Regular.ttx")

NEW_DESCRIPTION = "Brand new license description"
NEW_URL = "https://example.org/license"


@pytest.fixture
def font_path(tmp_path):
    font = TTFont()
    font.importXML(TTX)
    path = tmp_path / "font.ttf"
    font.save(path)
    return path


def _digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _raw_table(path, tag):
    font = TTFont(path, lazy=True)
    return font.getTableData(tag)


def test_only_license_records_change(font_path, tmp_path):
    out = tmp_path / "out.ttf"
    updateLicense(
        font_path,
        out,
        licenseDescription=NEW_DESCRIPTION,
        licenseInfoURL=NEW_URL,
        recalcTimestamp=False,
    )
    result = TTFont(out)
    assert result["name"].getDebugName(13) == NEW_DESCRIPTION
    assert result["name"].getDebugName(14) == NEW_URL

    original = TTFont(font_path)
    # Every table other than name and head is byte-for-byte identical.
    for tag in original.keys():
        if tag in ("GlyphOrder", "name", "head"):
            continue
        assert original.getTableData(tag) == result.getTableData(tag), tag
    # Non-license name records survive untouched.
    before = {
        (r.nameID, r.platformID, r.platEncID, r.langID): r.toUnicode()
        for r in original["name"].names
        if r.nameID not in (13, 14)
    }
    after = {
        (r.nameID, r.platformID, r.platEncID, r.langID): r.toUnicode()
        for r in result["name"].names
        if r.nameID not in (13, 14)
    }
    assert before == after


def test_unopened_tables_are_streamed_verbatim(font_path, tmp_path):
    # The reader directory entries for untouched tables keep length+checksum.
    out = tmp_path / "out.ttf"
    updateLicense(font_path, out, licenseDescription=NEW_DESCRIPTION)
    before = SFNTReader(open(font_path, "rb"))
    after = SFNTReader(open(out, "rb"))
    assert list(before.keys()) == list(after.keys())
    for tag in before.keys():
        if tag in ("name", "head"):
            continue
        assert before.tables[tag].length == after.tables[tag].length
        assert before.tables[tag].checkSum == after.tables[tag].checkSum


def test_path_and_file_object_entries_are_identical(font_path, tmp_path):
    path_out = tmp_path / "path.ttf"
    obj_out = tmp_path / "obj.ttf"
    updateLicense(
        font_path,
        path_out,
        licenseDescription=NEW_DESCRIPTION,
        licenseInfoURL=NEW_URL,
        recalcTimestamp=False,
    )
    with open(font_path, "rb") as src, open(obj_out, "wb") as dst:
        updateLicense(
            src,
            dst,
            licenseDescription=NEW_DESCRIPTION,
            licenseInfoURL=NEW_URL,
            recalcTimestamp=False,
        )
    assert _digest(path_out) == _digest(obj_out)


def test_browsing_other_tables_does_not_change_output(font_path, tmp_path):
    plain = tmp_path / "plain.ttf"
    browsed = tmp_path / "browsed.ttf"
    updateLicense(
        font_path,
        plain,
        licenseDescription=NEW_DESCRIPTION,
        recalcTimestamp=False,
    )

    font = TTFont(font_path, lazy=True)
    # Decompile a handful of tables without editing them.
    for tag in ("maxp", "cmap", "hhea", "OS/2", "post"):
        _ = font[tag]
    loaded = set(font.tables)
    updateLicenseInFont(
        font,
        browsed,
        licenseDescription=NEW_DESCRIPTION,
        recalcTimestamp=False,
    )
    # The caller's loaded tables are not discarded as a side effect.
    assert loaded.issubset(set(font.tables))
    assert _digest(plain) == _digest(browsed)


def test_healthy_font_summary_preserved(font_path, tmp_path):
    out = tmp_path / "out.ttf"
    updateLicense(font_path, out, licenseDescription=NEW_DESCRIPTION)
    before = SFNTReader(open(font_path, "rb"))
    after = SFNTReader(open(out, "rb"))
    assert list(before.keys()) == list(after.keys())
    assert before.numTables == after.numTables
    assert before.sfntVersion == after.sfntVersion


def test_output_checksums_are_valid(font_path, tmp_path):
    out = tmp_path / "out.ttf"
    updateLicense(
        font_path,
        out,
        licenseDescription=NEW_DESCRIPTION,
        recalcTimestamp=False,
    )
    with open(out, "rb") as f:
        reader = SFNTReader(f, checkChecksums=2)
        total = 0
        for tag in reader.keys():
            data = reader[tag]  # asserts each per-table checksum
            if tag == "head":
                total += calcChecksum(data[:8] + b"\0\0\0\0" + data[12:])
            else:
                total += calcChecksum(data)
        f.seek(0)
        total += calcChecksum(f.read(12 + 16 * reader.numTables))
        adjustment = struct.unpack(">L", reader["head"][8:12])[0]
    assert (total + adjustment) & 0xFFFFFFFF == 0xB1B0AFBA


def test_truncated_source_raises_naming_damaged_table(font_path, tmp_path):
    data = font_path.read_bytes()[:-4]
    truncated = tmp_path / "trunc.ttf"
    truncated.write_bytes(data)
    damaged = list(SFNTReader(open(truncated, "rb")).keys())[-1]
    dest = tmp_path / "must-not-exist.ttf"
    with pytest.raises(TTLibError) as excinfo:
        updateLicense(truncated, dest, licenseDescription=NEW_DESCRIPTION)
    assert damaged in str(excinfo.value)
    assert "unexpected end" in str(excinfo.value)
    # No partial output and no leftover temporary file.
    assert not dest.exists()
    assert not list(tmp_path.glob("*.tmp"))


def test_truncated_file_object_entry_raises(font_path, tmp_path):
    truncated = tmp_path / "trunc.ttf"
    truncated.write_bytes(font_path.read_bytes()[:-4])
    damaged = list(SFNTReader(open(truncated, "rb")).keys())[-1]
    with open(truncated, "rb") as src, io.BytesIO() as dst:
        with pytest.raises(TTLibError, match=damaged):
            updateLicense(src, dst, licenseDescription=NEW_DESCRIPTION)


def test_no_license_records_gets_created(font_path, tmp_path):
    font = TTFont(font_path)
    font["name"].removeNames(13)
    font["name"].removeNames(14)
    src = tmp_path / "nolic.ttf"
    font.save(src)
    out = tmp_path / "nolic-out.ttf"
    updateLicense(src, out, licenseDescription=NEW_DESCRIPTION)
    result = TTFont(out)
    assert result["name"].getDebugName(13) == NEW_DESCRIPTION
    triples = {
        (r.platformID, r.platEncID, r.langID)
        for r in result["name"].names
        if r.nameID == 13
    }
    assert (3, 1, 0x409) in triples
    assert (1, 0, 0) in triples


def test_none_arguments_leave_records_untouched(font_path, tmp_path):
    out = tmp_path / "noop.ttf"
    updateLicense(font_path, out, recalcTimestamp=False)
    assert _digest(font_path) == _digest(out)


def test_partial_update_only_touches_requested_id(font_path, tmp_path):
    original = TTFont(font_path)
    original_url = original["name"].getDebugName(14)
    out = tmp_path / "partial.ttf"
    updateLicense(font_path, out, licenseDescription=NEW_DESCRIPTION)
    result = TTFont(out)
    assert result["name"].getDebugName(13) == NEW_DESCRIPTION
    assert result["name"].getDebugName(14) == original_url


def test_update_license_records_preserves_platform_triples():
    font = TTFont()
    font.importXML(TTX)
    name = font["name"]
    # Seed license description records on a custom, non-default triple set.
    name.setName("old", 13, 3, 1, 0x407)
    name.setName("old", 13, 0, 4, 0)
    triples = {
        (r.platformID, r.platEncID, r.langID)
        for r in name.names
        if r.nameID == 13
    }
    updateLicenseRecords(name, licenseDescription="X")
    after = {
        (r.platformID, r.platEncID, r.langID)
        for r in name.names
        if r.nameID == 13
    }
    assert triples == after
    assert all(r.toUnicode() == "X" for r in name.names if r.nameID == 13)


def test_requires_backing_reader(tmp_path):
    font = TTFont()  # built from scratch, no reader
    with pytest.raises(TTLibError, match="reader"):
        updateLicenseInFont(font, tmp_path / "x.ttf", licenseDescription="X")


def test_requires_name_table(font_path, tmp_path):
    font = TTFont(font_path, lazy=True)
    del font["name"]
    with pytest.raises(TTLibError, match="'name'"):
        updateLicenseInFont(font, tmp_path / "x.ttf", licenseDescription="X")


def test_cannot_overwrite_lazy_source(font_path):
    font = TTFont(font_path, lazy=True)
    with pytest.raises(TTLibError, match="overwrite"):
        updateLicenseInFont(font, font_path, licenseDescription="X")


def test_otf_cff_table_untouched(tmp_path):
    otf_src = os.path.join(DATA_DIR, "TestOTF-Regular.otx")
    font = TTFont()
    font.importXML(otf_src)
    src = tmp_path / "font.otf"
    font.save(src)
    out = tmp_path / "out.otf"
    updateLicense(src, out, licenseDescription=NEW_DESCRIPTION, recalcTimestamp=False)
    assert _raw_table(src, "CFF ") == _raw_table(out, "CFF ")
    assert TTFont(out)["name"].getDebugName(13) == NEW_DESCRIPTION


def test_woff1_entries_identical_and_untouched(font_path, tmp_path):
    font = TTFont(font_path)
    font.flavor = "woff"
    src = tmp_path / "font.woff"
    font.save(src)
    path_out, obj_out = tmp_path / "a.woff", tmp_path / "b.woff"
    updateLicense(src, path_out, licenseDescription=NEW_DESCRIPTION, recalcTimestamp=False)
    with open(src, "rb") as fi, open(obj_out, "wb") as fo:
        updateLicense(
            fi, fo, licenseDescription=NEW_DESCRIPTION, recalcTimestamp=False
        )
    assert _digest(path_out) == _digest(obj_out)
    assert TTFont(path_out).flavor == "woff"
    assert TTFont(path_out)["name"].getDebugName(13) == NEW_DESCRIPTION


def test_woff2_is_rejected_clearly(font_path, tmp_path):
    brotli = pytest.importorskip("brotli")  # noqa: F841
    font = TTFont(font_path)
    font.flavor = "woff2"
    src = tmp_path / "font.woff2"
    font.save(src)
    with pytest.raises(TTLibError, match="WOFF2"):
        updateLicense(src, tmp_path / "out.woff2", licenseDescription=NEW_DESCRIPTION)


def test_streaming_memory_bounded(tmp_path):
    # A 64 MiB raw table dominates the font; the streaming rewrite must not pull
    # it into memory. Allowed extra Python allocation stays well below the size
    # of the big table (and below the 20 MiB RSS budget once import overhead is
    # excluded).
    font = TTFont()
    font.importXML(TTX)
    big = newTable("zzzz")
    big.data = b"Z" * (64 * 1024 * 1024)
    font["zzzz"] = big
    src = tmp_path / "big.ttf"
    font.save(src)

    tracemalloc = pytest.importorskip("tracemalloc")
    tracemalloc.start()
    try:
        updateLicense(
            src, tmp_path / "big-out.ttf", licenseDescription=NEW_DESCRIPTION
        )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 20 * 1024 * 1024


def test_write_table_data_matches_setitem():
    import random

    random.seed(7)
    head = struct.pack(">II", 0x12345678, 0xDEADBEEF) + b"h" * 46
    cases = [
        [("aaaa", b"x"), ("bbbb", b"y" * 3), ("cccc", b"z" * 5)],
        [("head", head)],
        [("head", b"\x01" * 54), ("aaaa", b"A" * 5000), ("bbbb", b"B" * 7)],
        [("empt", b"")],
    ]
    for tables in cases:
        expected = io.BytesIO()
        w = sfnt.SFNTWriter(expected, len(tables))
        for tag, data in tables:
            w[tag] = data
        w.close()

        actual = io.BytesIO()
        w = sfnt.SFNTWriter(actual, len(tables))
        for tag, data in tables:
            chunks, i = [], 0
            while i < len(data):
                step = random.randint(1, 7)
                chunks.append(data[i : i + step])
                i += step
            w.writeTableData(tag, chunks, len(data))
        w.close()
        assert actual.getvalue() == expected.getvalue()


def test_write_table_data_detects_wrong_length():
    bio = io.BytesIO()
    w = sfnt.SFNTWriter(bio, 1)
    with pytest.raises(TTLibError, match="declared 5 bytes but streamed 3"):
        w.writeTableData("aaaa", [b"abc"], 5)
