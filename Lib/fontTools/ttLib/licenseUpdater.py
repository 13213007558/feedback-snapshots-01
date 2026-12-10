"""Streaming, memory-bounded updater for the ``name`` table license strings.

The :class:`~fontTools.ttLib.ttFont.TTFont` object model decompiles every table
it touches and serialises a whole font through in-memory buffers on save. That
is convenient for structural edits but wasteful when a font is opened only to
replace a handful of license strings (name IDs 13 "License Description" and 14
"License Info URL"): the large outline and bitmap tables are copied byte for
byte, so materialising them more than once buys nothing.

This module implements a streaming rewrite instead. Tables that are not edited
are streamed straight from the input file to the output file without being
decompiled or buffered in full, which keeps the extra resident memory small
even for multi-hundred-MiB fonts. Only the ``name`` table (and, when present,
the ``head`` table whose checksum adjustment must be recomputed) is loaded.

Two entry points are offered:

- :func:`updateLicense` works on file paths and drives the streaming rewrite
  directly;
- :func:`updateLicenseInFont` takes an already opened
  :class:`~fontTools.ttLib.ttFont.TTFont` (typically opened lazily) and saves it
  through the same streaming path.

Both produce byte-identical output for the same input, regardless of whether
other tables were merely browsed in between.
"""

from __future__ import annotations

import logging
import os
import tempfile
from typing import TYPE_CHECKING, BinaryIO

from fontTools.ttLib import TTLibError
from fontTools.ttLib.sfnt import SFNTReader, SFNTWriter, Tag

if TYPE_CHECKING:
    from fontTools.ttLib.ttFont import TTFont

log = logging.getLogger(__name__)

#: Name ID 13, "License Description".
LICENSE_DESCRIPTION_NAME_ID = 13
#: Name ID 14, "License Info URL".
LICENSE_INFO_URL_NAME_ID = 14

# Stream table data in 1 MiB chunks so a single read/write never materialises
# the whole table.
_COPY_CHUNK_SIZE = 1024 * 1024


def _silentRemove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def updateLicenseRecords(
    nameTable,
    licenseDescription: str | None = None,
    licenseInfoURL: str | None = None,
) -> None:
    """Replace the license strings of a decompiled ``name`` table in place.

    Every existing name record whose name ID is 13 (license description) or 14
    (license info URL) is overwritten with the corresponding new value, keeping
    each record's platform ID, platform encoding ID and language ID. A value of
    ``None`` leaves that group of records untouched. When the font has no record
    at all for a requested name ID, conventional Windows (3, 1, 0x409) and
    Macintosh (1, 0, 0) English records are added.

    The function only ever touches license records; all other name records, and
    the platform triples of existing license records, are left exactly as they
    were.
    """
    wanted = {}
    if licenseDescription is not None:
        wanted[LICENSE_DESCRIPTION_NAME_ID] = licenseDescription
    if licenseInfoURL is not None:
        wanted[LICENSE_INFO_URL_NAME_ID] = licenseInfoURL
    if not wanted:
        return

    present: dict[int, bool] = {nameID: False for nameID in wanted}
    for record in nameTable.names:
        nameID = record.nameID
        if nameID in wanted:
            record.string = wanted[nameID]
            present[nameID] = True

    for nameID, value in wanted.items():
        if not present[nameID]:
            # No license record of this kind yet: create the conventional
            # Windows and Macintosh English records.
            for platformID, platEncID, langID in ((3, 1, 0x409), (1, 0, 0)):
                nameTable.setName(value, nameID, platformID, platEncID, langID)


def _iterTableChunks(reader: SFNTReader, tag: Tag, length: int):
    """Yield the raw bytes of table ``tag`` in bounded chunks.

    Raises :class:`~fontTools.ttLib.TTLibError` naming the table if the input
    stream ends before ``length`` bytes were read, so truncated source files
    fail with an error that points at the damaged original table.
    """
    entry = reader.tables[tag]
    infile = reader.file
    infile.seek(entry.offset)
    remaining = length
    while remaining:
        chunk = infile.read(min(remaining, _COPY_CHUNK_SIZE))
        if not chunk:
            raise TTLibError(
                "unexpected end of '%s' table data: expected %d bytes but got "
                "%d at offset %d"
                % (tag, length, length - remaining, entry.offset)
            )
        remaining -= len(chunk)
        yield chunk


def _streamCopy(reader: SFNTReader, writer: SFNTWriter, tag: Tag) -> None:
    """Copy one untouched table from the input stream to the output stream.

    The data is read and written in bounded chunks and the checksum is
    recomputed incrementally, matching the original entry. The whole table is
    never resident in memory at once.
    """
    entry = reader.tables[tag]
    writer.writeTableData(
        tag, _iterTableChunks(reader, tag, entry.length), entry.length
    )


def _streamSave(
    reader: SFNTReader,
    outfile: BinaryIO,
    font: TTFont,
) -> None:
    """Write ``font`` to ``outfile``, streaming untouched tables from ``reader``.

    Only the edited ``name`` table and the ``head`` table (whose checksum
    adjustment must be recomputed) are compiled. Every other table, including
    ones that were merely browsed and so got decompiled, is streamed byte for
    byte from the input reader, so its binary representation, length and
    checksum are preserved and the output does not depend on which tables
    happened to be inspected. The caller's in-memory table cache is left
    untouched.
    """
    tags = font.keys()
    tags.pop(0)  # skip the GlyphOrder pseudo-table

    # head is small, fixed size and carries the master checksum adjustment,
    # which depends on every table in the output; loading it here also restamps
    # its modified timestamp when recalcTimestamp is set.
    if "head" in font:
        font["head"]

    compiledTags = {"name"}
    if "head" in font:
        compiledTags.add("head")

    writer = SFNTWriter(
        outfile, len(tags), font.sfntVersion, font.flavor, font.flavorData
    )

    for tag in tags:
        if Tag(tag) in compiledTags and font.isLoaded(tag):
            log.debug("Compiling '%s' table", tag)
            writer[tag] = font.getTableData(tag)
        elif tag not in reader:
            # A table present only in memory (no backing source data) must be
            # compiled rather than streamed from the reader.
            log.debug("Compiling in-memory-only '%s' table", tag)
            writer[tag] = font.getTableData(tag)
        else:
            log.debug("Streaming '%s' table unchanged", tag)
            _streamCopy(reader, writer, Tag(tag))

    writer.close()


def updateLicenseInFont(
    font: TTFont,
    file: str | os.PathLike[str] | BinaryIO,
    licenseDescription: str | None = None,
    licenseInfoURL: str | None = None,
    *,
    recalcTimestamp: bool | None = None,
) -> None:
    """Save ``font`` after editing its license strings, streaming other tables.

    ``font`` must have been opened from a seekable file (i.e. it still holds an
    :class:`~fontTools.ttLib.sfnt.SFNTReader`), which is the case for a font
    opened with ``lazy=True`` or ``lazy=None``. The license records of its
    ``name`` table are updated via :func:`updateLicenseRecords` and the font is
    then written to ``file`` through the streaming path. Tables that were only
    browsed (decompiled but not modified) are streamed back unchanged, so the
    output does not depend on which tables were inspected.

    ``recalcTimestamp`` restamps the ``head.modified`` field on save. When
    ``None`` (the default) the font's own ``recalcTimestamp`` attribute is used.

    Raises :class:`~fontTools.ttLib.TTLibError` when the font has no backing
    reader (a font built from scratch cannot be streamed) or when a table that
    must be copied cannot be read in full, for example because the source file
    is truncated.
    """
    if font.reader is None:
        raise TTLibError(
            "cannot stream-save a font without a reader; open the font from a "
            "seekable file instead of constructing it from scratch"
        )
    if font.flavor == "woff2":
        # WOFF2 stores transformed (glyf/loca reconstruction, brotli-compressed)
        # table data whose directory offsets do not address raw sfnt tables, so
        # the bytes cannot be streamed verbatim. WOFF 1.0 keeps the original
        # table bytes and is supported.
        raise TTLibError(
            "streaming license update does not support WOFF2 fonts; decode the "
            "font to an uncompressed sfnt or WOFF first"
        )
    if "name" not in font:
        raise TTLibError("font has no 'name' table to update")

    if recalcTimestamp is not None:
        font.recalcTimestamp = recalcTimestamp

    updateLicenseRecords(
        font["name"],
        licenseDescription=licenseDescription,
        licenseInfoURL=licenseInfoURL,
    )

    if not hasattr(file, "write"):
        targetPath = os.fspath(file)
        if font.lazy and getattr(font.reader.file, "name", None) == targetPath:
            raise TTLibError(
                "Can't overwrite TTFont when 'lazy' attribute is True"
            )
        # Write to a sibling temporary file and atomically move it into place,
        # so a failure midway through the stream never leaves a truncated font
        # at the destination path.
        directory = os.path.dirname(os.path.abspath(targetPath))
        tmpFile = tempfile.NamedTemporaryFile(
            mode="wb", dir=directory, suffix=".tmp", delete=False
        )
        tmpPath = tmpFile.name
        try:
            _streamSave(font.reader, tmpFile, font)
        except BaseException:
            tmpFile.close()
            _silentRemove(tmpPath)
            raise
        tmpFile.close()
        os.replace(tmpPath, targetPath)
    else:
        _streamSave(font.reader, file, font)


def updateLicense(
    infile: str | os.PathLike[str] | BinaryIO,
    outfile: str | os.PathLike[str] | BinaryIO,
    licenseDescription: str | None = None,
    licenseInfoURL: str | None = None,
    *,
    recalcTimestamp: bool = True,
) -> None:
    """Rewrite a font file, replacing only its license strings.

    The font is opened lazily so only the ``name`` table (and, when present,
    ``head``) is decompiled; every other table is streamed to the output
    unchanged. ``infile`` may be a path or a seekable binary stream; ``outfile``
    may be a path or a writable binary stream. The two output entry points are
    equivalent: writing to a path and writing to an open file object produce the
    same bytes.

    A truncated or otherwise unreadable source table raises
    :class:`~fontTools.ttLib.TTLibError` naming the offending table tag, and no
    partially written output is left behind when ``outfile`` is a path.
    """
    from fontTools.ttLib.ttFont import TTFont

    closeInput = not hasattr(infile, "read")
    font = TTFont(infile, lazy=True, recalcTimestamp=recalcTimestamp)
    try:
        updateLicenseInFont(
            font,
            outfile,
            licenseDescription=licenseDescription,
            licenseInfoURL=licenseInfoURL,
        )
    finally:
        if closeInput:
            font.close()
