"""Compiles/decompiles SVG table.

https://docs.microsoft.com/en-us/typography/opentype/spec/svg

The XML format is:

.. code-block:: xml

        <SVG>
                <svgDoc endGlyphID="1" startGlyphID="1">
                        <![CDATA[ <complete SVG doc> ]]
                </svgDoc>
        ...
                <svgDoc endGlyphID="n" startGlyphID="m">
                        <![CDATA[ <complete SVG doc> ]]
                </svgDoc>
        </SVG>
"""

from fontTools.misc.textTools import bytesjoin, safeEval, strjoin, tobytes
from fontTools.misc import sstruct
from fontTools.ttLib import TTLibError
from . import DefaultTable
from collections.abc import Sequence
from dataclasses import dataclass, astuple
from io import BytesIO
import gzip
import struct
import logging
import zlib

log = logging.getLogger(__name__)


GZIP_MAGIC = b"\x1f\x8b"


class SVGDocumentError(TTLibError):
    """An individual SVG document record cannot be decoded.

    The error always carries the stable glyph ID range declared by the
    offending record (``startGlyphID``/``endGlyphID``), together with the
    record index and its declared byte range, so callers can report the exact
    part of the table that is unusable.  The directory/range mapping of the
    other records (including records sharing the same document bytes) is
    unaffected.
    """

    def __init__(
        self,
        message,
        *,
        startGlyphID=None,
        endGlyphID=None,
        recordIndex=None,
        svgDocOffset=None,
        svgDocLength=None,
        cause=None,
    ):
        super().__init__(message)
        self.startGlyphID = startGlyphID
        self.endGlyphID = endGlyphID
        self.recordIndex = recordIndex
        self.svgDocOffset = svgDocOffset
        self.svgDocLength = svgDocLength
        self.cause = cause

    @property
    def glyphRange(self):
        """The ``(startGlyphID, endGlyphID)`` range of the bad record."""
        if self.startGlyphID is None or self.endGlyphID is None:
            return None
        return (self.startGlyphID, self.endGlyphID)

    @staticmethod
    def rangeLabel(startGlyphID, endGlyphID):
        # Always render the full start-end pair (a single glyph is ``g-g``)
        # so the affected range has one stable, grep-able representation.
        return f"{startGlyphID}-{endGlyphID}"


def _record_range_label(entry):
    return SVGDocumentError.rangeLabel(entry.startGlyphID, entry.endGlyphID)


def _decode_svg_payload(payload, entry, recordIndex):
    """Decode one record payload into ``(svg_text, compressed)``.

    The payload is the exact byte slice addressed by the record.  A
    truncated/corrupt gzip stream, an out-of-range or empty payload, or
    invalid UTF-8 raises :class:`SVGDocumentError` annotated with the
    record's stable glyph range instead of returning an empty document.
    """
    rangeLabel = _record_range_label(entry)
    context = (
        f"SVG document record {recordIndex} for glyph range {rangeLabel} "
        f"(offset={entry.svgDocOffset}, length={entry.svgDocLength})"
    )
    if len(payload) == 0:
        raise SVGDocumentError(
            f"{context} has no document data; refusing to expose an empty "
            "SVG reference",
            startGlyphID=entry.startGlyphID,
            endGlyphID=entry.endGlyphID,
            recordIndex=recordIndex,
            svgDocOffset=entry.svgDocOffset,
            svgDocLength=entry.svgDocLength,
        )
    if payload.startswith(GZIP_MAGIC):
        try:
            # gzip.decompress reads the whole stream and verifies the gzip
            # CRC32 and ISIZE trailer; a stream cut short in the middle
            # raises EOFError (or gzip.BadGzipFile/zlib.error).
            decompressed = gzip.decompress(payload)
        except (EOFError, gzip.BadGzipFile, zlib.error, OSError) as exc:
            raise SVGDocumentError(
                f"{context} contains a truncated or corrupt gzip stream: {exc}",
                startGlyphID=entry.startGlyphID,
                endGlyphID=entry.endGlyphID,
                recordIndex=recordIndex,
                svgDocOffset=entry.svgDocOffset,
                svgDocLength=entry.svgDocLength,
                cause=exc,
            ) from exc
        compressed = True
    else:
        decompressed = payload
        compressed = False
    try:
        text = decompressed.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SVGDocumentError(
            f"{context} is not valid UTF-8 SVG text: {exc}",
            startGlyphID=entry.startGlyphID,
            endGlyphID=entry.endGlyphID,
            recordIndex=recordIndex,
            svgDocOffset=entry.svgDocOffset,
            svgDocLength=entry.svgDocLength,
            cause=exc,
        ) from exc
    return text, compressed


SVG_format_0 = """
	>   # big endian
	version:                  H
	offsetToSVGDocIndex:      L
	reserved:                 L
"""

SVG_format_0Size = sstruct.calcsize(SVG_format_0)

doc_index_entry_format_0 = """
	>   # big endian
	startGlyphID:             H
	endGlyphID:               H
	svgDocOffset:             L
	svgDocLength:             L
"""

doc_index_entry_format_0Size = sstruct.calcsize(doc_index_entry_format_0)


class table_S_V_G_(DefaultTable.DefaultTable):
    """Scalable Vector Graphics table

    The ``SVG`` table contains representations for glyphs in the SVG
    image format.

    See also https://learn.microsoft.com/en-us/typography/opentype/spec/stat
    """

    def __init__(self, tag=None):
        super().__init__(tag)
        self.docList = []
        # The raw SVGDocumentRecord directory, kept complete even when one
        # record's payload cannot be decoded.  ``documentErrors`` is aligned
        # with ``docList``: ``None`` for usable records, otherwise the
        # SVGDocumentError describing why that range is unavailable.
        self.entries = []
        self.documentErrors = []
        self.numEntries = 0

    def decompile(self, data, ttFont, strict=False):
        self.docList = []
        self.entries = []
        self.documentErrors = []
        # Version 0 is the standardized version of the table; and current.
        # https://www.microsoft.com/typography/otspec/svg.htm
        sstruct.unpack(SVG_format_0, data[:SVG_format_0Size], self)
        if self.version != 0:
            log.warning(
                "Unknown SVG table version '%s'. Decompiling as version 0.",
                self.version,
            )
        # read in SVG Documents Index
        # data starts with the first entry of the entry list.
        pos = subTableStart = self.offsetToSVGDocIndex
        self.numEntries = struct.unpack(">H", data[pos : pos + 2])[0]
        pos += 2
        if self.numEntries > 0:
            data2 = data[pos:]
            entries = []
            for i in range(self.numEntries):
                record_data = data2[
                    i
                    * doc_index_entry_format_0Size : (i + 1)
                    * doc_index_entry_format_0Size
                ]
                docIndexEntry = sstruct.unpack(
                    doc_index_entry_format_0, record_data, DocumentIndexEntry()
                )
                entries.append(docIndexEntry)
            # The directory (glyph range -> record offset/length mapping) is
            # independent of the individual document payloads.  Keep all the
            # entries so a bad payload only affects its own glyph range;
            # records sharing the same offset still resolve to the same bytes.
            self.entries = entries

            for i, entry in enumerate(entries):
                start = entry.svgDocOffset + subTableStart
                end = start + entry.svgDocLength
                if start > len(data) or end > len(data):
                    available = data[start : min(end, len(data))]
                    error = SVGDocumentError(
                        f"SVG document record {i} for glyph range "
                        f"{_record_range_label(entry)} (offset="
                        f"{entry.svgDocOffset}, length={entry.svgDocLength}) "
                        "points outside the SVG table data; the compressed "
                        "content is incomplete",
                        startGlyphID=entry.startGlyphID,
                        endGlyphID=entry.endGlyphID,
                        recordIndex=i,
                        svgDocOffset=entry.svgDocOffset,
                        svgDocLength=entry.svgDocLength,
                    )
                    self.documentErrors.append(error)
                    self.docList.append(
                        UnavailableSVGDocument(
                            entry.startGlyphID,
                            entry.endGlyphID,
                            error,
                            compressed=available.startswith(GZIP_MAGIC),
                            recordIndex=i,
                        )
                    )
                    log.warning("%s", error)
                    continue

                payload = data[start:end]
                try:
                    doc, compressed = _decode_svg_payload(payload, entry, i)
                except SVGDocumentError as error:
                    self.documentErrors.append(error)
                    self.docList.append(
                        UnavailableSVGDocument(
                            entry.startGlyphID,
                            entry.endGlyphID,
                            error,
                            compressed=payload.startswith(GZIP_MAGIC),
                            recordIndex=i,
                        )
                    )
                    log.warning("%s", error)
                    continue

                self.documentErrors.append(None)
                self.docList.append(
                    SVGDocument(doc, entry.startGlyphID, entry.endGlyphID, compressed)
                )

        if strict:
            error = self.firstDocumentError()
            if error is not None:
                raise error

    def firstDocumentError(self):
        """Return the first :class:`SVGDocumentError` recorded, or ``None``."""
        for error in self.documentErrors:
            if error is not None:
                return error
        for doc in self.docList:
            if isinstance(doc, UnavailableSVGDocument):
                return doc.error
        return None

    def validateDocuments(self):
        """Raise the first :class:`SVGDocumentError` for an unavailable record.

        Returns ``None`` when every record has decodable content.  Export and
        compilation call this implicitly so a corrupted record can never be
        written out as an empty SVG reference.
        """
        error = self.firstDocumentError()
        if error is not None:
            raise error
        return None

    def getDocumentForGlyphID(self, glyphID):
        """Return the record covering ``glyphID``.

        The range mapping is used directly, so records that share one complete
        SVG document are each returned for their own glyph range.  If the
        matching record's payload is unusable, its stable
        :class:`SVGDocumentError` is raised.
        """
        for doc in self.docList:
            if doc.startGlyphID <= glyphID <= doc.endGlyphID:
                if isinstance(doc, UnavailableSVGDocument):
                    raise doc.error
                return doc
        raise KeyError(f"No SVG document record covers glyph ID {glyphID}")

    def compile(self, ttFont):
        # Never compile an unavailable record into an empty SVG reference;
        # raise the stable range error before assembling any table bytes.
        self.validateDocuments()
        version = 0
        offsetToSVGDocIndex = (
            SVG_format_0Size  # I start the SVGDocIndex right after the header.
        )
        # get SGVDoc info.
        docList = []
        entryList = []
        numEntries = len(self.docList)
        datum = struct.pack(">H", numEntries)
        entryList.append(datum)
        curOffset = len(datum) + doc_index_entry_format_0Size * numEntries
        seenDocs = {}
        allCompressed = getattr(self, "compressed", False)
        for i, doc in enumerate(self.docList):
            if isinstance(doc, (list, tuple)):
                doc = SVGDocument(*doc)
                self.docList[i] = doc
            docBytes = tobytes(doc.data, encoding="utf_8")
            if (allCompressed or doc.compressed) and not docBytes.startswith(
                GZIP_MAGIC
            ):
                bytesIO = BytesIO()
                # mtime=0 strips the useless timestamp and makes gzip output reproducible;
                # equivalent to `gzip -n`
                with gzip.GzipFile(None, "w", fileobj=bytesIO, mtime=0) as gzipper:
                    gzipper.write(docBytes)
                gzipped = bytesIO.getvalue()
                if len(gzipped) < len(docBytes):
                    docBytes = gzipped
                del gzipped, bytesIO
            docLength = len(docBytes)
            if docBytes in seenDocs:
                docOffset = seenDocs[docBytes]
            else:
                docOffset = curOffset
                curOffset += docLength
                seenDocs[docBytes] = docOffset
                docList.append(docBytes)
            entry = struct.pack(
                ">HHLL", doc.startGlyphID, doc.endGlyphID, docOffset, docLength
            )
            entryList.append(entry)
        entryList.extend(docList)
        svgDocData = bytesjoin(entryList)

        reserved = 0
        header = struct.pack(">HLL", version, offsetToSVGDocIndex, reserved)
        data = [header, svgDocData]
        data = bytesjoin(data)
        return data

    def toXML(self, writer, ttFont):
        # Fail before writing any <svgDoc> so a corrupted record is reported
        # with its stable glyph range instead of being dumped as an empty doc.
        self.validateDocuments()
        for i, doc in enumerate(self.docList):
            if isinstance(doc, (list, tuple)):
                doc = SVGDocument(*doc)
                self.docList[i] = doc
            attrs = {"startGlyphID": doc.startGlyphID, "endGlyphID": doc.endGlyphID}
            if doc.compressed:
                attrs["compressed"] = 1
            writer.begintag("svgDoc", **attrs)
            writer.newline()
            writer.writecdata(doc.data)
            writer.newline()
            writer.endtag("svgDoc")
            writer.newline()

    def fromXML(self, name, attrs, content, ttFont):
        if name == "svgDoc":
            if not hasattr(self, "docList"):
                self.docList = []
            doc = strjoin(content)
            doc = doc.strip()
            startGID = int(attrs["startGlyphID"])
            endGID = int(attrs["endGlyphID"])
            compressed = bool(safeEval(attrs.get("compressed", "0")))
            self.docList.append(SVGDocument(doc, startGID, endGID, compressed))
        else:
            log.warning("Unknown %s %s", name, content)


class DocumentIndexEntry(object):
    def __init__(self):
        self.startGlyphID = None  # USHORT
        self.endGlyphID = None  # USHORT
        self.svgDocOffset = None  # ULONG
        self.svgDocLength = None  # ULONG

    def __repr__(self):
        return (
            "startGlyphID: %s, endGlyphID: %s, svgDocOffset: %s, svgDocLength: %s"
            % (self.startGlyphID, self.endGlyphID, self.svgDocOffset, self.svgDocLength)
        )


@dataclass
class SVGDocument(Sequence):
    data: str
    startGlyphID: int
    endGlyphID: int
    compressed: bool = False

    # Previously, the SVG table's docList attribute contained a lists of 3 items:
    # [doc, startGlyphID, endGlyphID]; later, we added a `compressed` attribute.
    # For backward compatibility with code that depends of them being sequences of
    # fixed length=3, we subclass the Sequence abstract base class and pretend only
    # the first three items are present. 'compressed' is only accessible via named
    # attribute lookup like regular dataclasses: i.e. `doc.compressed`, not `doc[3]`
    def __getitem__(self, index):
        return astuple(self)[:3][index]

    def __len__(self):
        return 3


class UnavailableSVGDocument(SVGDocument):
    """Range-mapping placeholder for a record whose payload is unusable.

    The record's stable glyph range stays available so the directory and any
    range-based preview can list it alongside healthy records, and records
    sharing the same complete document are resolved independently.  Content
    access (``.data`` or sequence unpacking) always raises the recorded
    :class:`SVGDocumentError`; the record is therefore never silently exported
    as an empty SVG reference.
    """

    def __init__(
        self,
        startGlyphID,
        endGlyphID,
        error,
        *,
        compressed=False,
        recordIndex=None,
    ):
        # Intentionally bypass the SVGDocument dataclass __init__: there is no
        # decoded ``data`` value for this record.
        self.startGlyphID = startGlyphID
        self.endGlyphID = endGlyphID
        self.compressed = compressed
        self.recordIndex = recordIndex
        self.error = error

    @property
    def data(self):
        raise self.error

    def __getitem__(self, index):
        if index == 0:
            raise self.error
        if index == 1:
            return self.startGlyphID
        if index == 2:
            return self.endGlyphID
        raise IndexError(index)

    def __repr__(self):
        return "UnavailableSVGDocument(startGlyphID=%r, endGlyphID=%r, error=%r)" % (
            self.startGlyphID,
            self.endGlyphID,
            self.error,
        )
