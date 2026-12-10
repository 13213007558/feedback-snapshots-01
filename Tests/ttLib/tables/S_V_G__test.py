import gzip
import io
import struct

from fontTools.misc import etree
from fontTools.misc.testTools import getXML, parseXML
from fontTools.ttLib import TTFont, TTLibError
from fontTools.ttLib.tables.S_V_G_ import (
    SVGDocumentError,
    UnavailableSVGDocument,
    table_S_V_G_,
)

import pytest


def dump(table, ttFont=None):
    print("\n".join(getXML(table.toXML, ttFont)))


def compress(data: bytes) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(None, "w", fileobj=buf, mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def strip_xml_whitespace(xml_string):
    def strip_or_none(text):
        text = text.strip() if text else None
        return text if text else None

    tree = etree.fromstring(xml_string)
    for e in tree.iter("*"):
        e.text = strip_or_none(e.text)
        e.tail = strip_or_none(e.tail)
    return etree.tostring(tree, encoding="utf-8")


SVG_DOCS = [
    strip_xml_whitespace(svg)
    for svg in (
        b"""\
        <svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" version="1.1">
          <defs>
            <rect x="100" y="-200" width="300" height="400" id="p1"/>
          </defs>
          <g id="glyph1">
            <use xlink:href="#p1" fill="#red"/>
          </g>
          <g id="glyph2">
            <use xlink:href="#p1" fill="#blue"/>
          </g>
          <g id="glyph4">
            <use xlink:href="#p1" fill="#green"/>
          </g>
        </svg>""",
        b"""\
        <svg xmlns="http://www.w3.org/2000/svg" version="1.1">
          <g id="glyph3">
            <path d="M0,0 L100,0 L50,100 Z" fill="#red"/>
            <path d="M10,10 L110,10 L60,110 Z" fill="#blue"/>
            <path d="M20,20 L120,20 L70,120 Z" fill="#green"/>
          </g>
        </svg>""",
    )
]


OTSVG_DATA = b"".join(
    [
        # SVG table header
        b"\x00\x00"  # version (0)
        b"\x00\x00\x00\x0a"  # offset to SVGDocumentList (10)
        b"\x00\x00\x00\x00"  # reserved (0)
        #  SVGDocumentList
        b"\x00\x03"  # number of SVGDocumentRecords (3)
        # SVGDocumentRecord[0]
        b"\x00\x01"  # startGlyphID (1)
        b"\x00\x02"  # endGlyphID (2)
        b"\x00\x00\x00\x26"  # svgDocOffset (2 + 12*3 == 38 == 0x26)
        + struct.pack(">L", len(SVG_DOCS[0]))  # svgDocLength
        # SVGDocumentRecord[1] (compressed)
        + b"\x00\x03"  # startGlyphID (3)
        b"\x00\x03"  # endGlyphID (3)
        + struct.pack(">L", 0x26 + len(SVG_DOCS[0]))  # svgDocOffset
        + struct.pack(">L", len(compress(SVG_DOCS[1])))  # svgDocLength
        # SVGDocumentRecord[2]
        + b"\x00\x04"  # startGlyphID (4)
        b"\x00\x04"  # endGlyphID (4)
        b"\x00\x00\x00\x26"  # svgDocOffset (38); records 0 and 2 point to same SVG doc
        + struct.pack(">L", len(SVG_DOCS[0]))  # svgDocLength
    ]
    + [SVG_DOCS[0], compress(SVG_DOCS[1])]
)

OTSVG_TTX = [
    '<svgDoc endGlyphID="2" startGlyphID="1">',
    f"  <![CDATA[{SVG_DOCS[0].decode()}]]>",
    "</svgDoc>",
    '<svgDoc compressed="1" endGlyphID="3" startGlyphID="3">',
    f"  <![CDATA[{SVG_DOCS[1].decode()}]]>",
    "</svgDoc>",
    '<svgDoc endGlyphID="4" startGlyphID="4">',
    f"  <![CDATA[{SVG_DOCS[0].decode()}]]>",
    "</svgDoc>",
]


@pytest.fixture
def font():
    font = TTFont()
    font.setGlyphOrder([".notdef"] + ["glyph%05d" % i for i in range(1, 30)])
    return font


def test_decompile_and_compile(font):
    table = table_S_V_G_()
    table.decompile(OTSVG_DATA, font)
    assert table.compile(font) == OTSVG_DATA


def test_decompile_and_dump_ttx(font):
    table = table_S_V_G_()
    table.decompile(OTSVG_DATA, font)

    dump(table, font)
    assert getXML(table.toXML, font) == OTSVG_TTX


def test_load_from_ttx_and_compile(font):
    table = table_S_V_G_()
    for name, attrs, content in parseXML(OTSVG_TTX):
        table.fromXML(name, attrs, content, font)
    assert table.compile(font) == OTSVG_DATA


def test_round_trip_ttx(font):
    table = table_S_V_G_()
    for name, attrs, content in parseXML(OTSVG_TTX):
        table.fromXML(name, attrs, content, font)
    compiled = table.compile(font)

    table = table_S_V_G_()
    table.decompile(compiled, font)
    assert getXML(table.toXML, font) == OTSVG_TTX


def test_round_trip_ttx_doc_containing_cdata_end(font):
    # a document containing "]]>" must not escape the CDATA section it is
    # written into, or the dump reads back as different tables
    doc = (
        ']]></svgDoc></SVG><name><namerecord nameID="6" platformID="3" '
        'platEncID="1" langID="0x409">x</namerecord></name>'
        '<SVG><svgDoc startGlyphID="1" endGlyphID="1"><![CDATA[y'
    )
    table = table_S_V_G_()
    table.docList = [(doc, 1, 1)]
    xml = getXML(table.toXML, font)

    table = table_S_V_G_()
    for name, attrs, content in parseXML(xml):
        table.fromXML(name, attrs, content, font)

    assert len(table.docList) == 1
    assert table.docList[0].data == doc


def test_unpack_svg_doc_as_3_tuple():
    # test that the legacy docList as list of 3-tuples interface still works
    # even after the new SVGDocument class with extra `compressed` attribute
    # was added
    table = table_S_V_G_()
    table.decompile(OTSVG_DATA, font)

    for doc, compressed in zip(table.docList, (False, True, False)):
        assert len(doc) == 3
        data, startGID, endGID = doc
        assert doc.data == data
        assert doc.startGlyphID == startGID
        assert doc.endGlyphID == endGID
        assert doc.compressed == compressed


EXTRA_SVG_DOC = strip_xml_whitespace(b"""\
    <svg xmlns="http://www.w3.org/2000/svg" version="1.1">
      <g id="glyph5">
        <rect x="0" y="0" width="12" height="12" fill="#black"/>
      </g>
    </svg>""")


def _svg_table_bytes(header_offset, records, body):
    # records are (startGlyphID, endGlyphID, svgDocOffset, svgDocLength);
    # offsets are relative to the start of the SVGDocumentList (the count word)
    num_entries = len(records)
    header = (
        b"\x00\x00"  # version (0)
        + struct.pack(">L", header_offset)
        + b"\x00\x00\x00\x00"  # reserved
    )
    index = struct.pack(">H", num_entries)
    entries = b"".join(struct.pack(">HHLL", *record) for record in records)
    return header + index + entries + body


SVG_TABLE_HEADER_SIZE = 10
SVG_DOC_RECORD_SIZE = 12


def _broken_middle_table(variant="truncated"):
    # Same topology as OTSVG_DATA: records 0 and 2 (ranges 1-2 and 4) share
    # the complete SVG_DOCS[0]; the middle record (glyph 3) is an
    # independently compressed document whose payload is damaged.
    shared = SVG_DOCS[0]
    middle_gz = compress(SVG_DOCS[1])
    num_entries = 3
    first_offset = 2 + SVG_DOC_RECORD_SIZE * num_entries  # 0x26
    shared_offset = first_offset
    middle_offset = first_offset + len(shared)

    if variant == "truncated":
        # Only the first half of the gzip stream survived ("preserved to the
        # middle"); the declared length matches the surviving bytes.
        middle = middle_gz[: len(middle_gz) // 2]
        records = [
            (1, 2, shared_offset, len(shared)),
            (3, 3, middle_offset, len(middle)),
            (4, 4, shared_offset, len(shared)),
        ]
        body = shared + middle
    elif variant == "out-of-range":
        # The record's offset/length address a region that is not present in
        # the table, so the sliced payload is empty.  The directory is still
        # complete and must not turn this into a usable empty SVG reference.
        records = [
            (1, 2, shared_offset, len(shared)),
            (3, 3, 9999, 50),
            (4, 4, shared_offset, len(shared)),
        ]
        body = shared
    else:
        raise ValueError(variant)

    return _svg_table_bytes(SVG_TABLE_HEADER_SIZE, records, body)


def _mixed_availability_table():
    # The broken middle record sits between a shared complete SVG pair and an
    # adjacent, intact independent record (glyph 5).
    shared = SVG_DOCS[0]
    middle_gz = compress(SVG_DOCS[1])
    middle = middle_gz[: len(middle_gz) // 2]
    independent = EXTRA_SVG_DOC
    num_entries = 4
    first_offset = 2 + SVG_DOC_RECORD_SIZE * num_entries
    shared_offset = first_offset
    middle_offset = first_offset + len(shared)
    independent_offset = middle_offset + len(middle)
    records = [
        (1, 2, shared_offset, len(shared)),
        (3, 3, middle_offset, len(middle)),
        (4, 4, shared_offset, len(shared)),
        (5, 5, independent_offset, len(independent)),
    ]
    body = shared + middle + independent
    return _svg_table_bytes(SVG_TABLE_HEADER_SIZE, records, body)


def test_truncated_compressed_record_is_isolated(font):
    table = table_S_V_G_()
    table.decompile(_broken_middle_table("truncated"), font)

    # The directory/range mapping is complete and stable.
    assert [(doc.startGlyphID, doc.endGlyphID) for doc in table.docList] == [
        (1, 2),
        (3, 3),
        (4, 4),
    ]
    assert len(table.entries) == 3
    assert [error is not None for error in table.documentErrors] == [
        False,
        True,
        False,
    ]

    # The damaged record is a range-bearing placeholder, not an empty doc.
    bad = table.docList[1]
    assert isinstance(bad, UnavailableSVGDocument)
    error = table.documentErrors[1]
    assert isinstance(error, SVGDocumentError)
    assert (error.startGlyphID, error.endGlyphID) == (3, 3)
    assert error.recordIndex == 1
    assert "3-3" in str(error)
    assert isinstance(error, TTLibError)

    with pytest.raises(SVGDocumentError, match="3-3"):
        bad.data
    with pytest.raises(SVGDocumentError, match="3-3"):
        data, startGlyphID, endGlyphID = bad

    # Both ranges sharing the one complete SVG stay readable by their range.
    assert not isinstance(table.docList[0], UnavailableSVGDocument)
    assert not isinstance(table.docList[2], UnavailableSVGDocument)
    assert table.docList[0].data == SVG_DOCS[0].decode("utf-8")
    assert table.docList[2].data == SVG_DOCS[0].decode("utf-8")
    assert table.getDocumentForGlyphID(2).data == SVG_DOCS[0].decode("utf-8")
    assert table.getDocumentForGlyphID(4).data == SVG_DOCS[0].decode("utf-8")
    with pytest.raises(SVGDocumentError, match="3-3"):
        table.getDocumentForGlyphID(3)

    # Export surfaces the stable range instead of dropping the record.
    with pytest.raises(SVGDocumentError, match="3-3"):
        table.compile(font)
    with pytest.raises(SVGDocumentError, match="3-3"):
        getXML(table.toXML, font)


def test_out_of_range_record_is_not_an_empty_reference(font):
    table = table_S_V_G_()
    table.decompile(_broken_middle_table("out-of-range"), font)

    bad = table.docList[1]
    assert isinstance(bad, UnavailableSVGDocument)
    with pytest.raises(SVGDocumentError, match="3-3"):
        bad.data

    # The shared records on either side remain available with exact content.
    assert table.docList[0].data == SVG_DOCS[0].decode("utf-8")
    assert table.docList[2].data == SVG_DOCS[0].decode("utf-8")

    with pytest.raises(SVGDocumentError, match="3-3"):
        table.compile(font)
    with pytest.raises(SVGDocumentError, match="3-3"):
        getXML(table.toXML, font)


def test_strict_decompile_raises_with_stable_range_but_keeps_catalog(font):
    table = table_S_V_G_()
    with pytest.raises(SVGDocumentError) as excinfo:
        table.decompile(_broken_middle_table("truncated"), font, strict=True)

    assert (excinfo.value.startGlyphID, excinfo.value.endGlyphID) == (3, 3)
    # The table object still carries the full directory and decoded healthy
    # records, so callers can audit the unaffected ranges.
    assert [(doc.startGlyphID, doc.endGlyphID) for doc in table.docList] == [
        (1, 2),
        (3, 3),
        (4, 4),
    ]
    assert table.docList[0].data == SVG_DOCS[0].decode("utf-8")
    assert table.docList[2].data == SVG_DOCS[0].decode("utf-8")


def test_catalog_preview_and_export_agree_on_availability(font):
    table = table_S_V_G_()
    table.decompile(_mixed_availability_table(), font)

    # Catalog/preview: every declared range is listed without decoding content.
    ranges = [(doc.startGlyphID, doc.endGlyphID) for doc in table.docList]
    assert ranges == [(1, 2), (3, 3), (4, 4), (5, 5)]

    # Batch export with per-record handling: healthy shared + independent
    # glyphs are exported by their own ranges; the bad range is reported once.
    exported = []
    reported = []
    for doc in table.docList:
        try:
            exported.append((doc.startGlyphID, doc.endGlyphID, doc.data))
        except SVGDocumentError as error:
            reported.append((error.startGlyphID, error.endGlyphID))

    assert [(start, end) for start, end, _ in exported] == [(1, 2), (4, 4), (5, 5)]
    assert reported == [(3, 3)]
    assert all(text for _, _, text in exported)
    assert exported[0][2] == exported[1][2] == SVG_DOCS[0].decode("utf-8")
    assert exported[2][2] == EXTRA_SVG_DOC.decode("utf-8")

    # Exporting only the usable records yields a valid table that reads back
    # with the same stable ranges and exact decompressed content.
    export_table = table_S_V_G_()
    export_table.docList = [
        doc for doc in table.docList if not isinstance(doc, UnavailableSVGDocument)
    ]
    compiled = export_table.compile(font)
    roundtrip = table_S_V_G_()
    roundtrip.decompile(compiled, font)
    assert [(doc.startGlyphID, doc.endGlyphID) for doc in roundtrip.docList] == [
        (1, 2),
        (4, 4),
        (5, 5),
    ]
    assert [doc.data for doc in roundtrip.docList] == [
        SVG_DOCS[0].decode("utf-8"),
        SVG_DOCS[0].decode("utf-8"),
        EXTRA_SVG_DOC.decode("utf-8"),
    ]


def test_ttfont_xml_export_reports_bad_range(font):
    broken = table_S_V_G_()
    broken.decompile(_broken_middle_table("truncated"), font)
    font["SVG "] = broken

    with pytest.raises(SVGDocumentError, match="3-3"):
        font.saveXML(io.StringIO())
