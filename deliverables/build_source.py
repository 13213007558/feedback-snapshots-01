"""Build a small local OPC (.docx) package with controlled relationship graph.

Graph design (part -> relationship target):

  root _rels/.rels
    -> word/document.xml            (officeDocument)
    -> docProps/core.xml            (core-properties)
    -> docProps/app.xml             (extended-properties)
  word/_rels/document.xml.rels
    -> word/media/shared_logo.png   (image, referenced from TWO body drawings)
    -> word/header1.xml             (header)
    -> word/comments.xml            (comments)
  word/_rels/header1.xml.rels
    -> word/media/internal_memo.png (image, INTERNAL material in header citation)
  word/_rels/comments.xml.rels
    -> word/embeddings/internal_evidence.bin (oleObject, comment attachment)

document.xml contains two w:drawing runs that both embed rId1 (shared logo),
proving a single part can be reached through more than one reference.
"""
from __future__ import annotations

import os
import struct
import zlib
from zipfile import ZIP_DEFLATED, ZipInfo, ZipFile

OUT = os.path.join(os.path.dirname(__file__), "source_package.docx")

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
A = "http://schemas.openxmlformats.org/drawingml/2006/main"
WP = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
PIC = "http://schemas.openxmlformats.org/drawingml/2006/picture"
V = "urn:schemas-microsoft-com:vml"
O = "urn:schemas-microsoft-com:office:office"
PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
DOC_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
CT = "http://schemas.openxmlformats.org/package/2006/content-types"
CP = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
DC = "http://purl.org/dc/elements/1.1/"
EP = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
VT = "http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"


def png_bytes(width: int, height: int, rgb: tuple[int, int, int], marker: bytes) -> bytes:
    """Return a deterministic solid-color PNG with a trailing tEXt marker chunk."""

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    signature = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)  # 8-bit RGB
    raw = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    idat = zlib.compress(raw, 9)
    text = b"Marker\x00" + marker
    return signature + chunk(b"IHDR", ihdr) + chunk(b"tEXt", text) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def drawing_xml(rid: str, docpr_id: int, name: str, cx: int = 914400, cy: int = 457200) -> str:
    return f"""<w:drawing xmlns:w="{W}" xmlns:r="{R}" xmlns:wp="{WP}" xmlns:a="{A}" xmlns:pic="{PIC}">
  <wp:inline distT="0" distB="0" distL="0" distR="0">
    <wp:extent cx="{cx}" cy="{cy}"/>
    <wp:docPr id="{docpr_id}" name="{name}"/>
    <wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr>
    <a:graphic>
      <a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
        <pic:pic>
          <pic:nvPicPr>
            <pic:cNvPr id="{docpr_id}" name="{name}"/>
            <pic:cNvPicPr/>
          </pic:nvPicPr>
          <pic:blipFill>
            <a:blip r:embed="{rid}"/>
            <a:stretch><a:fillRect/></a:stretch>
          </pic:blipFill>
          <pic:spPr>
            <a:xfrm><a:off x="0" y="0"/><a:ext cx="{cx}" cy="{cy}"/></a:xfrm>
            <a:prstGeom prst="rect"><a:avLst/></a:prstGeom>
          </pic:spPr>
        </pic:pic>
      </a:graphicData>
    </a:graphic>
  </wp:inline>
</w:drawing>"""


PARTS: dict[str, bytes] = {}

PARTS["[Content_Types].xml"] = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="{CT}">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="png" ContentType="image/png"/>
  <Default Extension="bin" ContentType="application/vnd.openxmlformats-officedocument.oleObject"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>
  <Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>
</Types>
""".encode()

PARTS["_rels/.rels"] = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="{PKG_REL}">
  <Relationship Id="rId1" Type="{DOC_REL}/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId2" Type="{PKG_REL}/metadata/core-properties" Target="docProps/core.xml"/>
  <Relationship Id="rId3" Type="{DOC_REL}/extended-properties" Target="docProps/app.xml"/>
</Relationships>
""".encode()

PARTS["docProps/core.xml"] = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="{CP}" xmlns:dc="{DC}">
  <dc:title>Review copy source package</dc:title>
  <dc:creator>Document service</dc:creator>
</cp:coreProperties>
""".encode()

PARTS["docProps/app.xml"] = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="{EP}" xmlns:vt="{VT}">
  <Application>local-opc-demo</Application>
</Properties>
""".encode()

# document.xml: two body drawings both using rId1 (shared image, two references).
PARTS["word/document.xml"] = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="{W}" xmlns:r="{R}">
  <w:body>
    <w:p><w:r><w:t>PUBLIC BODY TEXT: partner review report, section 1.</w:t></w:r></w:p>
    <w:p><w:r>{drawing_xml("rId1", 1, "shared_logo_ref_1")}</w:r></w:p>
    <w:p><w:r><w:t>PUBLIC BODY TEXT: shared logo appears again below (same target part, second reference).</w:t></w:r></w:p>
    <w:p><w:r>{drawing_xml("rId1", 2, "shared_logo_ref_2")}</w:r></w:p>
    <w:p><w:commentRangeStart w:id="0"/>
      <w:r><w:t>PUBLIC BODY TEXT: paragraph carrying a review comment.</w:t></w:r>
    <w:commentRangeEnd w:id="0"/>
    <w:r><w:rPr><w:rStyle w:val="CommentReference"/></w:rPr><w:commentReference w:id="0"/></w:r></w:p>
    <w:sectPr>
      <w:headerReference w:type="default" r:id="rId2"/>
      <w:pgSz w:w="11906" w:h="16838"/>
    </w:sectPr>
  </w:body>
</w:document>
""".encode()

PARTS["word/_rels/document.xml.rels"] = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="{PKG_REL}">
  <Relationship Id="rId1" Type="{DOC_REL}/image" Target="media/shared_logo.png"/>
  <Relationship Id="rId2" Type="{DOC_REL}/header" Target="header1.xml"/>
  <Relationship Id="rId3" Type="{DOC_REL}/comments" Target="comments.xml"/>
</Relationships>
""".encode()

# Header: visible header text is fine, but its embedded image cites an internal memo.
PARTS["word/header1.xml"] = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:hdr xmlns:w="{W}" xmlns:r="{R}" xmlns:wp="{WP}" xmlns:a="{A}" xmlns:pic="{PIC}">
  <w:p>
    <w:r><w:t>HEADER TEXT: partner review cover sheet</w:t></w:r>
    <w:r>{drawing_xml("rId1", 3, "internal_memo_ref", cx=304800, cy=152400)}</w:r>
  </w:p>
</w:hdr>
""".encode()

PARTS["word/_rels/header1.xml.rels"] = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="{PKG_REL}">
  <Relationship Id="rId1" Type="{DOC_REL}/image" Target="media/internal_memo.png"/>
</Relationships>
""".encode()

# Comments: comment text is review content, but the embedded oleObject is an attachment.
PARTS["word/comments.xml"] = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:comments xmlns:w="{W}" xmlns:r="{R}" xmlns:v="{V}" xmlns:o="{O}">
  <w:comment w:id="0" w:author="reviewer" w:date="2026-11-29T00:00:00Z" w:initials="rv">
    <w:p>
      <w:r><w:t>COMMENT TEXT: please confirm figures before sign-off.</w:t></w:r>
      <w:r>
        <w:pict>
          <v:shape id="ole_attachment" type="#_x0000_t75" style="width:40pt;height:40pt">
            <v:imagedata o:relid="rId1"/>
          </v:shape>
        </w:pict>
      </w:r>
    </w:p>
  </w:comment>
</w:comments>
""".encode()

PARTS["word/_rels/comments.xml.rels"] = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="{PKG_REL}">
  <Relationship Id="rId1" Type="{DOC_REL}/oleObject" Target="embeddings/internal_evidence.bin"/>
</Relationships>
""".encode()

PARTS["word/media/shared_logo.png"] = png_bytes(8, 8, (46, 125, 50), b"SHARED-PUBLIC-LOGO")
PARTS["word/media/internal_memo.png"] = png_bytes(8, 8, (198, 40, 40), b"INTERNAL-HEADER-MEMO-SECRET")
PARTS["word/embeddings/internal_evidence.bin"] = (
    b"INTERNAL COMMENT ATTACHMENT EVIDENCE - DO NOT SEND EXTERNALLY\n" + bytes(range(256))
)


def main() -> None:
    if os.path.exists(OUT):
        os.remove(OUT)
    with ZipFile(OUT, "w", ZIP_DEFLATED) as zf:
        for name in sorted(PARTS):
            info = ZipInfo(name, date_time=(2026, 11, 29, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            zf.writestr(info, PARTS[name])
    print(f"wrote {OUT} with {len(PARTS)} parts")


if __name__ == "__main__":
    main()
