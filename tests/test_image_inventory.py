"""Tests for the attribution-aware image inventory.

These tests build their own small PDFs (no network or sample-files
submodule) and pin the contract described by the per-page inventory:

* same-named resources on different pages stay distinct by stable
  page/object identity and content digest;
* healthy resources inherited from a page-tree parent are retained;
* broken/missing page references produce localized issues and never
  enter the counted entries;
* per-page and whole-document inventories agree in every access order;
* the report keeps identities/digests but no decoded image payloads.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tracemalloc
from io import BytesIO
from pathlib import Path

import pytest

from pypdf import (
    ImageInventoryError,
    PdfReader,
    PdfWriter,
    inventory_document_images,
    inventory_page_images,
)
from pypdf.generic import (
    DecodedStreamObject,
    DictionaryObject,
    NameObject,
    NumberObject,
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _rgb_stream(value: tuple[int, int, int], width: int = 8, height: int = 8, tag: bytes = b"") -> DecodedStreamObject:
    row = bytes(value) * width
    data = row * height
    if tag:
        data = tag + data[len(tag) :]
    image = DecodedStreamObject()
    image.set_data(data)
    image.update(
        {
            NameObject("/Type"): NameObject("/XObject"),
            NameObject("/Subtype"): NameObject("/Image"),
            NameObject("/Width"): NumberObject(width),
            NameObject("/Height"): NumberObject(height),
            NameObject("/BitsPerComponent"): NumberObject(8),
            NameObject("/ColorSpace"): NameObject("/DeviceRGB"),
        }
    )
    return image


def _xobject_resources(mapping: dict[str, object]) -> DictionaryObject:
    return DictionaryObject(
        {NameObject("/XObject"): DictionaryObject({NameObject(name): ref for name, ref in mapping.items()})}
    )


def _content_stream(operator: bytes) -> DecodedStreamObject:
    content = DecodedStreamObject()
    content.set_data(b"q " + operator + b" Do Q")
    return content


def _three_page_contract_pdf() -> bytes:
    """Two pages with same-named /Im0 images plus a parent-inherited image."""
    writer = PdfWriter()
    page0 = writer.add_blank_page(width=64, height=64)
    page1 = writer.add_blank_page(width=64, height=64)
    page2 = writer.add_blank_page(width=64, height=64)

    red = writer._add_object(_rgb_stream((255, 0, 0), tag=b"CONTRACT-RED-0001"))
    blue = writer._add_object(_rgb_stream((0, 0, 255), tag=b"CONTRACT-BLUE-0002"))
    green = writer._add_object(_rgb_stream((0, 180, 0), tag=b"CONTRACT-GREEN-003"))

    page0[NameObject("/Resources")] = _xobject_resources({"/Im0": red})
    page1[NameObject("/Resources")] = _xobject_resources({"/Im0": blue})
    # Page 2 has no /Resources of its own, so it inherits the tree-level one.
    del page2[NameObject("/Resources")]

    pages_root = writer.root_object[NameObject("/Pages")].get_object()
    pages_root[NameObject("/Resources")] = _xobject_resources({"/ImParent": green})

    page0[NameObject("/Contents")] = writer._add_object(_content_stream(b"64 0 0 64 0 0 cm /Im0"))
    page1[NameObject("/Contents")] = writer._add_object(_content_stream(b"64 0 0 64 0 0 cm /Im0"))
    page2[NameObject("/Contents")] = writer._add_object(_content_stream(b"64 0 0 64 0 0 cm /ImParent"))

    buffer = BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def _assemble_raw_pdf(objects: dict[int, bytes], root: int = 1) -> bytes:
    header = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"
    parts: list[bytes] = [header]
    offsets: dict[int, int] = {}
    for number in sorted(objects):
        offsets[number] = sum(len(part) for part in parts)
        parts.append(objects[number])
    xref_position = sum(len(part) for part in parts)
    max_number = max(objects)
    xref = [b"xref\n", f"0 {max_number + 1}\n".encode(), b"0000000000 65535 f \n"]
    for number in range(1, max_number + 1):
        if number in offsets:
            xref.append(f"{offsets[number]:010d} 00000 n \n".encode())
        else:
            xref.append(b"0000000000 00000 n \n")
    xref.append(
        b"trailer\n<< /Size "
        + str(max_number + 1).encode()
        + b" /Root "
        + str(root).encode()
        + b" 0 R >>\nstartxref\n"
        + str(xref_position).encode()
        + b"\n%%EOF\n"
    )
    return b"".join([*parts, *xref])


def _raw_image_object(number: int, rgb: bytes, width: int = 4, height: int = 4) -> bytes:
    return (
        (
            f"{number} 0 obj\n"
            f"<< /Type /XObject /Subtype /Image /Width {width} /Height {height} "
            f"/BitsPerComponent 8 /ColorSpace /DeviceRGB /Length {len(rgb)} >>\n"
            f"stream\n"
        ).encode()
        + rgb
        + b"\nendstream\nendobj\n"
    )


def _two_page_raw_pdf(
    *,
    page0_image_ref: bytes = b"10 0 R",
    page0_resources_object: int = 6,
    extra_objects: dict[int, bytes] | None = None,
) -> bytes:
    red = b"\xff\x00\x00" * 16
    blue = b"\x00\x00\xff" * 16
    objects: dict[int, bytes] = {
        1: b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        2: b"2 0 obj\n<< /Type /Pages /Count 2 /Kids [3 0 R 5 0 R] >>\nendobj\n",
        3: (
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] "
            f"/Resources {page0_resources_object} 0 R /Contents 4 0 R >>\nendobj\n"
        ).encode(),
        5: b"5 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] "
        b"/Resources 9 0 R /Contents 8 0 R >>\nendobj\n",
        4: b"4 0 obj\n<< /Length 12 >>\nstream\nq /Im0 Do Q\nendstream\nendobj\n",
        8: b"8 0 obj\n<< /Length 12 >>\nstream\nq /Im0 Do Q\nendstream\nendobj\n",
        6: (b"6 0 obj\n<< /XObject << /Im0 " + page0_image_ref + b" >> >>\nendobj\n"),
        9: b"9 0 obj\n<< /XObject << /Im0 11 0 R >> >>\nendobj\n",
        10: _raw_image_object(10, red),
        11: _raw_image_object(11, blue),
    }
    if extra_objects:
        objects.update(extra_objects)
    return _assemble_raw_pdf(objects)


def test_same_named_resources_on_two_pages_are_distinct() -> None:
    reader = PdfReader(BytesIO(_three_page_contract_pdf()))
    report = reader.image_inventory()

    assert report.issues == []
    assert len(report.entries) == 3
    by_page = {entry.page_number: entry for entry in report.entries}
    assert set(by_page) == {0, 1, 2}

    first = by_page[0]
    second = by_page[1]
    inherited = by_page[2]

    # The two contract pages use the same resource name but different objects.
    assert first.name == second.name == "/Im0"
    assert first.identity.chain == ("/XObject", "/Im0")
    assert first.object_reference == (first.object_reference[0], 0)
    assert first.object_reference != second.object_reference
    assert first.digest != second.digest

    # The parent-inherited image is retained and marked as inherited.
    assert inherited.name == "/ImParent"
    assert inherited.identity.inherited is True
    assert inherited.object_reference is not None

    # Every digest matches the bytes delivered by the public lazy API.
    expected = {
        0: _sha256(reader.pages[0].images["/Im0"].data),
        1: _sha256(reader.pages[1].images["/Im0"].data),
        2: _sha256(reader.pages[2].images["/ImParent"].data),
    }
    for page_number, entry in by_page.items():
        assert entry.digest == expected[page_number]
        page_image = reader.pages[page_number].images[entry.name]
        reference = page_image.indirect_reference
        assert reference is not None
        assert (reference.idnum, reference.generation) == entry.object_reference
        assert entry.is_displayed is True

    # Stable identities never collide despite the repeated bare resource name.
    assert len({entry.stable_key() for entry in report.entries}) == 3


def test_per_page_and_document_inventory_agree_in_every_order() -> None:
    data = _three_page_contract_pdf()

    document = PdfReader(BytesIO(data)).image_inventory()
    document_summary = document.digest_map()
    assert len(document_summary) == 3

    # Per-page queries on one reader reproduce the document summary exactly.
    reader = PdfReader(BytesIO(data))
    per_page_summary: dict[tuple, str] = {}
    for page in reader.pages:
        page_report = page.image_inventory()
        assert page_report.issues == []
        for entry in page_report.entries:
            per_page_summary[entry.stable_key()] = entry.digest
    assert per_page_summary == document_summary

    # Reverse opening/iteration yields the same stable attribution and digests.
    reverse_reader = PdfReader(BytesIO(data))
    reverse_summary: dict[tuple, str] = {}
    for page in reversed(list(reverse_reader.pages)):
        page_report = inventory_page_images(page)
        for entry in page_report.entries:
            reverse_summary[entry.stable_key()] = entry.digest
    assert reverse_summary == document_summary

    # The legacy page.images download path is likewise order-independent.
    forward_downloads = {
        page.page_number: _sha256(page.images["/Im0"].data) for page in PdfReader(BytesIO(data)).pages[:2]
    }
    reverse_downloads = {
        page.page_number: _sha256(page.images["/Im0"].data)
        for page in reversed(list(PdfReader(BytesIO(data)).pages[:2]))
    }
    assert reverse_downloads == forward_downloads


def test_inherited_health_resource_survives_without_page_resources() -> None:
    data = _three_page_contract_pdf()
    reader = PdfReader(BytesIO(data))

    page_two = reader.pages[2]
    assert list(page_two.images.keys()) == ["/ImParent"]
    report = page_two.image_inventory()
    assert len(report.entries) == 1
    entry = report.entries[0]
    assert entry.identity.inherited is True
    assert entry.page_number == 2
    assert entry.digest == _sha256(page_two.images["/ImParent"].data)

    document = reader.image_inventory()
    inherited_entries = [e for e in document.entries if e.identity.inherited]
    assert len(inherited_entries) == 1
    assert inherited_entries[0].stable_key() == entry.stable_key()


def test_missing_page_reference_is_localized_and_excluded() -> None:
    data = _two_page_raw_pdf(page0_image_ref=b"99 0 R")
    reader = PdfReader(BytesIO(data))

    report = reader.image_inventory()
    # Only the healthy second page's same-named image is counted.
    assert [entry.page_number for entry in report.entries] == [1]
    assert report.entries[0].object_reference == (11, 0)

    assert len(report.issues) == 1
    issue = report.issues[0]
    assert issue.page_number == 0
    assert issue.kind == "reference_unresolved"
    assert issue.chain == ("/XObject", "/Im0")
    assert issue.reference == (99, 0)
    assert "99 0 R" in issue.reference_text

    page_zero_report = reader.pages[0].image_inventory()
    assert page_zero_report.entries == []
    assert len(page_zero_report.issues) == 1
    assert page_zero_report.issues[0].reference == (99, 0)

    with pytest.raises(ImageInventoryError, match="page 0"):
        reader.image_inventory(strict=True)
    with pytest.raises(ImageInventoryError, match="99 0 R"):
        reader.image_inventory(strict=True)


def test_reference_pointing_at_non_image_stream_is_reported() -> None:
    # Object 8 is the second page's content stream: a stream without /Subtype.
    data = _two_page_raw_pdf(page0_image_ref=b"8 0 R")
    reader = PdfReader(BytesIO(data))

    report = reader.image_inventory()
    assert [entry.page_number for entry in report.entries] == [1]
    issue = next(issue for issue in report.issues if issue.page_number == 0)
    assert issue.kind == "not_an_image"
    assert issue.chain == ("/XObject", "/Im0")
    assert issue.reference == (8, 0)


def test_truncated_page_resources_are_flagged_at_their_reference() -> None:
    truncated_resources = b"60 0 obj\n<< /XObject << /Im0 10 0 R\n"
    data = _two_page_raw_pdf(
        page0_resources_object=60,
        extra_objects={60: truncated_resources},
    )
    reader = PdfReader(BytesIO(data))

    report = reader.image_inventory()
    # The damaged first page contributes no verified entry; page 1 is intact.
    assert [entry.page_number for entry in report.entries] == [1]
    issue = next(issue for issue in report.issues if issue.page_number == 0)
    assert issue.kind == "resources_unreadable"
    assert issue.chain == ("/Resources",)
    assert issue.reference == (60, 0)
    assert issue.cause

    with pytest.raises(ImageInventoryError, match="60 0 R"):
        PdfReader(BytesIO(data)).pages[0].image_inventory(strict=True)

    # The document-level strict entry point on a fresh reader reports the same.
    with pytest.raises(ImageInventoryError, match="page 0"):
        PdfReader(BytesIO(data)).image_inventory(strict=True)


def test_inline_image_is_inventoried_with_content_digest() -> None:
    writer = PdfWriter()
    page = writer.add_blank_page(width=16, height=16)
    content = DecodedStreamObject()
    # One 1x1 gray inline image: BI /CS /G /W 1 /H 1 /BPC 8 ID <byte> EI
    content.set_data(b"q BI /CS /G /W 1 /H 1 /BPC 8 ID \x80 EI Q")
    page[NameObject("/Contents")] = writer._add_object(content)
    buffer = BytesIO()
    writer.write(buffer)

    report = PdfReader(BytesIO(buffer.getvalue())).image_inventory()
    assert report.issues == []
    assert len(report.entries) == 1
    entry = report.entries[0]
    assert entry.identity.is_inline is True
    assert entry.chain == ("/Contents", "~0~")
    assert entry.object_reference is None
    assert len(entry.digest) == 64


def test_nested_form_xobject_image_keeps_full_chain() -> None:
    writer = PdfWriter()
    page = writer.add_blank_page(width=32, height=32)
    image = writer._add_object(_rgb_stream((10, 20, 30), width=2, height=2))
    form_resources = DictionaryObject({NameObject("/XObject"): DictionaryObject({NameObject("/Image1"): image})})
    form = DecodedStreamObject()
    form.set_data(b"q 2 0 0 2 0 0 cm /Image1 Do Q")
    form.update(
        {
            NameObject("/Type"): NameObject("/XObject"),
            NameObject("/Subtype"): NameObject("/Form"),
            NameObject("/Resources"): form_resources,
        }
    )
    form_ref = writer._add_object(form)
    page[NameObject("/Resources")] = _xobject_resources({"/Fm0": form_ref})
    content = DecodedStreamObject()
    content.set_data(b"q 32 0 0 32 0 0 cm /Fm0 Do Q")
    page[NameObject("/Contents")] = writer._add_object(content)

    report = PdfReader(BytesIO(_write(writer))).image_inventory()
    assert report.issues == []
    assert len(report.entries) == 1
    entry = report.entries[0]
    assert entry.chain == (
        "/XObject",
        "/Fm0",
        "/Resources",
        "/XObject",
        "/Image1",
    )
    assert entry.object_reference == (image.idnum, image.generation)
    assert entry.digest


def _write(writer: PdfWriter) -> bytes:
    buffer = BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def test_report_keeps_identity_and_digest_without_image_payloads() -> None:
    reader = PdfReader(BytesIO(_three_page_contract_pdf()))
    report = reader.image_inventory()
    assert len(report.entries) == 3
    for entry in report.entries:
        # The transient decoded cache is released after digesting.
        assert entry.image_file is not None
        assert entry.image_file._image_data is None
        assert isinstance(entry.digest, str) and len(entry.digest) == 64
        # The report itself carries no raw image byte payload.
        assert not any(isinstance(value, bytes) for value in vars(entry.identity).values())


def test_document_inventory_memory_stays_bounded_for_many_images() -> None:
    writer = PdfWriter()
    for index in range(24):
        page = writer.add_blank_page(width=128, height=128)
        image = writer._add_object(
            _rgb_stream(
                ((index * 11) & 0xFF, (index * 23) & 0xFF, (index * 47) & 0xFF),
                width=128,
                height=128,
                tag=f"IMG-{index:04d}".encode(),
            )
        )
        page[NameObject("/Resources")] = _xobject_resources({"/Im0": image})
        page[NameObject("/Contents")] = writer._add_object(_content_stream(b"128 0 0 128 0 0 cm /Im0"))
    data = _write(writer)
    reader = PdfReader(BytesIO(data))
    assert len(reader.pages) == 24

    tracemalloc.start(25)
    try:
        report = inventory_document_images(reader)
        current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert len(report.entries) == 24
    assert report.issues == []
    # One image at a time is summarized and its cache entry released; the
    # Python allocation high-water mark stays well below the archive size.
    assert peak < 40 * 1024 * 1024, peak


def test_undecodable_image_content_is_excluded_and_localized() -> None:
    # The image declares 4x4 RGB (48 sample bytes) but its stream holds 8.
    bad_image = (
        b"10 0 obj\n"
        b"<< /Type /XObject /Subtype /Image /Width 4 /Height 4 "
        b"/BitsPerComponent 8 /ColorSpace /DeviceRGB /Length 8 >>\n"
        b"stream\n12345678\nendstream\nendobj\n"
    )
    objects = {
        1: b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        2: b"2 0 obj\n<< /Type /Pages /Count 1 /Kids [3 0 R] >>\nendobj\n",
        3: (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 64 64] "
            b"/Resources 6 0 R /Contents 4 0 R >>\nendobj\n"
        ),
        4: b"4 0 obj\n<< /Length 12 >>\nstream\nq /Im0 Do Q\nendstream\nendobj\n",
        6: b"6 0 obj\n<< /XObject << /Im0 10 0 R >> >>\nendobj\n",
        10: bad_image,
    }
    reader = PdfReader(BytesIO(_assemble_raw_pdf(objects)))

    report = reader.image_inventory()
    assert report.entries == []
    assert len(report.issues) == 1
    issue = report.issues[0]
    assert issue.kind == "content_undecodable"
    assert issue.page_number == 0
    assert issue.chain == ("/XObject", "/Im0")
    assert issue.reference == (10, 0)

    with pytest.raises(ImageInventoryError, match="content_undecodable"):
        reader.image_inventory(strict=True)


_MEMORY_CHILD = """
import resource, sys
from pypdf import PdfReader
path, mode = sys.argv[1], sys.argv[2]
reader = PdfReader(path)
assert len(reader.pages) == 40
if mode == "inventory":
    report = reader.image_inventory()
    assert len(report.entries) == 40
rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print(f"RSS={rss}")
"""


def test_document_inventory_extra_memory_within_budget(tmp_path: Path) -> None:
    """A ~32 MiB archive must not add more than 16 MiB of resident memory."""
    pdf_path = tmp_path / "contract-32MiB.pdf"
    writer = PdfWriter()
    for index in range(40):
        page = writer.add_blank_page(width=512, height=512)
        image = writer._add_object(
            _rgb_stream(
                ((index * 7) & 0xFF, (index * 13) & 0xFF, (index * 29) & 0xFF),
                width=512,
                height=512,
                tag=f"BIG-{index:04d}".encode(),
            )
        )
        page[NameObject("/Resources")] = _xobject_resources({"/Im0": image})
        page[NameObject("/Contents")] = writer._add_object(_content_stream(b"512 0 0 512 0 0 cm /Im0"))
    pdf_path.write_bytes(_write(writer))
    archive_mib = pdf_path.stat().st_size / (1024 * 1024)
    assert archive_mib >= 28, archive_mib

    def run(mode: str) -> int:
        completed = subprocess.run(
            [sys.executable, "-c", _MEMORY_CHILD, str(pdf_path), mode],
            check=True,
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": ""},
        )
        for line in completed.stdout.splitlines():
            if line.startswith("RSS="):
                value = int(line.split("=", 1)[1])
                # ru_maxrss is bytes on macOS, KiB on Linux.
                return value if sys.platform == "darwin" else value * 1024
        raise AssertionError(completed.stdout + completed.stderr)

    baseline_rss = run("base")
    inventory_rss = run("inventory")
    extra = inventory_rss - baseline_rss
    assert extra < 16 * 1024 * 1024, (
        f"inventory extra RSS={extra / 1024 / 1024:.1f} MiB "
        f"(baseline={baseline_rss / 1024 / 1024:.1f}, "
        f"inventory={inventory_rss / 1024 / 1024:.1f})"
    )
