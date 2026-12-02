"""Independent verification: reopen templates and deliveries and inspect the
real OPC structure (parts, content types, relationships) plus every core
property value, then reconcile against the service's provenance records."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path

from docx.oxml import parse_xml

from .service import CORE_PART_NAME, DATE_FIELDS, TEXT_FIELDS

CORE_CONTENT_TYPE = "application/vnd.openxmlformats-package.core-properties+xml"
CORE_REL_TYPE = (
    "http://schemas.openxmlformats.org/package/2006/relationships/"
    "metadata/core-properties"
)


def inspect_docx(path: Path) -> dict:
    """OPC-level facts about one .docx file, derived only from its bytes."""
    path = Path(path)
    with zipfile.ZipFile(path) as package:
        names = package.namelist()
        has_part = CORE_PART_NAME in names
        content_types = package.read("[Content_Types].xml").decode("utf-8")
        rels_xml = package.read("_rels/.rels").decode("utf-8")
        props = {}
        if has_part:
            element = parse_xml(package.read(CORE_PART_NAME))
            props = _read_props(element)
    return {
        "path": str(path),
        "has_core_part": has_part,
        "has_content_type_override": (
            f'PartName="/{CORE_PART_NAME}"' in content_types
            and CORE_CONTENT_TYPE in content_types
        ),
        "has_package_relationship": CORE_REL_TYPE in rels_xml,
        "props": props,
    }


def _read_props(element) -> dict:
    ns = {
        "dc": "http://purl.org/dc/elements/1.1/",
        "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
        "dcterms": "http://purl.org/dc/terms/",
    }
    tag_of = {
        "title": "dc:title",
        "subject": "dc:subject",
        "author": "dc:creator",
        "keywords": "cp:keywords",
        "category": "cp:category",
        "comments": "dc:description",
        "language": "dc:language",
        "identifier": "dc:identifier",
        "content_status": "cp:contentStatus",
        "version": "cp:version",
        "last_modified_by": "cp:lastModifiedBy",
        "revision": "cp:revision",
        "created": "dcterms:created",
        "modified": "dcterms:modified",
    }
    props = {}
    for field_name, qualified in tag_of.items():
        prefix, local = qualified.split(":")
        found = element.find(f"{{{ns[prefix]}}}{local}")
        if found is not None and found.text not in (None, ""):
            props[field_name] = found.text
    return props


def reconcile(inspection: dict, provenance: dict, problems: list, label: str) -> None:
    """Check that every emitted field matches its recorded provenance and
    that the OPC structure is internally consistent."""
    where = f"{label} ({inspection['path']})"
    if inspection["has_core_part"]:
        if not inspection["has_content_type_override"]:
            problems.append(f"{where}: part present but content-type override missing")
        if not inspection["has_package_relationship"]:
            problems.append(f"{where}: part present but package relationship missing")
    else:
        problems.append(f"{where}: delivery lost its core-properties part")
        return

    props = inspection["props"]
    for field_name, record in provenance["fields"].items():
        expected = record["value"]
        actual = props.get(field_name)
        if field_name in DATE_FIELDS:
            actual = _normalize_w3cdtf(actual)
            expected = _normalize_w3cdtf(expected)
        elif field_name == "revision":
            actual = int(actual) if actual is not None else None
            expected = int(expected)
        if record["source"] == "service-explicit-empty":
            if actual not in (None, ""):
                problems.append(f"{where}: {field_name} should be empty, found {actual!r}")
            continue
        if actual != expected:
            problems.append(
                f"{where}: {field_name} manifest={expected!r} file={actual!r}"
            )


def _normalize_w3cdtf(value):
    if value is None:
        return None
    text = str(value).strip()
    match = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", text)
    return match.group(1) if match else text
