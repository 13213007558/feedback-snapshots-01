"""Build the two small registered templates used by the scenario.

- ``tpl_with_props.docx`` carries a real ``/docProps/core.xml`` part with
  explicit, recognizable values and historical timestamps.
- ``tpl_no_props.docx`` has the core-properties part physically removed:
  no part, no content-type override, no package relationship.
"""

from __future__ import annotations

import datetime as dt
import re
import shutil
import zipfile
from pathlib import Path

import docx

CORE_PART = "docProps/core.xml"
CORE_CONTENT_TYPE = "application/vnd.openxmlformats-package.core-properties+xml"
CORE_REL_TYPE = "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties"

TEMPLATE_CREATED = dt.datetime(2001, 2, 3, 4, 5, 6, tzinfo=dt.timezone.utc)
TEMPLATE_MODIFIED = dt.datetime(2001, 2, 4, 5, 6, 7, tzinfo=dt.timezone.utc)

TEMPLATE_VALUES = {
    "title": "Template Title A",
    "author": "Template Author",
    "last_modified_by": "Template Editor",
    "keywords": "template;review",
    "category": "template-category",
    "language": "zh-CN",
    "revision": 7,
    "created": TEMPLATE_CREATED,
    "modified": TEMPLATE_MODIFIED,
}


def build_templates(directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    with_props = directory / "tpl_with_props.docx"
    no_props = directory / "tpl_no_props.docx"

    document = docx.Document()
    document.add_paragraph("review copy body")
    core = document.core_properties
    for field_name, value in TEMPLATE_VALUES.items():
        setattr(core, field_name, value)
    document.save(with_props)

    shutil.copyfile(with_props, no_props)
    _strip_core_properties_part(no_props)
    return with_props, no_props


def _strip_core_properties_part(path: Path) -> None:
    """Rewrite the package without the core-properties part, its content-type
    override, and its package-level relationship."""
    source = zipfile.ZipFile(path)
    names = source.namelist()
    items = {name: source.read(name) for name in names}
    infos = {info.filename: info for info in source.infolist()}
    source.close()

    items.pop(CORE_PART)

    content_types = items["[Content_Types].xml"].decode("utf-8")
    override = (
        '<Override PartName="/docProps/core.xml" '
        'ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
    )
    assert override in content_types
    items["[Content_Types].xml"] = content_types.replace(override, "").encode("utf-8")

    rels = items["_rels/.rels"].decode("utf-8")
    match = re.search(r'<Relationship [^>]*' + re.escape(CORE_REL_TYPE) + r'[^>]*/>', rels)
    assert match, rels
    items["_rels/.rels"] = (rels[: match.start()] + rels[match.end() :]).encode("utf-8")

    tmp = path.with_suffix(".tmp")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as target:
        for name, data in items.items():
            target.writestr(infos[name], data)
    tmp.replace(path)
