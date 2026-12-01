import re
from pathlib import Path

import pytest

from readme_renderer import markdown, rst
from readme_renderer.manifest import (
    SCOPE_EXTERNAL,
    SCOPE_INTERNAL,
    LinkManifest,
    extract_links,
)

FIXTURES = Path(__file__).parent / "fixtures"

MD_SOURCE = "README.md"
RST_SOURCE = "README.rst"
INTERNAL_SOURCE = "diagnostics.rst"

MD_FIXTURE = FIXTURES / "test_GFM_manifest_links.md"
RST_FIXTURE = FIXTURES / "test_rst_manifest_links.rst"

# A source that must be retained for internal diagnostics: its address is
# visible in the rendered HTML but restricted from the external manifest.
INTERNAL_README = """\
Diagnostics
===========

Internal trace viewer: `diag <https://diag.internal.example.com/trace>`_.
"""
INTERNAL_ADDRESS = "https://diag.internal.example.com/trace"

# Links that cleaning removes, so they only exist in pre-clean results.
MD_PRE_CLEAN_ONLY = "ftp://files.example.com/md-only.txt"
RST_PRE_CLEAN_ONLY = "ftp://files.example.com/rst-only.txt"


def _hrefs(html: str) -> list[str]:
    """Independent href extraction, to reconcile against the manifest."""
    return re.findall(r'href="([^"]+)"', html)


def _render_rst_source(manifest: LinkManifest, source: str) -> str:
    html = rst.render(
        RST_FIXTURE.read_text(encoding="utf-8"),
        link_manifest=manifest,
        link_source=source,
    )
    assert html is not None
    return html


def _render_md_source(manifest: LinkManifest, source: str) -> str:
    html = markdown.render(
        MD_FIXTURE.read_text(encoding="utf-8"),
        link_manifest=manifest,
        link_source=source,
    )
    assert html is not None
    return html


def _render_internal_source(manifest: LinkManifest) -> str:
    html = rst.render(
        INTERNAL_README,
        link_manifest=manifest,
        link_source=INTERNAL_SOURCE,
    )
    assert html is not None
    return html


def test_rst_records_only_final_visible_links():
    manifest = LinkManifest()
    manifest.register_source(RST_SOURCE, SCOPE_EXTERNAL)

    html = _render_rst_source(manifest, RST_SOURCE)

    # The record reconciles with the published HTML.
    assert manifest.links(RST_SOURCE) == _hrefs(html)
    assert manifest.links(RST_SOURCE) == [
        "#user-content-manifest-links",
        "https://example.com/rst-guide",
        # The reference node was expanded at both use sites.
        "https://www.python.org/",
        "https://www.python.org/",
    ]
    # The ftp:// link only existed before cleaning.
    assert RST_PRE_CLEAN_ONLY not in html
    assert RST_PRE_CLEAN_ONLY not in manifest.links(RST_SOURCE)


def test_markdown_records_only_final_visible_links():
    pytest.importorskip("comrak")
    manifest = LinkManifest()
    manifest.register_source(MD_SOURCE, SCOPE_EXTERNAL)

    html = _render_md_source(manifest, MD_SOURCE)

    # The record reconciles with the published HTML.
    assert manifest.links(MD_SOURCE) == _hrefs(html)
    assert manifest.links(MD_SOURCE) == [
        "#user-content-manifest-links",
        "https://example.com/md-guide",
        # The reference definition was expanded at both use sites.
        "https://www.python.org/",
        "https://www.python.org/",
    ]
    # The ftp:// link only existed before cleaning.
    assert MD_PRE_CLEAN_ONLY not in html
    assert MD_PRE_CLEAN_ONLY not in manifest.links(MD_SOURCE)


def test_internal_source_is_retained_but_not_exported():
    manifest = LinkManifest()
    manifest.register_source(RST_SOURCE, SCOPE_EXTERNAL)
    manifest.register_source(INTERNAL_SOURCE, SCOPE_INTERNAL)

    _render_rst_source(manifest, RST_SOURCE)
    internal_html = _render_internal_source(manifest)

    # The internal identification record retains the restricted source,
    # reconciled with its actual HTML.
    assert INTERNAL_ADDRESS in internal_html
    assert manifest.links(INTERNAL_SOURCE) == _hrefs(internal_html)
    assert manifest.links(INTERNAL_SOURCE) == [
        "#user-content-diagnostics",
        INTERNAL_ADDRESS,
    ]

    # The external summary carries only the external source.
    assert manifest.external_summary() == {
        "#user-content-manifest-links": 1,
        "https://example.com/rst-guide": 1,
        "https://www.python.org/": 2,
    }
    assert INTERNAL_ADDRESS not in manifest.external_summary()


def test_external_summary_reconciles_with_published_html():
    pytest.importorskip("comrak")
    manifest = LinkManifest()
    manifest.register_source(MD_SOURCE, SCOPE_EXTERNAL)
    manifest.register_source(RST_SOURCE, SCOPE_EXTERNAL)
    manifest.register_source(INTERNAL_SOURCE, SCOPE_INTERNAL)

    html_by_source = {
        MD_SOURCE: _render_md_source(manifest, MD_SOURCE),
        RST_SOURCE: _render_rst_source(manifest, RST_SOURCE),
        INTERNAL_SOURCE: _render_internal_source(manifest),
    }

    # Every source's record reconciles with its published HTML.
    for source, html in html_by_source.items():
        assert manifest.links(source) == _hrefs(html)

    # The external manifest aggregates only the external sources, keeping
    # duplicate references to the same target in the counts.
    assert manifest.external_summary() == {
        "#user-content-manifest-links": 2,
        "https://example.com/md-guide": 1,
        "https://example.com/rst-guide": 1,
        "https://www.python.org/": 4,
    }
    assert INTERNAL_ADDRESS not in manifest.external_summary()


def test_unregistered_source_defaults_to_external():
    manifest = LinkManifest()

    html = rst.render(
        "See `example <https://example.com/>`_.",
        link_manifest=manifest,
        link_source="ad-hoc.rst",
    )

    assert manifest.links("ad-hoc.rst") == _hrefs(html)
    assert manifest.external_summary() == {"https://example.com/": 1}


def test_invalid_scope_rejected():
    manifest = LinkManifest()
    with pytest.raises(ValueError, match="invalid scope"):
        manifest.register_source("README.md", "restricted")


def test_extract_links_only_collects_anchor_hrefs():
    html = (
        '<p><img src="https://example.com/x.png" alt="x">'
        '<a href="https://example.com/" rel="nofollow">x</a></p>'
    )
    assert extract_links(html) == ["https://example.com/"]
