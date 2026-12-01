"""Acceptance verification for site-scoped Mako template lookup.

Covers the task scenario: two sites in one process with same-named
skeleton (``base.mako``), same-named runtime-selected fragment
(``frag.mako``), same-named namespace (``widgets.mako``), and two
compiled-cache sources (in-process lookup collection and per-site
on-disk ``module_directory`` caches).

The interleaving is deterministic: site A's render is paused at the
resolution of its dynamic sub-template; the test then updates A's tree
to v2 and publishes generation 2, and fires site B's missing-file
request, before releasing A.  File-read tracing plus the rendered HTML
markers prove every level stayed on its own site/generation scope and
that same-named old cache entries never cross sites.
"""

import sys
from pathlib import Path

import pytest

_EXAMPLE_DIR = (
    Path(__file__).resolve().parents[1]
    / "examples"
    / "multisite_template_scope"
)
sys.path.insert(0, str(_EXAMPLE_DIR))

import multisite  # noqa: E402


@pytest.mark.parametrize("cache_source", ["memory", "disk"])
def test_acceptance_scenario_isolated_interleaving(cache_source, tmp_path):
    report = multisite.run_acceptance_scenario(
        cache_source=cache_source, work_dir=tmp_path, run_control=False
    )
    failures = [check for check in report.checks if not check.ok]
    assert not failures, (
        f"{cache_source} scenario failed:\n"
        + "\n".join(f"  FAIL {c.name}: {c.detail}" for c in failures)
        + "\n\n"
        + report.render_text()
    )


def test_acceptance_scenario_with_hazard_control(tmp_path):
    report = multisite.run_acceptance_scenario(
        cache_source="disk", work_dir=tmp_path, run_control=True
    )
    failures = [check for check in report.checks if not check.ok]
    assert not failures, "\n".join(
        f"  FAIL {c.name}: {c.detail}" for c in failures
    )


def test_naive_shared_disk_cache_cross_site_collision(tmp_path):
    """Control: sharing one module_directory across same-named URIs lets
    site B load site A's compiled template (the hazard the scope fixes)."""
    evidence = multisite.naive_shared_cache_leak_demo(tmp_path / "naive")
    assert evidence["cache_contains_a_marker"]
    assert evidence["b_output_leaks_a"]
    assert not evidence["b_output_keeps_b"]


def test_service_generation_pin_and_next_request(tmp_path):
    service = multisite.MultiSiteTemplateService(tmp_path / "svc", "disk")
    service.seed_site("site_a", "v1")
    scope_before = service.begin("site_a")

    # First request on gen-1.
    first = service.render(
        "site_a", "page.mako", data={"fragment": "frag.mako"}
    )
    assert "A-SKELETON-v1" in first.html
    assert "A-FRAG-v1" in first.html

    # Update + publish while holding the old scope; the pinned render
    # scope object still refers to generation 1.
    gen2 = service.update_site("site_a", "v2")
    assert gen2.number == 2
    assert scope_before.generation.number == 1

    # The already-pinned scope keeps v1 even after the update.
    pinned = scope_before.render(
        "page.mako", data={"fragment": "frag.mako"}
    )
    assert "A-SKELETON-v1" in pinned.html
    assert "A-FRAG-v1" in pinned.html
    assert "A-SKELETON-v2" not in pinned.html

    # A new request uses generation 2.
    following = service.render(
        "site_a", "page.mako", data={"fragment": "frag.mako"}
    )
    assert "A-SKELETON-v2" in following.html
    assert "A-FRAG-v2" in following.html
    assert "A-SKELETON-v1" not in following.html


def test_site_b_unaffected_by_site_a_update(tmp_path):
    service = multisite.MultiSiteTemplateService(tmp_path / "svc", "memory")
    service.seed_site("site_a", "v1")
    service.seed_site("site_b", "v1")
    service.update_site("site_a", "v2")

    b_html = service.render(
        "site_b", "page.mako", data={"fragment": "frag.mako"}
    ).html
    for token in ("B-PAGE-v1", "B-SKELETON-v1", "B-WIDGET-v1", "B-FRAG-v1"):
        assert token in b_html
    for token in ("A-PAGE", "A-SKELETON", "A-FRAG", "A-WIDGET"):
        assert token not in b_html
