"""
Tests for the optional package source view.

The scenario builds two local search directories (plus a zip archive)
with a shared namespace, a zip-sourced normalized-name collision and a
manifest-less editable-style distribution.  Discovery order is swapped
and every observed file, evidence channel and mapping is checked.

These tests use only the standard library plus the package under test,
so they run in the feedback virtual environment whose Python lacks the
stdlib ``test`` package that the older fixture-based tests rely on.
"""

from __future__ import annotations

import json
import pathlib

import pytest

import importlib_metadata as im

from . import source_view_scenario as scenario


def _build(tmp_path):
    return scenario.build_scenario(tmp_path / 'inventory')


@pytest.mark.parametrize('order', ['ab', 'ba'])
def test_source_view_reports_all_evidence_states(tmp_path, order):
    built = _build(tmp_path)
    report = im.packages_distributions_sources(built.locations(order))

    failures = scenario.check_report(report, built, order)
    assert failures == [], '\n'.join(failures)


def test_swapping_directory_order_only_changes_discovery_order(tmp_path):
    built = _build(tmp_path)
    report_ab = im.packages_distributions_sources(built.locations('ab'))
    report_ba = im.packages_distributions_sources(built.locations('ba'))

    failures_ab = scenario.check_report(report_ab, built, 'ab')
    failures_ba = scenario.check_report(report_ba, built, 'ba')
    assert failures_ab == [], '\n'.join(failures_ab)
    assert failures_ba == [], '\n'.join(failures_ba)

    # The actual files and adopted evidence are independent of order.
    assert scenario.report_fingerprint(report_ab) == scenario.report_fingerprint(
        report_ba
    )

    # Only the ordering of the shared namespace contributors flips.
    assert report_ab['sourceview_ns'] == ['sv-ns-alpha', 'sv-ns-beta']
    assert report_ba['sourceview_ns'] == ['sv-ns-beta', 'sv-ns-alpha']

    # The normalized collision keeps both physical sources in both orders.
    assert report_ab['sv_dup_pkg'] == ['Sv_Dup_Pkg', 'sv-dup-pkg']
    assert report_ba['sv_dup_pkg'] == ['Sv_Dup_Pkg', 'sv-dup-pkg']


@pytest.mark.parametrize('order', ['ab', 'ba'])
def test_legacy_packages_distributions_keeps_working(tmp_path, order):
    built = _build(tmp_path)
    failures = scenario.check_legacy_api(built, order)
    assert failures == [], '\n'.join(failures)


def test_legacy_mapping_matches_default_source_report():
    legacy = im.packages_distributions()
    report = im.packages_distributions_sources()

    assert isinstance(legacy, dict)
    assert isinstance(report, im.PackageSourceReport)
    assert report.mapping == legacy
    flagged = im.packages_distributions(sources=True)
    assert isinstance(flagged, im.PackageSourceReport)
    assert flagged.mapping == legacy


def test_report_json_is_round_trippable(tmp_path):
    built = _build(tmp_path)
    report = im.packages_distributions_sources(built.locations('ab'))

    encoded = report.to_json()
    decoded = json.loads(encoded)
    assert decoded['mapping']['sourceview_ns'] == ['sv-ns-alpha', 'sv-ns-beta']
    assert len(decoded['candidates']) == 5
    evidence_by_dist = {
        candidate['distribution']: candidate['evidence']
        for candidate in decoded['candidates']
    }
    assert evidence_by_dist['sv-ns-alpha'] == 'declared'
    assert evidence_by_dist['sv-ns-beta'] == 'inferred'
    assert evidence_by_dist['Sv_Dup_Pkg'] == 'inferred'
    assert evidence_by_dist['sv-dup-pkg'] == 'declared'
    assert evidence_by_dist['sv-editable-one'] == 'missing'


def test_report_render_mentions_each_source_kind(tmp_path):
    built = _build(tmp_path)
    report = im.packages_distributions_sources(built.locations('ab'))
    rendered = str(report)

    assert 'Package source inventory' in rendered
    assert 'declared' in rendered
    assert 'inferred' in rendered
    assert 'missing' in rendered
    assert 'search_a' in rendered and 'search_b' in rendered
    assert scenario.DUP_ARCHIVE in rendered
    assert 'sv-editable-one' in rendered
    assert 'no names claimed' in rendered


def test_diagnose_source_cli(tmp_path, capsys):
    built = _build(tmp_path)
    from importlib_metadata import diagnose

    exit_code = diagnose.main(['--sources', *built.locations('ab')])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert 'Package source inventory' in captured.out
    assert 'sourceview_ns' in captured.out
    assert 'sv-editable-one' in captured.out


def _committed_scenario() -> scenario.Scenario:
    root = pathlib.Path(__file__).resolve().parent / 'data' / 'source_view'
    return scenario.Scenario(
        root=root,
        first_dir=root / 'search_a',
        second_dir=root / 'search_b',
        archive=root / 'search_b' / scenario.DUP_ARCHIVE,
    )


@pytest.mark.parametrize('order', ['ab', 'ba'])
def test_committed_fixture_tree_matches_acceptance(order):
    """The prepared two-directory tree under tests/data is itself valid."""
    built = _committed_scenario()
    assert built.first_dir.is_dir()
    assert built.second_dir.is_dir()
    assert built.archive.is_file()

    report = im.packages_distributions_sources(built.locations(order))
    failures = scenario.check_report(report, built, order)
    assert failures == [], '\n'.join(failures)

    legacy_failures = scenario.check_legacy_api(built, order)
    assert legacy_failures == [], '\n'.join(legacy_failures)
