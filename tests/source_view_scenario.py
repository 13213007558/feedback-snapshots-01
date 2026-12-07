"""
Shared fixture scenario for the optional package source view.

The scenario prepares two local search directories and one zip-backed
distribution that exercise every provenance the source view distinguishes:

``search_a/``
    ``sourceview_ns/alpha.py``
        Shared namespace fragment contributed by ``sv-ns-alpha``.
    ``sv_ns_alpha-1.0.dist-info/``
        ``top_level.txt`` explicitly registers ``sourceview_ns``
        (evidence ``declared``); ``RECORD`` also lists the fragment.
    ``Sv_Dup_Pkg-1.0.dist-info/`` + ``sv_dup_pkg/__init__.py``
        Directory-backed candidate whose top-level name is inferred from
        ``RECORD`` (evidence ``inferred``).  Its distribution name
        normalizes to ``sv_dup_pkg``.
    ``sv_editable_one-0.9.dist-info/``
        Editable-style metadata (``direct_url.json``) with neither
        ``top_level.txt`` nor any file manifest (evidence
        ``missing``).
    ``sv_editable_one/``
        A real directory named after the manifest-less distribution.
        It is a deliberate decoy: the inventory must not infer the
        distribution's modules from this directory name.

``search_b/``
    ``sourceview_ns/beta.py``
        Second fragment of the same shared namespace, contributed by
        ``sv-ns-beta``; this distribution has no ``top_level.txt`` and
        ``sourceview_ns`` is inferred from its ``RECORD``.
    ``sv_dup_pkg-2.0-py3-none-any.whl``
        Zip/archive-backed candidate whose metadata name ``sv-dup-pkg``
        normalizes to the same ``sv_dup_pkg`` as the directory copy in
        ``search_a`` -- a different physical source that must be retained
        instead of deduplicated by normalized distribution name.  The
        archive ships its own ``top_level.txt``.

Importing this module builds nothing; call :func:`build_scenario`.
The module depends only on the standard library so the scenario can be
driven by the repository test suite or by ``verify_source_view.py`` in
the feedback virtual environment (whose Python lacks the stdlib ``test``
package).
"""

from __future__ import annotations

import json
import pathlib
import sys
import zipfile
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass

import importlib_metadata as im

SHARED_PACKAGE = 'sourceview_ns'

ALPHA_DIST = 'sv-ns-alpha'
ALPHA_INFO = 'sv_ns_alpha-1.0.dist-info'
ALPHA_VERSION = '1.0.0'

BETA_DIST = 'sv-ns-beta'
BETA_INFO = 'sv_ns_beta-2.0.dist-info'
BETA_VERSION = '2.0.0'

DUP_DIR_DIST = 'Sv_Dup_Pkg'
DUP_DIR_INFO = 'Sv_Dup_Pkg-1.0.dist-info'
DUP_DIR_VERSION = '1.0.0'

DUP_ZIP_DIST = 'sv-dup-pkg'
DUP_ZIP_INFO = 'sv_dup_pkg-2.0.dist-info'
DUP_ZIP_VERSION = '2.0.0'
DUP_ARCHIVE = 'sv_dup_pkg-2.0-py3-none-any.whl'

DUP_PACKAGE = 'sv_dup_pkg'
DUP_NORMALIZED = 'sv_dup_pkg'

MISSING_DIST = 'sv-editable-one'
MISSING_INFO = 'sv_editable_one-0.9.dist-info'
MISSING_VERSION = '0.9.0'
MISSING_MODULE_DIR = 'sv_editable_one'

ALL_BUSINESS_MODULES = (
    SHARED_PACKAGE,
    DUP_PACKAGE,
    MISSING_MODULE_DIR,
)


@dataclass(frozen=True)
class Scenario:
    """The prepared on-disk layout and its ordered search locations."""

    root: pathlib.Path
    first_dir: pathlib.Path
    second_dir: pathlib.Path
    archive: pathlib.Path

    def locations(self, order: str = 'ab') -> list[str]:
        """
        Return discovery locations for ``order``.

        ``'ab'`` searches ``search_a`` before ``search_b``; ``'ba'``
        swaps the two directories.  The zip archive is a search
        location in its own right (the supported way to present
        zip metadata to ``importlib_metadata``, as in the repository's
        wheel fixtures) and keeps its position after both directories.
        """
        directories = [self.first_dir, self.second_dir]
        if order == 'ba':
            directories.reverse()
        return [*(str(directory) for directory in directories), str(self.archive)]


def _write(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content.lstrip(), encoding='utf-8')


def _metadata(name: str, version: str) -> str:
    return 'Metadata-Version: 2.1\n' f'Name: {name}\n' f'Version: {version}\n'


def build_scenario(root: str | pathlib.Path) -> Scenario:
    """Create the two search directories and the zip archive under ``root``."""
    root = pathlib.Path(root)
    first = root / 'search_a'
    second = root / 'search_b'
    first.mkdir(parents=True, exist_ok=True)
    second.mkdir(parents=True, exist_ok=True)

    _write(first / SHARED_PACKAGE / 'alpha.py', 'SV_NS_ALPHA = "alpha-contribution"\n')
    _write(first / ALPHA_INFO / 'METADATA', _metadata(ALPHA_DIST, ALPHA_VERSION))
    _write(first / ALPHA_INFO / 'top_level.txt', f'{SHARED_PACKAGE}\n')
    _write(
        first / ALPHA_INFO / 'RECORD',
        '\n'.join([
            f'{SHARED_PACKAGE}/alpha.py,,',
            f'{ALPHA_INFO}/METADATA,,',
            f'{ALPHA_INFO}/top_level.txt,,',
            f'{ALPHA_INFO}/RECORD,,',
            '',
        ]),
    )

    _write(first / DUP_DIR_INFO / 'METADATA', _metadata(DUP_DIR_DIST, DUP_DIR_VERSION))
    _write(
        first / DUP_DIR_INFO / 'RECORD',
        '\n'.join([
            f'{DUP_PACKAGE}/__init__.py,,',
            f'{DUP_DIR_INFO}/METADATA,,',
            f'{DUP_DIR_INFO}/RECORD,,',
            '',
        ]),
    )
    _write(first / DUP_PACKAGE / '__init__.py', 'SOURCE = "directory"\n')

    _write(first / MISSING_INFO / 'METADATA', _metadata(MISSING_DIST, MISSING_VERSION))
    _write(
        first / MISSING_INFO / 'direct_url.json',
        json.dumps({
            'url': f'file://{first / MISSING_MODULE_DIR}',
            'dir_info': {'editable': True},
        })
        + '\n',
    )
    _write(
        first / MISSING_MODULE_DIR / '__init__.py',
        '# Decoy directory: the name matches the distribution but no\n'
        '# top_level.txt or RECORD proves that this distribution provides it.\n'
        'EDITABLE_GHOST = True\n',
    )

    _write(second / SHARED_PACKAGE / 'beta.py', 'SV_NS_BETA = "beta-contribution"\n')
    _write(second / BETA_INFO / 'METADATA', _metadata(BETA_DIST, BETA_VERSION))
    _write(
        second / BETA_INFO / 'RECORD',
        '\n'.join([
            f'{SHARED_PACKAGE}/beta.py,,',
            f'{BETA_INFO}/METADATA,,',
            f'{BETA_INFO}/RECORD,,',
            '',
        ]),
    )

    archive = second / DUP_ARCHIVE
    with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as wheel:
        wheel.writestr(f'{DUP_PACKAGE}/__init__.py', 'SOURCE = "zip"\n')
        wheel.writestr(
            f'{DUP_ZIP_INFO}/METADATA', _metadata(DUP_ZIP_DIST, DUP_ZIP_VERSION)
        )
        wheel.writestr(f'{DUP_ZIP_INFO}/top_level.txt', f'{DUP_PACKAGE}\n')
        wheel.writestr(
            f'{DUP_ZIP_INFO}/RECORD',
            '\n'.join([
                f'{DUP_PACKAGE}/__init__.py,,',
                f'{DUP_ZIP_INFO}/METADATA,,',
                f'{DUP_ZIP_INFO}/top_level.txt,,',
                f'{DUP_ZIP_INFO}/RECORD,,',
                '',
            ]),
        )

    return Scenario(
        root=root,
        first_dir=first,
        second_dir=second,
        archive=archive,
    )


def report_fingerprint(report: im.PackageSourceReport) -> list:
    """Order-independent summary used to compare the two directory orders."""
    return sorted(
        (
            candidate.distribution,
            candidate.evidence,
            candidate.normalized_name,
            candidate.origin_kind,
            candidate.location,
            candidate.declared,
            candidate.inferred,
            tuple(
                (entry.package, entry.evidence, entry.files)
                for entry in candidate.packages
            ),
            candidate.error,
        )
        for candidate in report.candidates
    )


def check_report(
    report: im.PackageSourceReport, scenario: Scenario, order: str
) -> list[str]:
    """
    Assert every acceptance invariant for one discovery order.

    Returns a list of human-readable failures (empty means the order
    passes).  Shared by the pytest module and the standalone verifier.
    """
    failures: list[str] = []

    def expect(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    expect(isinstance(report, Mapping), 'PackageSourceReport must behave as a Mapping')
    expect(len(report) == len(report.mapping), 'report mapping length mismatch')
    expect(
        report[SHARED_PACKAGE] == report.mapping[SHARED_PACKAGE],
        'report indexing must mirror .mapping',
    )

    candidates = {candidate.distribution: candidate for candidate in report.candidates}
    expect(
        len(report.candidates) == 5,
        'expected five distribution candidates '
        f'(alpha, directory-dup, missing, beta, zip-dup), got '
        f'{len(report.candidates)}: {list(candidates)}',
    )
    expect(
        set(candidates)
        == {ALPHA_DIST, BETA_DIST, DUP_DIR_DIST, DUP_ZIP_DIST, MISSING_DIST},
        f'unexpected candidate distributions: {sorted(candidates)}',
    )

    shared_order = report.mapping.get(SHARED_PACKAGE, [])
    expected_shared = (
        [ALPHA_DIST, BETA_DIST] if order == 'ab' else [BETA_DIST, ALPHA_DIST]
    )
    expect(
        shared_order == expected_shared,
        f'{order}: shared namespace mapping order {shared_order!r} != {expected_shared!r}',
    )
    expect(
        set(shared_order) == {ALPHA_DIST, BETA_DIST},
        f'{order}: shared namespace must keep both contributors: {shared_order}',
    )

    dup_order = report.mapping.get(DUP_PACKAGE, [])
    expect(
        dup_order == [DUP_DIR_DIST, DUP_ZIP_DIST],
        f'{order}: normalized-collision mapping must retain both sources '
        f'in discovery order, got {dup_order!r}',
    )
    colliding = [
        candidate
        for candidate in report.candidates
        if candidate.normalized_name == DUP_NORMALIZED
    ]
    expect(
        len(colliding) == 2
        and {candidate.origin_kind for candidate in colliding}
        == {'directory', 'archive'},
        f'{order}: the normalized-name collision must yield two distinct '
        f'sources, got {[(c.distribution, c.origin_kind) for c in colliding]}',
    )

    expect(
        MISSING_MODULE_DIR not in report.mapping,
        f'{order}: the decoy directory {MISSING_MODULE_DIR!r} must not be '
        'reported as a provided top-level package',
    )
    expect(
        not any(entry.package == MISSING_MODULE_DIR for entry in report.entries),
        f'{order}: no evidence record may claim the decoy directory name',
    )

    alpha = candidates.get(ALPHA_DIST)
    if alpha is not None:
        expect(
            alpha.evidence == im.SOURCE_DECLARED,
            f'alpha evidence should be declared, got {alpha.evidence}',
        )
        expect(
            alpha.declared == (SHARED_PACKAGE,),
            f'alpha declared names: {alpha.declared}',
        )
        alpha_entry = next(
            (entry for entry in alpha.packages if entry.package == SHARED_PACKAGE),
            None,
        )
        expect(
            alpha_entry is not None and alpha_entry.evidence == im.SOURCE_DECLARED,
            'alpha must carry a declared shared_ns association',
        )
        expect(
            alpha_entry is not None
            and any(
                ALPHA_INFO in file and file.endswith('top_level.txt')
                for file in alpha_entry.files
            ),
            f'alpha declared evidence must point at its top_level.txt: '
            f'{alpha_entry.files if alpha_entry else None}',
        )
        expect(
            alpha_entry is not None
            and all(pathlib.Path(file).exists() for file in alpha_entry.files),
            'alpha top_level.txt evidence file must exist on disk',
        )

    beta = candidates.get(BETA_DIST)
    if beta is not None:
        expect(
            beta.evidence == im.SOURCE_INFERRED,
            f'beta evidence should be inferred, got {beta.evidence}',
        )
        expect(
            beta.declared == (), f'beta must have no declared names: {beta.declared}'
        )
        expect(
            beta.inferred == (SHARED_PACKAGE,),
            f'beta inferred names: {beta.inferred}',
        )
        beta_entry = next(
            (entry for entry in beta.packages if entry.package == SHARED_PACKAGE),
            None,
        )
        expect(
            beta_entry is not None
            and any(
                file.endswith(f'search_b/{SHARED_PACKAGE}/beta.py')
                for file in beta_entry.files
            ),
            f'beta inferred evidence must name the actual beta.py file: '
            f'{beta_entry.files if beta_entry else None}',
        )
        expect(
            (scenario.second_dir / SHARED_PACKAGE / 'beta.py').is_file(),
            'the prepared beta.py fragment must exist',
        )

    dup_dir = candidates.get(DUP_DIR_DIST)
    if dup_dir is not None:
        expect(
            dup_dir.evidence == im.SOURCE_INFERRED,
            f'directory dup evidence should be inferred, got {dup_dir.evidence}',
        )
        expect(
            dup_dir.origin_kind == im.SOURCE_ORIGIN_DIRECTORY,
            f'directory dup origin kind: {dup_dir.origin_kind}',
        )
        expect(
            dup_dir.origin == str(scenario.first_dir),
            f'directory dup origin {dup_dir.origin!r} != {scenario.first_dir!r}',
        )
        dup_entry = next(
            (entry for entry in dup_dir.packages if entry.package == DUP_PACKAGE),
            None,
        )
        expect(
            dup_entry is not None
            and any(
                'search_a' in file and file.endswith(f'{DUP_PACKAGE}/__init__.py')
                for file in dup_entry.files
            ),
            f'directory dup evidence must resolve its real __init__.py: '
            f'{dup_entry.files if dup_entry else None}',
        )

    dup_zip = candidates.get(DUP_ZIP_DIST)
    if dup_zip is not None:
        expect(
            dup_zip.evidence == im.SOURCE_DECLARED,
            f'zip dup evidence should be declared via archive top_level.txt, '
            f'got {dup_zip.evidence}',
        )
        expect(
            dup_zip.origin_kind == im.SOURCE_ORIGIN_ARCHIVE,
            f'zip dup origin kind: {dup_zip.origin_kind}',
        )
        expect(
            pathlib.Path(dup_zip.origin) == scenario.archive,
            f'zip dup origin {dup_zip.origin!r} != archive {scenario.archive!r}',
        )
        zip_entry = next(
            (entry for entry in dup_zip.packages if entry.package == DUP_PACKAGE),
            None,
        )
        expect(
            zip_entry is not None
            and any(
                DUP_ARCHIVE in file and f'{DUP_ZIP_INFO}/top_level.txt' in file
                for file in zip_entry.files
            ),
            f'zip declared evidence must point inside the wheel: '
            f'{zip_entry.files if zip_entry else None}',
        )
        with zipfile.ZipFile(scenario.archive) as wheel:
            archive_names = set(wheel.namelist())
        expect(
            f'{DUP_ZIP_INFO}/top_level.txt' in archive_names,
            'wheel must contain its top_level.txt member',
        )
        expect(
            f'{DUP_PACKAGE}/__init__.py' in archive_names,
            'wheel must contain the dup package module',
        )

    missing = candidates.get(MISSING_DIST)
    if missing is not None:
        expect(
            missing.evidence == im.SOURCE_MISSING,
            f'manifest-less dist must be missing evidence, got {missing.evidence}',
        )
        expect(
            missing.packages == (), 'missing-evidence candidate must claim no packages'
        )
        expect(
            missing.declared == () and missing.inferred == (),
            'missing-evidence candidate must have no name lists',
        )
        expect(
            missing in report.missing,
            'missing candidate must be listed in report.missing',
        )
        expect(
            missing.origin_kind == im.SOURCE_ORIGIN_DIRECTORY,
            f'missing dist origin kind: {missing.origin_kind}',
        )
        expect(
            MISSING_INFO in missing.location,
            f'missing candidate location should name its dist-info: {missing.location}',
        )

    payload = report.to_dict()
    expect(
        payload['mapping'][SHARED_PACKAGE] == shared_order,
        'to_dict mapping must match the report mapping',
    )
    json_roundtrip = json.dumps(payload, ensure_ascii=False)
    expect(
        isinstance(json.loads(json_roundtrip), dict), 'report must serialize to JSON'
    )

    for module_name in ALL_BUSINESS_MODULES:
        expect(
            module_name not in sys.modules,
            f'the inventory must not import business package {module_name!r}',
        )

    return failures


def check_legacy_api(scenario: Scenario, order: str) -> list[str]:
    """
    Exercise the untouched ``packages_distributions()`` consumer path
    with the scenario locations on ``sys.path`` in the given order.
    """
    failures: list[str] = []

    def expect(condition: bool, message: str) -> None:
        if not condition:
            failures.append(message)

    locations = scenario.locations(order)
    added = [location for location in locations if location not in sys.path]
    sys.path[:0] = added
    try:
        im.MetadataPathFinder.invalidate_caches()
        legacy = im.packages_distributions()
        expect(
            isinstance(legacy, dict), 'packages_distributions must still return a dict'
        )

        shared_order = legacy.get(SHARED_PACKAGE, [])
        expected_shared = (
            [ALPHA_DIST, BETA_DIST] if order == 'ab' else [BETA_DIST, ALPHA_DIST]
        )
        expect(
            shared_order == expected_shared,
            f'legacy {order}: shared mapping {shared_order!r} != {expected_shared!r}',
        )
        dup = legacy.get(DUP_PACKAGE, [])
        expect(
            set(dup) == {DUP_DIR_DIST, DUP_ZIP_DIST},
            f'legacy mapping must keep both normalized-equal sources: {dup!r}',
        )
        expect(
            MISSING_MODULE_DIR not in legacy,
            'legacy packages_distributions must not guess the decoy directory',
        )

        flagged = im.packages_distributions(sources=True)
        expect(
            isinstance(flagged, im.PackageSourceReport),
            'packages_distributions(sources=True) must return a PackageSourceReport',
        )
    finally:
        for location in reversed(added):
            with suppress(ValueError):
                sys.path.remove(location)
        im.MetadataPathFinder.invalidate_caches()

    return failures
