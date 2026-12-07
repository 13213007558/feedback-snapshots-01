#!/usr/bin/env python3
"""
End-to-end acceptance verification for the optional package source view.

This is the reproducible, dependency-free check for the task scenario:
it prepares two local search directories (``search_a`` and ``search_b``)
plus a zip wheel inside ``search_b``, runs
``importlib_metadata.packages_distributions_sources`` in both directory
orders, and verifies:

* the files actually found behind each inference (including zip members);
* the adopted evidence channel per distribution (declared / inferred /
  missing);
* the package -> distribution mappings, including the shared namespace
  and the normalized-name collision with different physical sources;
* that the legacy ``packages_distributions()`` consumption still works;
* that a manifest-less editable-style distribution never gets module
  names guessed from a matching directory name;
* that no business package is imported while building the inventory.

Run with the project virtualenv::

    .venv/bin/python verify_source_view.py
    .venv/bin/python verify_source_view.py --root /tmp/source-view-demo --json-out report.json

Exit status is 0 only when every check passes.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import tempfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import importlib_metadata as im  # noqa: E402
from tests import source_view_scenario as scenario  # noqa: E402


def run(root: pathlib.Path, json_out: pathlib.Path | None) -> int:
    built = scenario.build_scenario(root)
    print('Prepared source-view scenario under:', built.root)
    print('  search directory 1:', built.first_dir)
    print('  search directory 2:', built.second_dir)
    print('  zip archive      :', built.archive)

    all_failures: list[str] = []
    reports: dict[str, im.PackageSourceReport] = {}

    for order in ('ab', 'ba'):
        locations = built.locations(order)
        im.MetadataPathFinder.invalidate_caches()
        report = im.packages_distributions_sources(locations)
        reports[order] = report

        print('\n' + '=' * 78)
        print(f'Discovery order {order}:')
        for index, location in enumerate(locations, start=1):
            print(f'  {index}. {location}')
        print('-' * 78)
        print(report.format())

        failures = scenario.check_report(report, built, order)
        all_failures.extend(f'[{order}] {failure}' for failure in failures)

        legacy_failures = scenario.check_legacy_api(built, order)
        all_failures.extend(
            f'[legacy-{order}] {failure}' for failure in legacy_failures
        )

    if scenario.report_fingerprint(reports['ab']) != scenario.report_fingerprint(
        reports['ba']
    ):
        all_failures.append(
            'fingerprint mismatch: found files/evidence differ after swapping directory order'
        )

    if json_out is not None:
        payload = {
            'root': str(built.root),
            'orders': {
                order: {
                    'locations': built.locations(order),
                    'report': reports[order].to_dict(),
                }
                for order in ('ab', 'ba')
            },
        }
        json_out.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + '\n', encoding='utf-8'
        )
        print('\nJSON report written to:', json_out)

    print('\n' + '=' * 78)
    if all_failures:
        print(f'VERIFICATION FAILED: {len(all_failures)} check(s) failed')
        for failure in all_failures:
            print('  FAIL:', failure)
        print('\n结论：来源视图验收未通过，见上述 FAIL 项。')
        return 1

    print('ALL ACCEPTANCE CHECKS PASSED')
    print(
        '结论：两个搜索目录交换顺序后，实际查到的文件与采用的证据来源一致；'
        '共享命名空间保留双发行包映射且顺序随目录交换；'
        '规范化同名的目录与 zip 两个来源均保留；'
        '缺少文件清单的 editable 分发标记为证据缺失且未按目录名猜测模块；'
        'packages_distributions() 原有消费方式保持可用；盘点过程未导入业务包。'
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        '--root',
        type=pathlib.Path,
        default=None,
        help='directory in which to prepare the two search directories '
        '(default: a fresh directory under $TMPDIR)',
    )
    parser.add_argument(
        '--json-out',
        type=pathlib.Path,
        default=None,
        help='write the full two-order JSON report to this path',
    )
    args = parser.parse_args(argv)

    root = args.root or pathlib.Path(
        tempfile.mkdtemp(
            prefix='im-source-view-', dir=__import__('os').environ.get('TMPDIR') or None
        )
    )
    return run(root, args.json_out)


if __name__ == '__main__':
    raise SystemExit(main())
