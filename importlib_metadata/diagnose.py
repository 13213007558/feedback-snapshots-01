import argparse
import sys

from . import Distribution, MetadataNotFound, packages_distributions_sources


def describe(dist: Distribution) -> str:
    """
    Describe the distribution by name, or by location when the
    distribution is too invalid to name itself.

    >>> describe(Distribution.at('missing-1.0.dist-info'))
    'missing-1.0.dist-info (no metadata)'
    """
    try:
        return dist.name
    except MetadataNotFound:
        return f'{dist} (no metadata)'
    except KeyError:
        return f'{dist} (metadata without a name)'


def inspect(path):
    print("Inspecting", path)
    dists = list(Distribution.discover(path=[path]))
    if not dists:
        return
    print("Found", len(dists), "packages:", end=' ')
    print(', '.join(map(describe, dists)))


def source_report(paths=None) -> str:
    """
    Render the optional package source view for ``paths`` (defaults to
    the current environment).  The report separates explicit
    ``top_level.txt`` registration, manifest path inference and missing
    evidence, and keeps the full package-to-distribution mapping.
    """
    return packages_distributions_sources(paths).format()


def run():
    for path in sys.path:
        inspect(path)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog='python -m importlib_metadata.diagnose',
        description='Inspect discovered distributions and their metadata.',
    )
    parser.add_argument(
        '--sources',
        action='store_true',
        help='print the package source/evidence view instead of the plain listing',
    )
    parser.add_argument(
        'paths',
        nargs='*',
        help='search directories or zip/egg/wheel archives (defaults to sys.path)',
    )
    args = parser.parse_args(argv)

    if args.sources:
        print(source_report(args.paths or None))
        return 0

    if args.paths:
        for path in args.paths:
            inspect(path)
        return 0

    run()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
