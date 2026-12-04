"""Reproducible attribution diagnostic.

Discovers the distributions in env/ with this repo's importlib_metadata,
then for every declared file resolves the real path on disk and, where
the packaging record carries a hash (dist-info RECORD), verifies the
actual bytes. Every conclusion is labeled by evidence strength:

  hash-verified   metadata declaration + real-file hash match
  hash-mismatch   metadata declaration contradicted by the real file
  declared-only   egg-info SOURCES.txt declaration, nothing to check
  missing         declared in a record but absent on disk
  unattributed    present on disk but claimed by no record

Writes report.json next to this script and prints a summary.
"""

import base64
import csv
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
ENV = HERE / 'env'

# Prefer this repository's importlib_metadata over any installed copy.
sys.path.insert(0, str(HERE.parent))

import importlib_metadata  # noqa: E402


def sha256_of(data: bytes):
    digest = hashlib.sha256(data).digest()
    b64 = base64.urlsafe_b64encode(digest).rstrip(b'=').decode()
    return digest.hex(), b64


def parse_record(text):
    declared = {}
    for row in csv.reader(text.splitlines()):
        if row:
            declared[row[0]] = {
                'hash_spec': row[1] or None,
                'size': int(row[2]) if len(row) > 2 and row[2] else None,
            }
    return declared


def collect():
    entries = []
    claimed = set()
    for dist in importlib_metadata.distributions(path=[str(ENV)]):
        name = dist.metadata['Name']
        version = dist.version
        record_text = dist.read_text('RECORD')
        era = 'dist-info' if record_text is not None else 'egg-info'
        record = parse_record(record_text) if record_text else {}
        sources_text = dist.read_text('SOURCES.txt') if era == 'egg-info' else None
        declared_paths = (
            list(record)
            if record
            else (sources_text.splitlines() if sources_text else [])
        )
        seen = set()
        for package_path in dist.files or []:
            rel = str(package_path)
            seen.add(rel)
            located = Path(dist.locate_file(package_path))
            claimed.add(located.resolve())
            entry = {
                'distribution': f'{name} {version}',
                'era': era,
                'declared_path': rel,
                'located_path': str(located),
            }
            if not located.exists():
                entry['verdict'] = 'missing'
            elif rel in record and record[rel]['hash_spec']:
                data = located.read_bytes()
                hex_actual, b64_actual = sha256_of(data)
                spec = record[rel]['hash_spec']
                mode, _, declared_b64 = spec.partition('=')
                declared_hex = (
                    base64.urlsafe_b64decode(declared_b64 + '=' * (-len(declared_b64) % 4)).hex()
                    if mode == 'sha256'
                    else None
                )
                entry.update(
                    evidence='metadata + real file',
                    declared_sha256_b64=spec,
                    declared_sha256_hex=declared_hex,
                    actual_sha256_b64=f'sha256={b64_actual}',
                    actual_sha256_hex=hex_actual,
                    declared_size=record[rel]['size'],
                    actual_size=len(data),
                )
                entry['verdict'] = (
                    'hash-verified'
                    if spec == f'sha256={b64_actual}'
                    else 'hash-mismatch'
                )
            else:
                entry.update(evidence='metadata declaration only')
                entry['verdict'] = 'declared-only'
            entries.append(entry)

        # Distribution.files skips paths absent on disk, so anything
        # declared in the raw record but not seen above is missing.
        for rel in declared_paths:
            if rel not in seen:
                entries.append(
                    {
                        'distribution': f'{name} {version}',
                        'era': era,
                        'declared_path': rel,
                        'located_path': str(Path(dist.locate_file(rel))),
                        'verdict': 'missing',
                        'evidence': 'declared in record, absent on disk',
                    }
                )

    for path in sorted(ENV.rglob('*')):
        if path.is_file() and path.resolve() not in claimed:
            entries.append(
                {
                    'distribution': None,
                    'era': None,
                    'declared_path': None,
                    'located_path': str(path),
                    'verdict': 'unattributed',
                    'evidence': 'no packaging record claims this file',
                }
            )
    return entries


def main():
    entries = collect()
    report = {
        'environment': str(ENV),
        'library': importlib_metadata.__file__,
        'entries': entries,
    }
    out = HERE / 'report.json'
    out.write_text(json.dumps(report, indent=2) + '\n')

    for entry in entries:
        dist = entry['distribution'] or '-'
        shown = entry['declared_path'] or entry['located_path']
        print(f"{entry['verdict']:<14} {dist:<16} {shown}")
    counts = {}
    for entry in entries:
        counts[entry['verdict']] = counts.get(entry['verdict'], 0) + 1
    print('\nsummary:', ', '.join(f'{k}={v}' for k, v in sorted(counts.items())))
    print(f'full report: {out}')


if __name__ == '__main__':
    main()
