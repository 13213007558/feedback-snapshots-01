"""Build the fixture environment for the attribution diagnostic.

Creates two local distribution directories under env/:

- wheelpkg-1.2.0.dist-info  (wheel era: RECORD install manifest + sha256)
- legacypkg-2.0.egg-info    (setuptools era: SOURCES.txt source list only)

Both packages ship same-named modules (core.py, shared.py), so the
same file names appear in two different packaging records.

After RECORD is finalized, wheelpkg/core.py is modified to simulate a
post-install change: at collection time its bytes no longer match the
hash the RECORD declares. All content is fixed (no timestamps), so
re-running reproduces byte-identical results.
"""

import base64
import hashlib
import shutil
from pathlib import Path

HERE = Path(__file__).parent
ENV = HERE / 'env'

DIST_INFO = 'wheelpkg-1.2.0.dist-info'
EGG_INFO = 'legacypkg-2.0.egg-info'

FILES = {
    'wheelpkg/__init__.py': '"""wheelpkg fixture package."""\n',
    'wheelpkg/core.py': (
        '"""Core module of wheelpkg."""\n\n\n'
        'def answer():\n    return 42\n'
    ),
    'wheelpkg/shared.py': (
        '"""Shared helpers, wheelpkg copy."""\n\n\n'
        'def whoami():\n    return "wheelpkg"\n'
    ),
    'legacypkg/__init__.py': '"""legacypkg fixture package."""\n',
    'legacypkg/core.py': (
        '"""Core module of legacypkg."""\n\n\n'
        'def answer():\n    return 7\n'
    ),
    'legacypkg/shared.py': (
        '"""Shared helpers, legacypkg copy."""\n\n\n'
        'def whoami():\n    return "legacypkg"\n'
    ),
    'mystery.py': (
        '"""Present on disk, claimed by no packaging record."""\n'
    ),
}

METADATA = (
    'Metadata-Version: 2.1\n'
    'Name: wheelpkg\n'
    'Version: 1.2.0\n'
    'Summary: wheel-era fixture distribution\n'
)

PKG_INFO = (
    'Metadata-Version: 1.0\n'
    'Name: legacypkg\n'
    'Version: 2.0\n'
    'Summary: egg-info-era fixture distribution\n'
)

POST_INSTALL_PATCH = '# post-install local patch\n'


def record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return 'sha256=' + base64.urlsafe_b64encode(digest).rstrip(b'=').decode()


def main():
    if ENV.exists():
        shutil.rmtree(ENV)
    ENV.mkdir(parents=True)

    for rel, text in FILES.items():
        path = ENV / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    dist_info = ENV / DIST_INFO
    dist_info.mkdir()
    (dist_info / 'METADATA').write_text(METADATA)

    record_lines = []
    for rel in ['wheelpkg/__init__.py', 'wheelpkg/core.py', 'wheelpkg/shared.py']:
        data = (ENV / rel).read_bytes()
        record_lines.append(f'{rel},{record_hash(data)},{len(data)}')
    meta_data = METADATA.encode()
    record_lines.append(f'{DIST_INFO}/METADATA,{record_hash(meta_data)},{len(meta_data)}')
    record_lines.append(f'{DIST_INFO}/RECORD,,')
    (dist_info / 'RECORD').write_text('\n'.join(record_lines) + '\n')

    egg_info = ENV / EGG_INFO
    egg_info.mkdir()
    (egg_info / 'PKG-INFO').write_text(PKG_INFO)
    (egg_info / 'SOURCES.txt').write_text(
        '\n'.join(
            [
                'legacypkg/__init__.py',
                'legacypkg/core.py',
                'legacypkg/shared.py',
                f'{EGG_INFO}/PKG-INFO',
                f'{EGG_INFO}/SOURCES.txt',
            ]
        )
        + '\n'
    )

    # Post-install change, after RECORD was finalized: the declared
    # hash for wheelpkg/core.py no longer matches the bytes on disk.
    with (ENV / 'wheelpkg/core.py').open('a') as f:
        f.write(POST_INSTALL_PATCH)

    print(f'fixture ready at {ENV}')
    print('post-install change applied to wheelpkg/core.py (after RECORD)')


if __name__ == '__main__':
    main()
