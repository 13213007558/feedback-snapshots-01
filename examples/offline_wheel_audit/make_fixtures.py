"""Generate the offline release-bundle fixtures used by the prototype.

Two directories (``release_a`` and ``release_b``) are populated. Several file
names intentionally appear in both so the dedup logic has real collisions:
some pairs are byte-identical (safe to merge), one pair has the same name but
different bytes, and one wheel's embedded WHEEL metadata disagrees with its
file name. Everything is generated with the standard library, with no network.
"""

from __future__ import annotations

import hashlib
import io
import os
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "fixtures"
DIR_A = ROOT / "release_a"
DIR_B = ROOT / "release_b"

DIST_INFO = "acme_router-2.4.0.dist-info"


def _wheel_bytes(wheel_tags: list[str], payload: bytes = b"# acme_router\n") -> bytes:
    """Build a minimal, spec-shaped wheel entirely in memory."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("acme_router/__init__.py", payload)
        wheel_text = "Wheel-Version: 1.0\nGenerator: offline-audit 0\n"
        wheel_text += "".join(f"Tag: {tag}\n" for tag in wheel_tags)
        archive.writestr(f"{DIST_INFO}/WHEEL", wheel_text)
        archive.writestr(
            f"{DIST_INFO}/METADATA",
            "Metadata-Version: 2.1\nName: acme-router\nVersion: 2.4.0\n",
        )
        record_lines = [
            "acme_router/__init__.py,sha256="
            + hashlib.sha256(payload).hexdigest()
            + f",{len(payload)}",
            f"{DIST_INFO}/WHEEL,,",
            f"{DIST_INFO}/METADATA,,",
        ]
        archive.writestr(f"{DIST_INFO}/RECORD", "\n".join(record_lines) + "\n")
    return buffer.getvalue()


def _sdist_bytes() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, body in (
            ("acme_router-2.4.0/README.rst", b"acme_router source release\n"),
            (
                "acme_router-2.4.0/PKG-INFO",
                b"Metadata-Version: 2.1\nName: acme-router\nVersion: 2.4.0\n",
            ),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
    return buffer.getvalue()


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def main() -> None:
    pure = "acme_router-2.4.0-py3-none-any.whl"
    manylinux = (
        "acme_router-2.4.0-py2.py3-none-"
        "manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
    )
    macos = "acme_router-2.4.0-cp312-cp312-macosx_11_0_arm64.whl"
    build_1 = "acme_router-2.4.0-1-py3-none-any.whl"
    build_2 = "acme_router-2.4.0-2-py3-none-any.whl"
    lying = "acme_router-2.4.0-cp312-cp312-manylinux_2_17_x86_64.whl"
    sdist = "acme_router-2.4.0.tar.gz"

    pure_bytes = _wheel_bytes(["py3-none-any"])
    manylinux_tags = [
        "py2-none-manylinux_2_17_x86_64",
        "py2-none-manylinux2014_x86_64",
        "py3-none-manylinux_2_17_x86_64",
        "py3-none-manylinux2014_x86_64",
    ]
    manylinux_bytes = _wheel_bytes(manylinux_tags)
    # Same name and same declared tags, but a different payload, so the wheel
    # is valid yet byte-distinct from the copy in release_a.
    manylinux_rebuilt_bytes = _wheel_bytes(
        manylinux_tags, payload=b"# acme_router rebuilt payload\n"
    )
    macos_bytes = _wheel_bytes(["cp312-cp312-macosx_11_0_arm64"])
    build_1_bytes = _wheel_bytes(["py3-none-any"], b"# build 1\n")
    build_2_bytes = _wheel_bytes(["py3-none-any"], b"# build 2\n")
    # The "lying" file name promises a manylinux wheel. release_a carries an
    # honest copy (metadata matches); release_b carries a copy whose WHEEL
    # metadata instead claims macos, which only archive inspection can reveal.
    honest_named_manylinux = _wheel_bytes(
        ["cp312-cp312-manylinux_2_17_x86_64"]
    )
    lying_bytes = _wheel_bytes(["cp312-cp312-macosx_11_0_arm64"])
    source_bytes = _sdist_bytes()

    _write(DIR_A / pure, pure_bytes)
    _write(DIR_B / pure, pure_bytes)  # byte-identical -> safe merge

    _write(DIR_A / manylinux, manylinux_bytes)
    _write(DIR_B / manylinux, manylinux_rebuilt_bytes)  # valid wheel, other bytes

    _write(DIR_A / macos, macos_bytes)
    _write(DIR_A / build_1, build_1_bytes)
    _write(DIR_A / build_2, build_2_bytes)
    _write(DIR_A / sdist, source_bytes)

    _write(DIR_A / lying, honest_named_manylinux)  # metadata matches name
    _write(DIR_B / lying, lying_bytes)  # metadata contradicts name

    print("wrote fixtures under", ROOT)
    for directory in (DIR_A, DIR_B):
        print(f"[{directory.name}]")
        for entry in sorted(directory.iterdir()):
            print("  ", entry.name, entry.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
