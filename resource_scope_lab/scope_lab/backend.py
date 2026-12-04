"""Filesystem layout, zip-copy construction and per-backend import setup."""

from __future__ import annotations

import hashlib
import os
import pathlib
import sys
import tempfile
import zipfile

LAB_ROOT = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = LAB_ROOT.parent

PACKAGE_SRC = LAB_ROOT / "package_src"
PACKAGE_DIR = PACKAGE_SRC / "tiny_pkg"
ORIGINAL_ASSET = PACKAGE_DIR / "asset.txt"
ORIGINAL_INIT = PACKAGE_DIR / "__init__.py"

ARTIFACTS_DIR = LAB_ROOT / "artifacts"
ZIP_PATH = ARTIFACTS_DIR / "tiny_pkg.zip"

RECORDS_DIR = LAB_ROOT / "records"
RUNS_DIR = RECORDS_DIR / "runs"
TEMP_ROOT = RECORDS_DIR / "tmp"

PACKAGE_NAME = "tiny_pkg"
RESOURCE_NAME = "asset.txt"

ZIP_FIXED_DATE = (2026, 12, 4, 0, 0, 0)


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def configure_temp_root() -> pathlib.Path:
    """Point tempfile at a lab-private directory so every extracted copy is observable."""
    TEMP_ROOT.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(TEMP_ROOT)
    tempfile.tempdir = str(TEMP_ROOT)
    return TEMP_ROOT


def build_zip() -> pathlib.Path:
    """Build the zip copy of the tiny directory package (deterministic entries)."""
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    if ZIP_PATH.exists():
        ZIP_PATH.unlink()
    with zipfile.ZipFile(ZIP_PATH, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
        for source in sorted(PACKAGE_DIR.rglob("*")):
            if not source.is_file() or "__pycache__" in source.parts:
                continue
            arcname = source.relative_to(PACKAGE_SRC).as_posix()
            info = zipfile.ZipInfo(arcname, date_time=ZIP_FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, source.read_bytes())
    return ZIP_PATH


def zip_members() -> list[dict[str, object]]:
    with zipfile.ZipFile(ZIP_PATH) as archive:
        return [
            {
                "name": info.filename,
                "size": info.file_size,
                "sha256": hashlib.sha256(archive.read(info.filename)).hexdigest(),
            }
            for info in archive.infolist()
        ]


def prepare_backend(backend: str) -> str:
    """Put the right package origin on ``sys.path`` for a fresh child process."""
    if backend == "directory":
        configure_temp_root()
        if str(PACKAGE_SRC) not in sys.path:
            sys.path.insert(0, str(PACKAGE_SRC))
        return str(PACKAGE_DIR)
    if backend == "zip":
        configure_temp_root()
        if not ZIP_PATH.exists():
            build_zip()
        if str(ZIP_PATH) not in sys.path:
            sys.path.insert(0, str(ZIP_PATH))
        return str(ZIP_PATH)
    raise ValueError(f"unknown backend: {backend!r}")


def canonical_asset() -> dict[str, object]:
    data = ORIGINAL_ASSET.read_bytes()
    return {
        "path": str(ORIGINAL_ASSET),
        "path_rel": ORIGINAL_ASSET.relative_to(LAB_ROOT).as_posix(),
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "text": data.decode("utf-8"),
    }


def original_package_state() -> dict[str, object]:
    files = []
    for path in sorted(PACKAGE_DIR.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            files.append(
                {
                    "path_rel": path.relative_to(LAB_ROOT).as_posix(),
                    "exists": True,
                    "size": path.stat().st_size,
                    "sha256": sha256_file(path),
                }
            )
    return {"package_dir": str(PACKAGE_DIR), "files": files}


def display_path(path: object) -> str:
    text = str(path)
    try:
        return pathlib.Path(text).resolve().relative_to(LAB_ROOT.resolve()).as_posix()
    except (ValueError, OSError):
        return text
