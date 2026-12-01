"""File-name-only distribution identity records.

Every value produced here is derived from the *file name* with the public
:mod:`packaging` parsers. No byte of the archive itself is read, so the
results are cheap to compute on an air-gapped index page or a directory
listing, but they only describe what the name *claims*.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Final

from packaging.tags import Tag
from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_version,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import Version

WHEEL_SUFFIX: Final = ".whl"
SDIST_SUFFIXES: Final = (".tar.gz", ".zip")


class UnsupportedArtifact(ValueError):
    """Raised when a name is neither a wheel nor a recognised sdist."""


@dataclass(frozen=True)
class IdentityKey:
    """The merge key that can be computed without touching file bytes.

    Two records share an :class:`IdentityKey` when they claim the same
    normalized project name, the same PEP 440 version and the same
    distribution kind (wheel vs. sdist). Note that the wheel's *build tag*
    and *compatibility tags* are deliberately not part of this key: wheels
    with different targets still belong to the same release and must be
    reconciled rather than blindly merged.
    """

    name: str
    version: str
    kind: str

    def __str__(self) -> str:
        return f"{self.name}=={self.version} ({self.kind})"


@dataclass(frozen=True)
class FileRecord:
    """Structured view of one release file name.

    ``tags`` is the *expanded* tag set: compressed tag sets such as
    ``py2.py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64`` are already
    turned into individual :class:`~packaging.tags.Tag` triples by
    :func:`packaging.utils.parse_wheel_filename`.
    """

    directory: str
    filename: str
    kind: str
    name: str
    version: Version
    raw_version_text: str
    build_number: int | None
    build_suffix: str
    tags: frozenset[Tag] = field(default_factory=frozenset)
    parse_error: str | None = None

    @property
    def path(self) -> str:
        return os.path.join(self.directory, self.filename)

    @property
    def identity(self) -> IdentityKey:
        # PEP 440 treats e.g. "2.4.0" and "2.4.0.0" as the same release; the
        # merge key must use the canonical version, not the surface spelling.
        return IdentityKey(
            name=self.name,
            version=canonicalize_version(self.version),
            kind=self.kind,
        )

    @property
    def is_parseable(self) -> bool:
        return self.parse_error is None

    def tag_strings(self) -> list[str]:
        """Expanded tags in a stable, human-readable order."""
        return sorted(str(tag) for tag in self.tags)


def surface_version_text(filename: str) -> str:
    """Return the version *spelling* as it literally appears in the name.

    This is the value an operator eyeballing a directory listing would copy
    out. It is intentionally not normalized, so it can differ from the PEP
    440 canonical version even when both denote the same release.

    The extraction mirrors the dash splitting used by the wheel/sdist parsers
    but never raises, so it still works on a malformed file name.
    """
    stem = filename
    for suffix in (WHEEL_SUFFIX,) + SDIST_SUFFIXES:
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    if filename.endswith(WHEEL_SUFFIX):
        dashes = stem.count("-")
        if dashes in (4, 5):
            parts = stem.split("-", dashes - 2)
            return parts[1]
        return stem
    name_part, sep, version_part = stem.rpartition("-")
    return version_part if sep else stem


def parse_artifact(directory: str, filename: str) -> FileRecord:
    """Parse one file name into a :class:`FileRecord`.

    Malformed names do not escape; they come back as a record whose
    :attr:`FileRecord.parse_error` is populated so a whole directory can be
    audited in one pass instead of aborting on the first bad entry.
    """
    if filename.endswith(WHEEL_SUFFIX):
        return _parse_wheel(directory, filename)
    if filename.endswith(SDIST_SUFFIXES):
        return _parse_sdist(directory, filename)
    return FileRecord(
        directory=directory,
        filename=filename,
        kind="unknown",
        name="",
        version=Version("0"),
        raw_version_text=surface_version_text(filename),
        build_number=None,
        build_suffix="",
        parse_error="unsupported extension (not a .whl/.tar.gz/.zip)",
    )


def _parse_wheel(directory: str, filename: str) -> FileRecord:
    try:
        name, version, build, tags = parse_wheel_filename(filename)
    except InvalidWheelFilename as exc:
        return _errored(directory, filename, "wheel", str(exc))
    build_number = build[0] if build else None
    build_suffix = build[1] if build else ""
    return FileRecord(
        directory=directory,
        filename=filename,
        kind="wheel",
        name=name,
        version=version,
        raw_version_text=surface_version_text(filename),
        build_number=build_number,
        build_suffix=build_suffix,
        tags=frozenset(tags),
    )


def _parse_sdist(directory: str, filename: str) -> FileRecord:
    try:
        name, version = parse_sdist_filename(filename)
    except InvalidSdistFilename as exc:
        return _errored(directory, filename, "sdist", str(exc))
    return FileRecord(
        directory=directory,
        filename=filename,
        kind="sdist",
        name=name,
        version=version,
        raw_version_text=surface_version_text(filename),
        build_number=None,
        build_suffix="",
        tags=frozenset(),
    )


def _errored(directory: str, filename: str, kind: str, message: str) -> FileRecord:
    return FileRecord(
        directory=directory,
        filename=filename,
        kind=kind,
        name="",
        version=Version("0"),
        raw_version_text=surface_version_text(filename),
        build_number=None,
        build_suffix="",
        parse_error=message,
    )
