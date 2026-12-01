"""Archive-level checks that require the *original file*.

The file-name layers never read bytes. Merging two same-named records,
however, needs proof that the bytes are the same and that the tags claimed
in the name are not a lie. Those questions are answered here:

* ``sha256`` lets two copies be confirmed as byte-identical (or not).
* The wheel's ``*.dist-info/WHEEL`` metadata is read and its ``Tag:`` lines
  are compared against the tags parsed from the file name.
* For sdists the ``*.dist-info/METADATA`` ``Name:`` is compared with the
  name claimed by the file name.
"""

from __future__ import annotations

import hashlib
import os
import tarfile
import zipfile
from dataclasses import dataclass, field

from packaging.tags import Tag

from .records import FileRecord


@dataclass(frozen=True)
class ArchiveInspection:
    """Facts that can only be established by opening the archive."""

    exists: bool
    sha256: str | None = None
    readable_archive: bool = False
    metadata_tags: frozenset[Tag] = field(default_factory=frozenset)
    metadata_name: str | None = None
    filename_tags: frozenset[Tag] = field(default_factory=frozenset)
    tags_agree_with_filename: bool | None = None
    error: str | None = None

    @property
    def needs_original(self) -> bool:
        """Whether this record's safety depends on information beyond its name."""
        return not self.exists or not self.readable_archive or (
            self.tags_agree_with_filename is not None
            and not self.tags_agree_with_filename
        )


def _sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inspect_archive(record: FileRecord) -> ArchiveInspection:
    """Open the referenced archive and cross-check it against its name."""
    path = record.path
    if not os.path.isfile(path):
        return ArchiveInspection(exists=False, error="file is missing on disk")
    try:
        digest = _sha256_of(path)
    except OSError as exc:
        return ArchiveInspection(exists=True, error=f"cannot read bytes: {exc}")

    if record.kind == "wheel":
        return _inspect_wheel(record, path, digest)
    if record.kind == "sdist":
        return _inspect_sdist(record, path, digest)
    return ArchiveInspection(
        exists=True, sha256=digest, readable_archive=False,
        error=record.parse_error or "unsupported artifact kind",
    )


def _inspect_wheel(
    record: FileRecord, path: str, digest: str
) -> ArchiveInspection:
    try:
        with zipfile.ZipFile(path) as archive:
            wheel_member = _find_member(archive.namelist(), ".dist-info/WHEEL")
            if wheel_member is None:
                return ArchiveInspection(
                    exists=True, sha256=digest, readable_archive=True,
                    filename_tags=record.tags,
                    error="missing .dist-info/WHEEL metadata",
                )
            text = archive.read(wheel_member).decode("utf-8", errors="replace")
    except (zipfile.BadZipFile, OSError) as exc:
        return ArchiveInspection(
            exists=True, sha256=digest, error=f"not a readable zip: {exc}"
        )

    metadata_tags = frozenset(
        Tag(*line.split(":", 1)[1].strip().split("-", 2))
        for line in text.splitlines()
        if line.strip().startswith("Tag:")
    )
    agree = metadata_tags == record.tags
    return ArchiveInspection(
        exists=True,
        sha256=digest,
        readable_archive=True,
        metadata_tags=metadata_tags,
        filename_tags=record.tags,
        tags_agree_with_filename=agree,
    )


def _inspect_sdist(
    record: FileRecord, path: str, digest: str
) -> ArchiveInspection:
    name: str | None = None
    try:
        if path.endswith(".zip"):
            with zipfile.ZipFile(path) as archive:
                member = _find_member(archive.namelist(), (".dist-info/METADATA", "PKG-INFO"))
                if member is not None:
                    text = archive.read(member).decode("utf-8", errors="replace")
                    name = _metadata_name(text)
        else:
            with tarfile.open(path, "r:gz") as archive:
                member_name = _find_member(
                    archive.getnames(), (".dist-info/METADATA", "PKG-INFO")
                )
                if member_name is not None:
                    extracted = archive.extractfile(member_name)
                    if extracted is not None:
                        name = _metadata_name(
                            extracted.read().decode("utf-8", errors="replace")
                        )
    except (zipfile.BadZipFile, tarfile.TarError, OSError) as exc:
        return ArchiveInspection(
            exists=True, sha256=digest, error=f"not a readable archive: {exc}"
        )
    return ArchiveInspection(
        exists=True,
        sha256=digest,
        readable_archive=True,
        metadata_name=name,
    )


def _find_member(names: list[str], suffix: str | tuple[str, ...]) -> str | None:
    suffixes = (suffix,) if isinstance(suffix, str) else suffix
    for candidate in names:
        normalized = candidate.replace(os.sep, "/")
        if any(normalized.endswith(part) for part in suffixes):
            return candidate
    return None


def _metadata_name(text: str) -> str | None:
    for line in text.splitlines():
        if line.lower().startswith("name:"):
            return line.split(":", 1)[1].strip()
    return None
