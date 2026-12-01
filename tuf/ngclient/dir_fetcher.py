# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Filesystem-backed :class:`~tuf.ngclient.fetcher.FetcherInterface`.

This fetcher serves TUF metadata and targets from a local repository
directory instead of HTTP.  It is intended for reproducible local
demonstrations and tests of the full ``Updater`` verification workflow
(including signature verification, consistent-snapshot versioning and
delegation walks) without opening network sockets.

URLs may be ``file://`` URLs whose path is the absolute file location (the
recommended form when building base URLs with :meth:`pathlib.Path.as_uri`),
or any URL whose basename matches a file in the configured metadata/targets
directories.  Missing files raise
:class:`~tuf.api.exceptions.DownloadHTTPError` with status 404 so that the
standard root-rotation probe (404/403 means "no newer root") works.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from urllib.parse import unquote, urlparse

from tuf.api.exceptions import DownloadHTTPError
from tuf.ngclient.fetcher import FetcherInterface


class DirectoryFetcher(FetcherInterface):
    """Serve metadata (``*.json``) and target files from local directories."""

    def __init__(
        self,
        metadata_dir: str | Path,
        targets_dir: str | Path | None = None,
    ) -> None:
        self.metadata_dir = Path(metadata_dir)
        self.targets_dir = (
            Path(targets_dir)
            if targets_dir is not None
            else self.metadata_dir.parent / "targets"
        )

    def _resolve(self, url: str) -> Path:
        parsed = urlparse(url)
        url_path = Path(unquote(parsed.path))

        # Preferred: file:// URL pointing at the real absolute path.
        if url_path.is_file():
            return url_path

        basename = url_path.name
        if basename.endswith(".json"):
            candidate = self.metadata_dir / basename
            if candidate.is_file():
                return candidate
            raise DownloadHTTPError(f"Metadata not found: {basename}", 404)

        # Target: preserve relative path under targets_dir when possible.
        relative = url_path
        parts = url_path.parts
        if "targets" in parts:
            relative = Path(*parts[parts.index("targets") + 1 :])
        candidate = self.targets_dir / relative
        if candidate.is_file():
            return candidate

        # Consistent snapshots may prefix the filename with a hash:
        # "<hash>.<basename>" -> "<basename>".
        if "." in basename:
            _prefix, _, plain_name = basename.partition(".")
            plain_candidate = self.targets_dir / relative.parent / plain_name
            if plain_candidate.is_file():
                return plain_candidate
            flat_candidate = self.targets_dir / plain_name
            if flat_candidate.is_file():
                return flat_candidate

        raise DownloadHTTPError(f"Target not found for URL: {url}", 404)

    def _fetch(self, url: str) -> Iterator[bytes]:
        path = self._resolve(url)
        yield path.read_bytes()
