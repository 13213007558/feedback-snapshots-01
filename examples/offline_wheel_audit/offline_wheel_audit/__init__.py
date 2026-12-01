"""Offline wheel/sdist filename audit prototype.

The prototype deliberately splits its conclusions into two layers:

* :mod:`offline_wheel_audit.records` / :mod:`offline_wheel_audit.compat`
  only ever look at the *file name* and reuse the parsers already shipped
  with :mod:`packaging` (``parse_wheel_filename``, ``parse_sdist_filename``,
  :class:`packaging.tags.Tag`, ``parse_tag``).
* :mod:`offline_wheel_audit.inspect` opens the archive itself, which is the
  layer required before merge/dedup decisions can be trusted.

Nothing in this package performs network access; it is intended for
air-gapped release bundles.
"""

from . import build
from .build import BuildInfo, explain_build
from .compat import CompatibilityReport, expand_tags, judge_compatibility
from .dedup import DedupDecision, decide_dedup, scan_directories
from .inspect import ArchiveInspection, inspect_archive
from .records import (
    FileRecord,
    IdentityKey,
    parse_artifact,
    surface_version_text,
)

__all__ = [
    "ArchiveInspection",
    "BuildInfo",
    "CompatibilityReport",
    "DedupDecision",
    "FileRecord",
    "IdentityKey",
    "build",
    "decide_dedup",
    "expand_tags",
    "explain_build",
    "inspect_archive",
    "judge_compatibility",
    "parse_artifact",
    "scan_directories",
    "surface_version_text",
]
