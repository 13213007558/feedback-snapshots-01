"""Directory scanning and merge/dedup decisions.

The decision flow is intentionally two-staged so the boundary between
"provable from the name" and "requires the bytes" stays explicit:

1. Group records by :class:`~offline_wheel_audit.records.IdentityKey` using
   only file-name parsing.
2. Within a group, identical *file names* across directories are the merge
   candidates. A merge is only safe when the original files' SHA-256 digests
   match and the in-archive tags agree with the name.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum

from .build import build_precedence
from .inspect import ArchiveInspection, inspect_archive
from .records import FileRecord, IdentityKey, parse_artifact


class Action(str, Enum):
    MERGE_SAFE = "merge-safe"
    KEEP_SEPARATE = "keep-separate"
    NEED_BYTES = "needs-original-file"
    UNPARSEABLE = "unparseable"


@dataclass
class DedupDecision:
    """The audited verdict for one cross-directory file-name collision."""

    filename: str
    identity: IdentityKey | None
    action: Action
    rationale: str
    records: list[FileRecord] = field(default_factory=list)
    inspections: dict[str, ArchiveInspection] = field(default_factory=dict)
    expanded_tags: dict[str, list[str]] = field(default_factory=dict)


def scan_directories(directories: list[str]) -> list[FileRecord]:
    """Parse every release file in each directory (file names only)."""
    records: list[FileRecord] = []
    for directory in directories:
        for entry in sorted(os.listdir(directory)):
            if os.path.isfile(os.path.join(directory, entry)):
                records.append(parse_artifact(directory, entry))
    return records


def group_by_identity(
    records: list[FileRecord],
) -> dict[IdentityKey, list[FileRecord]]:
    groups: dict[IdentityKey, list[FileRecord]] = {}
    for record in records:
        if not record.is_parseable:
            continue
        groups.setdefault(record.identity, []).append(record)
    return groups


def decide_dedup(records: list[FileRecord]) -> list[DedupDecision]:
    """Produce a decision for every duplicated file name and each identity."""
    decisions: list[DedupDecision] = []
    by_name: dict[str, list[FileRecord]] = {}
    for record in records:
        by_name.setdefault(record.filename, []).append(record)

    for filename, same_name in sorted(by_name.items()):
        if len(same_name) < 2:
            continue
        decisions.append(_decide_collision(filename, same_name))

    decisions.extend(_identity_level_warnings(records))
    return decisions


def _decide_collision(filename: str, records: list[FileRecord]) -> DedupDecision:
    if any(not record.is_parseable for record in records):
        broken = next(r for r in records if not r.is_parseable)
        return DedupDecision(
            filename=filename,
            identity=None,
            action=Action.UNPARSEABLE,
            rationale=f"name fails packaging parse: {broken.parse_error}",
            records=records,
        )

    identity = records[0].identity
    expanded = {
        record.path: record.tag_strings()
        for record in records
    }
    # Note: identical file names imply identical parsed tag sets - the tag
    # triple is literally part of the name and parse_wheel_filename is
    # deterministic. Different runtime targets therefore always show up as
    # *different file names* under one identity, handled in
    # _identity_level_warnings; an honest same-name pair cannot differ here.

    inspections = {record.path: inspect_archive(record) for record in records}
    missing = [path for path, info in inspections.items() if not info.exists]
    if missing:
        return DedupDecision(
            filename=filename,
            identity=identity,
            action=Action.NEED_BYTES,
            rationale=(
                "name-level identity matches, but the original file is "
                f"unavailable for {missing}; cannot confirm byte identity"
            ),
            records=records,
            inspections=inspections,
            expanded_tags=expanded,
        )

    digests = {info.sha256 for info in inspections.values() if info.sha256}
    lying = [
        path
        for path, info in inspections.items()
        if info.tags_agree_with_filename is False
    ]
    if lying:
        return DedupDecision(
            filename=filename,
            identity=identity,
            action=Action.KEEP_SEPARATE,
            rationale=(
                "WHEEL metadata tags disagree with the file name for "
                f"{lying}; the name is not trustworthy"
            ),
            records=records,
            inspections=inspections,
            expanded_tags=expanded,
        )
    if len(digests) == 1:
        return DedupDecision(
            filename=filename,
            identity=identity,
            action=Action.MERGE_SAFE,
            rationale=(
                "same name, same parsed tags and identical SHA-256; the "
                "copies are byte-for-byte the same release"
            ),
            records=records,
            inspections=inspections,
            expanded_tags=expanded,
        )
    return DedupDecision(
        filename=filename,
        identity=identity,
        action=Action.KEEP_SEPARATE,
        rationale=(
            "names and tags match but SHA-256 differs; same name hides "
            "different bytes, so keep both records"
        ),
        records=records,
        inspections=inspections,
        expanded_tags=expanded,
    )


def _identity_level_warnings(records: list[FileRecord]) -> list[DedupDecision]:
    """Surface same-identity groups that are easy to merge by mistake."""
    warnings: list[DedupDecision] = []
    groups = group_by_identity(records)
    for identity in sorted(groups, key=lambda key: (key.name, key.version, key.kind)):
        group = groups[identity]
        distinct_names = {record.filename for record in group}
        if len(distinct_names) < 2:
            continue
        preferred = sorted(group, key=build_precedence, reverse=True)
        warnings.append(
            DedupDecision(
                filename=f"[{identity}]",
                identity=identity,
                action=Action.KEEP_SEPARATE,
                rationale=(
                    "one release identity with several distinct file names "
                    "(build tags and/or target tags differ); they are "
                    "co-existing artifacts, not duplicates"
                ),
                records=preferred,
                expanded_tags={
                    record.path: record.tag_strings() for record in group
                },
            )
        )
    return warnings
