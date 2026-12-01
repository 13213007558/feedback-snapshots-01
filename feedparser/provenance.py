# Optional entry-level provenance reporting
#
# This module is part of feedparser and is distributed under the same license.

"""Build an optional report describing where parsed entries came from.

The report is independent from the public ``feed`` and ``entries`` values:
enabling it never changes them.  It records the exact source bytes that were
parsed, the character-encoding decision, which parser stage produced the final
entries, and which entries were only visible to a parser stage that was later
discarded.

The tolerant (loose) parser does not expose element offsets.  For entries that
were never seen by the strict parser the report therefore limits itself to the
document digest and the public entry identity, and says so in
``evidence_scope``.
"""

from __future__ import annotations

import hashlib
import typing

SOURCE_CHUNK_SIZE = 2**20


def hash_source(file: typing.IO, offset: int = 0) -> dict[str, typing.Any]:
    """Describe the content that will be parsed, and restore the file position.

    The digest is always computed over bytes.  Text input is encoded as UTF-8
    for the digest, while the reported length unit stays "characters".
    """

    digest = hashlib.sha256()
    length = 0
    byte_length = 0
    is_text = False

    file.seek(offset)
    while True:
        chunk = file.read(SOURCE_CHUNK_SIZE)
        if not chunk:
            break
        is_text = isinstance(chunk, str)
        length += len(chunk)
        if is_text:
            encoded = chunk.encode("utf-8")
            byte_length += len(encoded)
            digest.update(encoded)
        else:
            byte_length += len(chunk)
            digest.update(chunk)
    file.seek(offset)

    return {
        "sha256": digest.hexdigest(),
        "length": length,
        "unit": "characters" if is_text else "bytes",
        "byte_length": byte_length,
    }


def summarize_exception(exc: BaseException | None) -> dict[str, typing.Any] | None:
    """Return a serializable summary of a parse or encoding exception."""

    if exc is None:
        return None
    summary: dict[str, typing.Any] = {
        "type": type(exc).__name__,
        "module": type(exc).__module__,
        "message": str(exc),
    }
    for name, method_name in (
        ("line", "getLineNumber"),
        ("column", "getColumnNumber"),
    ):
        method = getattr(exc, method_name, None)
        if not callable(method):
            continue
        try:
            value = method()
        except Exception:  # pragma: no cover - defensive
            continue
        if value is not None:
            summary[name] = value
    return summary


def _identity(entry: dict) -> dict[str, typing.Any]:
    try:
        identifier = entry.get("id")
    except Exception:  # pragma: no cover - defensive
        identifier = None
    try:
        title = entry.get("title")
    except Exception:  # pragma: no cover - defensive
        title = None
    try:
        link = entry.get("link")
    except Exception:  # pragma: no cover - defensive
        link = None
    return {
        "id": identifier,
        "title": title,
        "link": link,
    }


def _key(value: typing.Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value)


def snapshot_entries(
    entries: list[dict],
    positions: dict[int, dict[str, typing.Any]] | None = None,
) -> list[dict[str, typing.Any]]:
    """Copy the public identity and position of entries from one parser stage."""

    positions = positions or {}
    snapshots = []
    for index, entry in enumerate(entries):
        identity = _identity(entry)
        identity["strict_index"] = index
        identity["position"] = positions.get(id(entry))
        snapshots.append(identity)
    return snapshots


def _position_for(snapshot: dict | None) -> dict[str, typing.Any] | None:
    if snapshot is None:
        return None
    position = snapshot.get("position")
    if not position:
        return None
    return {
        "line": position.get("line"),
        "column": position.get("column"),
        "end_line": position.get("end_line"),
        "end_column": position.get("end_column"),
    }


def _find_match(
    final: dict[str, typing.Any],
    candidates: list[dict[str, typing.Any]],
    used: set[int],
) -> tuple[int | None, str | None]:
    """Find the strict snapshot that best corresponds to a final entry.

    Entries that share a public id are matched by title or link first so that
    duplicate identifiers are not silently collapsed.  A strict snapshot is
    consumed at most once, so two recovered entries never claim the same
    strict evidence.
    """

    def eligible(candidate: dict[str, typing.Any]) -> bool:
        return candidate["strict_index"] not in used

    final_id = _key(final.get("id"))
    final_title = _key(final.get("title"))
    final_link = _key(final.get("link"))

    if final_id:
        if final_title:
            for candidate in candidates:
                if not eligible(candidate):
                    continue
                if _key(candidate.get("id")) != final_id:
                    continue
                if _key(candidate.get("title")) == final_title:
                    return candidate["strict_index"], "id_title"
        if final_link:
            for candidate in candidates:
                if not eligible(candidate):
                    continue
                if _key(candidate.get("id")) != final_id:
                    continue
                if _key(candidate.get("link")) == final_link:
                    return candidate["strict_index"], "id_link"
        for candidate in candidates:
            if not eligible(candidate):
                continue
            if _key(candidate.get("id")) == final_id:
                return candidate["strict_index"], "id"

    if final_title and final_link:
        for candidate in candidates:
            if not eligible(candidate):
                continue
            if (
                _key(candidate.get("title")) == final_title
                and _key(candidate.get("link")) == final_link
            ):
                return candidate["strict_index"], "title_link"

    if final_title:
        matches = [
            candidate
            for candidate in candidates
            if eligible(candidate) and _key(candidate.get("title")) == final_title
        ]
        if len(matches) == 1:
            return matches[0]["strict_index"], "title"

    return None, None


def _confidence(final: dict[str, typing.Any]) -> str:
    if _key(final.get("id")):
        return "high"
    if _key(final.get("title")) and _key(final.get("link")):
        return "medium"
    if _key(final.get("title")):
        return "medium"
    return "low"


def build_entries_report(
    final_entries: list[dict],
    stage: str,
    strict_snapshots: list[dict[str, typing.Any]],
    source_sha256: str,
    strict_positions: dict[int, dict[str, typing.Any]] | None = None,
) -> tuple[list[dict[str, typing.Any]], list[dict[str, typing.Any]]]:
    """Classify final entries and list entries lost during fallback."""

    records: list[dict[str, typing.Any]] = []
    used: set[int] = set()

    for index, entry in enumerate(final_entries):
        identity = _identity(entry)
        strict_index: int | None = None
        match: str | None = None

        # When a later stage only recovered some entries, the loose parser's
        # own list can shift (for example when a damaged end tag causes one
        # entry's fields to merge into the next).  Positional identity is only
        # safe when the strict stage produced the final output.
        if stage == "strict":
            strict_index = index
            match = "same_parser_output"
            used.add(index)
            position = (strict_positions or {}).get(id(entry))
        else:
            strict_index, match = _find_match(
                identity,
                strict_snapshots,
                used,
            )
            if strict_index is not None:
                used.add(strict_index)
                position = _position_for(strict_snapshots[strict_index])
            else:
                position = None

        records.append(
            {
                "index": index,
                "id": identity["id"],
                "title": identity["title"],
                "link": identity["link"],
                "stage": stage,
                "trust": "normal" if stage in ("strict", "json") else "recovered",
                "strict_index": strict_index,
                "match": match,
                "position": position,
                "position_scope": (
                    "strict-sax-normalized-text" if position else "unavailable"
                ),
                "source_sha256": source_sha256,
            }
        )

    lost: list[dict[str, typing.Any]] = []
    for snapshot in strict_snapshots:
        strict_index = snapshot["strict_index"]
        if strict_index in used:
            continue
        lost.append(
            {
                "strict_index": strict_index,
                "id": snapshot.get("id"),
                "title": snapshot.get("title"),
                "link": snapshot.get("link"),
                "stage": "strict",
                "confidence": _confidence(snapshot),
                "position": _position_for(snapshot),
                "position_scope": (
                    "strict-sax-normalized-text"
                    if snapshot.get("position")
                    else "unavailable"
                ),
                "reason": (
                    "The strict parser began this entry, "
                    "but it is absent from the final output."
                ),
            }
        )

    return records, lost


def shared_ids(records: list[dict[str, typing.Any]]) -> list[dict[str, typing.Any]]:
    """Report public ids used by more than one final entry."""

    grouped: dict[str, list[int]] = {}
    for record in records:
        identifier = _key(record.get("id"))
        if identifier is None:
            continue
        grouped.setdefault(identifier, []).append(record["index"])

    return [
        {"id": identifier, "indexes": indexes}
        for identifier, indexes in grouped.items()
        if len(indexes) > 1
    ]


def evidence_scope(
    source: dict[str, typing.Any],
    strict_snapshots: list[dict[str, typing.Any]],
    lost: list[dict[str, typing.Any]],
) -> dict[str, typing.Any]:
    notes = [
        "source.sha256 identifies the exact content handed to the parser.",
        (
            "Line and column values come from the strict SAX parser and refer to "
            "the normalized text it received (the XML declaration may be "
            "rewritten and the DOCTYPE may be replaced). Columns are zero-based."
        ),
        (
            "The tolerant parser does not report element offsets; entries seen "
            "only by that parser are identified by id, title, and link within "
            "the hashed source."
        ),
    ]
    if any(item.get("confidence") == "low" for item in lost):
        notes.append(
            "Some entries started by the strict parser have no public identity; "
            "they are reported as lost with low confidence."
        )
    return {
        "source_sha256": source.get("sha256"),
        "strict_partial_entries": len(strict_snapshots),
        "document_positions": (
            "available for entries observed by the strict parser; "
            "unavailable for recovered-only entries"
        ),
        "notes": notes,
    }
