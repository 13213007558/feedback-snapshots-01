"""Offline-checkable evidence for archive members.

The helpers describe what was actually present when an archive was
scanned.  They deliberately separate "all bytes are present" from "the
archive set is complete": when a volume is missing, members that cross
that boundary are reported as waiting for the exact missing volume
instead of being marked complete.
"""

import json
import os
from binascii import crc32
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import cast

from . import config
from .archive import RarFile
from .bits import (
    RAR_BLOCK_FILE, RAR_FILE_SPLIT_AFTER, RAR_FILE_SPLIT_BEFORE,
    RAR_FILE_VERSION, RAR_M0,
)
from .errors import NeedFirstVolume
from .format import RAR5Parser
from .info import RarEntry, RarInfo
from .utils import FileLike, PathLike, XFile

__all__ = (
    "EVIDENCE_VERSION",
    "build_evidence",
    "dumps_evidence",
    "verify_evidence",
)


EVIDENCE_VERSION = 1


@dataclass
class _SegmentInfo:
    """Immutable snapshot of one file header, taken while parsing."""

    name: str
    kind: str
    volume_index: int
    volume_path: str | None
    volume_file: PathLike | FileLike | None
    header_offset: int
    data_offset: int
    data_size: int
    split_before: bool
    split_after: bool
    header_crc: int | None
    declared_size: int
    compress_type: int
    host_os: int
    mtime: str | None
    date_time: list[int] | None
    needs_password: bool
    has_redirect: bool
    blake2sp_hash: bytes | None


@dataclass
class _MemberInfo:
    """One logical member, assembled from consecutive split segments."""

    name: str
    kind: str
    segments: list[_SegmentInfo] = field(default_factory=list)


def _display_name(value: PathLike | FileLike | None) -> str | None:
    """Return a stable, JSON-safe name for a path or open file."""
    if value is None:
        return None
    if isinstance(value, (str, bytes, Path)):
        return os.fsdecode(os.fspath(value))
    name = getattr(value, "name", None)
    if isinstance(name, (str, bytes, Path)):
        return os.fsdecode(os.fspath(name))
    return None


def _snapshot(entry: RarEntry) -> _SegmentInfo | None:
    """Copy the fields of one file header before the parser mutates them."""
    if not isinstance(entry, RarInfo) or entry.type != RAR_BLOCK_FILE:
        return None
    if entry.flags & RAR_FILE_VERSION:
        return None

    if entry.is_dir():
        kind = "directory"
    elif entry.is_symlink():
        kind = "symlink"
    elif entry.is_file():
        kind = "file"
    else:
        kind = "other"

    return _SegmentInfo(
        name=entry.filename,
        kind=kind,
        volume_index=entry.volume,
        volume_path=_display_name(entry.volume_file),
        volume_file=entry.volume_file,
        header_offset=entry.header_offset,
        data_offset=entry.data_offset,
        data_size=entry.add_size,
        split_before=bool(entry.flags & RAR_FILE_SPLIT_BEFORE),
        split_after=bool(entry.flags & RAR_FILE_SPLIT_AFTER),
        header_crc=entry.CRC,
        declared_size=entry.file_size,
        compress_type=entry.compress_type,
        host_os=entry.host_os,
        mtime=entry.mtime.isoformat() if entry.mtime is not None else None,
        date_time=list(entry.date_time) if entry.date_time is not None else None,
        needs_password=entry.needs_password(),
        has_redirect=entry.file_redir is not None,
        blake2sp_hash=entry.blake2sp_hash,
    )


def _group_members(snapshots: list[_SegmentInfo]) -> list[_MemberInfo]:
    """Group consecutive segments that belong to the same member."""
    members: list[_MemberInfo] = []
    current: _MemberInfo | None = None
    for seg in snapshots:
        if seg.split_before and current is not None and current.name == seg.name:
            current.segments.append(seg)
            continue
        current = _MemberInfo(name=seg.name, kind=seg.kind, segments=[seg])
        members.append(current)
    return members


def _read_range(volume: PathLike | FileLike, offset: int, size: int) -> tuple[bytes | None, str | None]:
    """Read exactly ``size`` bytes at ``offset`` without disturbing fd state."""
    xf = XFile(volume, 0)
    chunks: list[bytes] = []
    try:
        xf.seek(offset, 0)
        remain = size
        while remain > 0:
            data = xf.read(min(remain, config.BSIZE))
            if not data:
                return None, "unexpected EOF"
            chunks.append(data)
            remain -= len(data)
    except OSError as ex:
        return None, str(ex)
    finally:
        xf.restore_pos()
        xf.close()
    return b"".join(chunks), None


def _hash_volume(volume: PathLike | FileLike) -> tuple[int, str]:
    """Return (size, sha256) for a volume file."""
    xf = XFile(volume, 0)
    ctx = sha256()
    size = 0
    try:
        while True:
            data = xf.read(config.BSIZE)
            if not data:
                break
            ctx.update(data)
            size += len(data)
    finally:
        xf.restore_pos()
        xf.close()
    return size, ctx.hexdigest()


def _segment_record(seg: _SegmentInfo) -> dict[str, object]:
    """Describe one segment; data fields are filled in when verifying."""
    return {
        "volume_index": seg.volume_index,
        "volume_path": seg.volume_path,
        "header_offset": seg.header_offset,
        "data_offset": seg.data_offset,
        "data_size": seg.data_size,
        "split_before": seg.split_before,
        "split_after": seg.split_after,
        "header_crc32": seg.header_crc,
        "crc32_source": "segment_header" if seg.split_after else "final_segment_header",
    }


class _BlakeContext:
    """Tiny wrapper so hashing can be skipped without importing crypto."""

    def __init__(self, ctx: object) -> None:
        self._ctx = ctx

    def update(self, data: bytes) -> None:
        self._ctx.update(data)  # type: ignore[attr-defined]

    def digest(self) -> bytes:
        res = self._ctx.digest()  # type: ignore[attr-defined]
        assert isinstance(res, bytes)
        return res

    def hexdigest(self) -> str:
        return self.digest().hex()


def _new_hash_context(first: _SegmentInfo) -> _BlakeContext | None:
    """Return a Blake2sp context when the member carries such a hash."""
    if first.compress_type != RAR_M0 or first.blake2sp_hash is None:
        return None
    from .crypto import Blake2SP
    return _BlakeContext(Blake2SP())


def _verification(member: _MemberInfo, status: str, whole_crc: int | None,
                  blake_digest: bytes | None, password_given: bool,
                  segments_ok: bool) -> dict[str, object]:
    """Describe how the member data was checked."""
    first = member.segments[0]
    if status != "complete":
        return {"method": "none", "ok": None, "reason": "member is not complete"}
    if member.kind == "directory":
        return {"method": "none", "ok": True, "reason": "directory"}
    if first.needs_password and not password_given:
        return {"method": "none", "ok": None, "reason": "password_required"}
    if member.kind == "symlink" or first.has_redirect:
        return {"method": "none", "ok": None, "reason": "redirect"}
    if not segments_ok or (whole_crc is None and first.blake2sp_hash is None):
        return {"method": "none", "ok": None, "reason": "data_unreadable"}
    if first.compress_type != RAR_M0:
        return {"method": "none", "ok": None, "reason": "compressed_data"}

    expected_blake = member.segments[-1].blake2sp_hash
    if expected_blake is not None:
        if blake_digest is None:
            return {"method": "blake2sp", "ok": None, "reason": "hash_unavailable"}
        return {
            "method": "blake2sp",
            "ok": blake_digest == expected_blake,
            "expected": expected_blake.hex(),
            "actual": blake_digest.hex(),
        }

    expected_crc = member.segments[-1].header_crc
    if expected_crc is None:
        return {"method": "none", "ok": None, "reason": "no_expected_hash"}
    if whole_crc is None:
        return {"method": "none", "ok": None, "reason": "data_unreadable"}
    return {
        "method": "crc32",
        "ok": whole_crc == expected_crc,
        "expected": expected_crc,
        "actual": whole_crc,
    }


def _member_record(member: _MemberInfo, missing_volume: str | None,
                   password_given: bool, verify: bool) -> dict[str, object]:
    """Build one member record, reading its data in a single pass."""
    first = member.segments[0]
    last = member.segments[-1]
    awaiting_next = last.split_after
    starts_mid_member = first.split_before

    if starts_mid_member:
        status = "partial_start"
    elif awaiting_next:
        status = "awaiting_volume"
    else:
        status = "complete"

    segments: list[dict[str, object]] = []
    segments_ok = True
    whole_crc: int | None = 0 if verify else None
    hashctx = _new_hash_context(first) if verify else None
    for seg in member.segments:
        rec = _segment_record(seg)
        segments.append(rec)
        if not verify or seg.kind == "directory":
            continue
        if seg.volume_file is None:
            rec["read_error"] = "volume handle unavailable"
            segments_ok = False
            whole_crc = None
            continue
        data, err = _read_range(seg.volume_file, seg.data_offset, seg.data_size)
        if data is None:
            rec.update(data_crc32=None, data_size_read=None, data_complete=False,
                       header_crc_matches_data=None)
            rec["read_error"] = err
            segments_ok = False
            whole_crc = None
            continue
        seg_crc = crc32(data) & 0xFFFFFFFF
        rec.update(
            data_crc32=seg_crc,
            data_size_read=len(data),
            data_complete=len(data) == seg.data_size,
            # Non-final split headers carry the CRC of their own data chunk;
            # the final header carries the CRC of the whole member.
            header_crc_matches_data=(seg.split_after and seg.header_crc == seg_crc) or None,
        )
        if len(data) != seg.data_size:
            segments_ok = False
            whole_crc = None
        elif whole_crc is not None:
            whole_crc = crc32(data, whole_crc)
        if hashctx is not None:
            hashctx.update(data)

    blake_digest = hashctx.digest() if hashctx is not None and segments_ok else None
    verification = _verification(
        member, status, whole_crc, blake_digest, password_given, segments_ok,
    ) if verify else {"method": "none", "ok": None, "reason": "verification disabled"}

    missing: list[str] = []
    waiting_for: str | None = None
    if status == "awaiting_volume":
        if missing_volume is not None:
            missing.append(missing_volume)
            waiting_for = missing_volume
        else:
            waiting_for = "next volume (name unknown; input is a single file object)"
    elif status == "partial_start":
        waiting_for = "previous volume (name unknown from this start point)"

    complete = status == "complete"
    verified = verification.get("ok") is True
    readable = complete and verification.get("ok") is not False
    if first.needs_password and not password_given:
        readable = False
    if member.kind == "directory":
        readable = complete

    if verified:
        basis = "%s_verified" % verification.get("method")
    elif readable and verification.get("method") == "none":
        basis = "bytes_present_" + str(verification.get("reason"))
    elif readable:
        basis = "bytes_present"
    elif status == "awaiting_volume":
        basis = "awaiting_volume"
    elif status == "partial_start":
        basis = "partial_start"
    elif verification.get("ok") is False:
        basis = "verification_failed"
    else:
        basis = "not_readable"

    return {
        "name": member.name,
        "kind": member.kind,
        "status": status,
        "complete": complete,
        "readable": readable,
        "independently_verified": verified,
        "readable_basis": basis,
        "declared_size": first.declared_size,
        "observed_data_size": sum(s.data_size for s in member.segments),
        "compress_type": first.compress_type,
        "host_os": first.host_os,
        "mtime": first.mtime,
        "date_time": first.date_time,
        "crc32_expected": last.header_crc if complete else None,
        "blake2sp_expected": last.blake2sp_hash.hex() if complete and last.blake2sp_hash else None,
        "cross_volume": len(member.segments) > 1 or starts_mid_member or awaiting_next,
        "waiting_for": waiting_for,
        "missing_volumes": missing,
        "segments": segments,
        "verification": verification,
    }


def build_evidence(source: PathLike | FileLike, *, password: str | None = None,
                   verify: bool = True, part_only: bool = False,
                   include_volume_hashes: bool = True) -> dict[str, object]:
    """Scan ``source`` and return a JSON-serializable evidence record.

    The record keeps the volumes in the order they were actually opened,
    every observed piece of each member, and an explicit waiting state for
    members whose next piece lives in a missing volume.  A missing volume
    is never used to infer that a member is complete; members that were
    never reachable are simply absent from the record.

    Parameters:

        source
            archive name or file-like object.
        password
            optional password, needed when headers are encrypted.
        verify
            read segment data and check stored (uncompressed) member CRCs.
        part_only
            treat ``source`` as one volume even if it is a middle part.
        include_volume_hashes
            include size and SHA-256 for every present volume.
    """
    snapshots: list[_SegmentInfo] = []

    def info_cb(entry: RarEntry) -> None:
        seg = _snapshot(entry)
        if seg is not None:
            snapshots.append(seg)

    try:
        rf = RarFile(source, info_callback=info_cb, part_only=part_only)
    except NeedFirstVolume as ex:
        # The parser refused to start mid-set.  Report that explicitly
        # instead of pretending this single file is a complete archive.
        return {
            "schema": "rarfile.evidence",
            "version": EVIDENCE_VERSION,
            "archive": {
                "source": _display_name(source),
                "format": None,
                "multi_volume": True,
                "volume_set_complete": False,
                "incomplete_reason": "need_first_volume",
                "needs_password": False,
                "solid": False,
                "parse_error": str(ex),
            },
            "volumes": [{
                "index": 0,
                "path": _display_name(source),
                "status": "partial_start",
                "reason": "parser requires an earlier volume",
                "size": None,
                "sha256": None,
            }],
            "members": [],
            "summary": {
                "volume_set_complete": False,
                "incomplete_reason": "need_first_volume",
                "volume_order": [_display_name(source)],
                "missing_volumes": [],
                "members_observed": 0,
                "members_complete": [],
                "members_verified": [],
                "members_readable": [],
                "awaiting_volumes": [],
                "partial_start": [],
                "cross_volume_members": [],
                "verification_failed": [],
                "unverified_complete": [],
                "unknown_earlier_volumes": True,
            },
        }
    try:
        if password is not None:
            rf.setpassword(password)
        parser = rf._file_parser
        missing_volume = rf.missing_volume()
        missing_reason = parser.missing_volume_reason() if parser else None
        present_volumes = list(rf.volumelist())
        members = _group_members(snapshots)

        # A part-only scan opens exactly one file; that is not proof that
        # the surrounding volume set is complete.  Likewise, parsing may
        # stop cleanly-looking for reasons that still hide members, such
        # as encrypted headers without a password.
        parse_complete = rf.parse_complete()
        header_locked = bool(
            parser and parser.has_header_encryption() and password is None)
        volume_set_complete = (
            missing_volume is None
            and parse_complete
            and not part_only
            and not header_locked
        )
        if missing_volume is not None:
            incomplete_reason = "missing_volume"
        elif parser is not None and parser.missing_volume_reason():
            incomplete_reason = "missing_volume_unnamed"
        elif part_only:
            incomplete_reason = "part_only"
        elif header_locked:
            incomplete_reason = "password_required"
        elif not parse_complete:
            incomplete_reason = "parse_incomplete"
        else:
            incomplete_reason = None

        volume_records: list[dict[str, object]] = []
        for idx, vol in enumerate(present_volumes):
            rec: dict[str, object] = {
                "index": idx,
                "path": _display_name(vol),
                "status": "present",
            }
            if include_volume_hashes:
                try:
                    size, digest = _hash_volume(vol)
                    rec.update(size=size, sha256=digest)
                except OSError as ex:
                    rec.update(size=None, sha256=None, read_error=str(ex))
            volume_records.append(rec)

        if missing_volume is not None:
            volume_records.append({
                "index": len(volume_records),
                "path": missing_volume,
                "status": "missing",
                "reason": missing_reason or "not found",
                "size": None,
                "sha256": None,
            })

        member_records = [
            _member_record(m, missing_volume, password is not None, verify)
            for m in members
        ]

        summary: dict[str, object] = {
            "volume_set_complete": volume_set_complete,
            "incomplete_reason": incomplete_reason,
            "volume_order": [
                r["path"] for r in volume_records if r["status"] == "present"
            ],
            "missing_volumes": [
                cast(str, r["path"]) for r in volume_records if r["status"] == "missing"
            ],
            "members_observed": len(member_records),
            "members_complete": [
                cast(str, m["name"]) for m in member_records if m["complete"]
            ],
            "members_verified": [
                cast(str, m["name"]) for m in member_records if m["independently_verified"]
            ],
            "members_readable": [
                cast(str, m["name"]) for m in member_records if m["readable"]
            ],
            "awaiting_volumes": [
                {
                    "name": m["name"],
                    "waiting_for": m["waiting_for"],
                    "missing_volumes": m["missing_volumes"],
                    "observed_data_size": m["observed_data_size"],
                    "declared_size": m["declared_size"],
                    "segments_seen": len(cast(list[object], m["segments"])),
                }
                for m in member_records if m["status"] == "awaiting_volume"
            ],
            "partial_start": [
                {"name": m["name"], "waiting_for": m["waiting_for"]}
                for m in member_records if m["status"] == "partial_start"
            ],
            "cross_volume_members": [
                cast(str, m["name"]) for m in member_records if m["cross_volume"]
            ],
            "verification_failed": [
                cast(str, m["name"]) for m in member_records
                if cast(dict[str, object], m["verification"]).get("ok") is False
            ],
            "unverified_complete": [
                {
                    "name": m["name"],
                    "reason": cast(dict[str, object], m["verification"]).get("reason"),
                }
                for m in member_records
                if m["complete"] and not m["independently_verified"]
                and m["readable"]
            ],
        }

        multi_volume = (
            len(volume_records) > 1
            or (parser is not None and parser.is_multivolume())
            or missing_volume is not None
        )

        return {
            "schema": "rarfile.evidence",
            "version": EVIDENCE_VERSION,
            "archive": {
                "source": rf.filename or _display_name(source),
                "format": "RAR5" if isinstance(parser, RAR5Parser) else "RAR3",
                "multi_volume": multi_volume,
                "volume_set_complete": volume_set_complete,
                "incomplete_reason": incomplete_reason,
                "needs_password": rf.needs_password(),
                "solid": rf.is_solid(),
                "parse_error": rf.strerror(),
            },
            "volumes": volume_records,
            "members": member_records,
            "summary": summary,
        }
    finally:
        rf.close()


def dumps_evidence(evidence: dict[str, object], *, indent: int | None = 2) -> str:
    """Serialize an evidence record to JSON."""
    return json.dumps(evidence, indent=indent, ensure_ascii=False)


def _locate_volume(path: str | None, volume_dir: str | Path | None) -> Path | None:
    if path is None:
        return None
    p = Path(path)
    if volume_dir is not None:
        p = Path(volume_dir) / p.name
        if not p.is_file() and Path(path).is_file():
            p = Path(path)
    return p


def _new_blake(method: object, expected: object) -> "_BlakeContext | None":
    if method != "blake2sp" or not isinstance(expected, str):
        return None
    from .crypto import Blake2SP
    return _BlakeContext(Blake2SP())


def verify_evidence(evidence: dict[str, object], *,
                    volume_dir: str | Path | None = None) -> dict[str, object]:
    """Independently re-check an evidence record against volume files.

    ``ok`` only reports whether the evidence could be reproduced from the
    files that are present.  Members listed as waiting for a volume stay
    in ``awaiting_volumes`` and are never upgraded to complete here.
    """
    if evidence.get("schema") != "rarfile.evidence":
        raise ValueError("not a rarfile evidence record")
    if evidence.get("version") != EVIDENCE_VERSION:
        raise ValueError("unsupported evidence version")

    volume_results: list[dict[str, object]] = []
    volume_errors: list[dict[str, object]] = []
    located: dict[str, Path | None] = {}
    for vol in cast(list[dict[str, object]], evidence.get("volumes", [])):
        if vol.get("status") != "present":
            continue
        path = cast(str | None, vol.get("path"))
        real = _locate_volume(path, volume_dir)
        located[path or ""] = real
        result: dict[str, object] = {"path": path, "ok": False}
        if real is None or not real.is_file():
            result["error"] = "volume not found"
            volume_errors.append(result)
            volume_results.append(result)
            continue
        size = real.stat().st_size
        digest = sha256(real.read_bytes()).hexdigest() if vol.get("sha256") else None
        result.update(size=size, sha256=digest)
        if vol.get("size") is not None and vol.get("size") != size:
            result["error"] = "size mismatch"
            volume_errors.append(result)
        elif vol.get("sha256") is not None and vol.get("sha256") != digest:
            result["error"] = "sha256 mismatch"
            volume_errors.append(result)
        else:
            result["ok"] = True
        volume_results.append(result)

    member_results: list[dict[str, object]] = []
    awaiting: list[dict[str, object]] = []
    for member in cast(list[dict[str, object]], evidence.get("members", [])):
        name = member.get("name")
        status = member.get("status")
        result: dict[str, object] = {"name": name, "status": status, "ok": None}
        if status != "complete":
            result["waiting_for"] = member.get("waiting_for")
            awaiting.append(result)
            member_results.append(result)
            continue
        if member.get("kind") == "directory":
            result["ok"] = True
            member_results.append(result)
            continue

        verification = cast(dict[str, object], member.get("verification") or {})
        method = verification.get("method")
        expected = cast(int | None, member.get("crc32_expected"))
        whole_crc = 0 if method == "crc32" else None
        blake = _new_blake(method, verification.get("expected")) if method == "blake2sp" else None
        checked = True
        for seg in cast(list[dict[str, object]], member.get("segments", [])):
            vpath = cast(str | None, seg.get("volume_path"))
            real = located.get(vpath or "")
            if real is None:
                real = _locate_volume(vpath, volume_dir)
            if real is None or not real.is_file():
                result["error"] = "volume not found"
                checked = False
                break
            data, err = _read_range(
                real, cast(int, seg["data_offset"]), cast(int, seg["data_size"]))
            if data is None:
                result["error"] = err
                checked = False
                break
            if seg.get("data_crc32") is not None:
                if crc32(data) & 0xFFFFFFFF != seg.get("data_crc32"):
                    result["error"] = "segment crc mismatch"
                    checked = False
                    break
            if whole_crc is not None:
                whole_crc = crc32(data, whole_crc)
            if blake is not None:
                blake.update(data)
        if checked and whole_crc is not None and expected is not None:
            if whole_crc & 0xFFFFFFFF != expected:
                result["error"] = "member crc mismatch"
                checked = False
        if checked and blake is not None:
            if blake.hexdigest() != verification.get("expected"):
                result["error"] = "member blake2sp mismatch"
                checked = False
        result["ok"] = checked
        member_results.append(result)

    return {
        "schema": "rarfile.evidence.verification",
        "version": EVIDENCE_VERSION,
        "complete_set": bool(
            cast(dict[str, object], evidence.get("summary", {})).get("volume_set_complete")),
        "ok": not volume_errors and all(r["ok"] is not False for r in member_results),
        "volumes": volume_results,
        "members": member_results,
        "awaiting_volumes": awaiting,
    }
