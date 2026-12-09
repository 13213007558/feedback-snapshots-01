"""
Offline audit of HTTP/2 PRIORITY frame recordings.

The inspector walks raw HTTP/2 frame bytes the way an offline checker would:
recordings may arrive as one blob, as an arbitrary sequence of read chunks, or
from a binary file.  Frame reassembly is driven by the nine-byte frame header,
so the decoded frames, the per-stream dependency state and the reported error
boundaries are identical for every chunk split position.

A PRIORITY frame (type ``0x02``) carries exactly five payload bytes: the
31-bit dependency stream id plus the exclusive bit, and one weight byte
(RFC 9113, Section 6.3).  The same five-byte structure is embedded in the
optional PRIORITY section of a HEADERS frame (RFC 9113, Section 6.2).  Both
paths are interpreted through :class:`~hyperframe.frame.Priority`, and a
dependency update is published only after the whole frame body has been parsed
successfully.  In particular:

* a complete PRIORITY frame updates only the stream named by its frame header
  (``frame.stream_id``); the ``depends_on`` field names its parent and is never
  used as the state key;
* a body whose length is not exactly five bytes, or whose priority structure
  cannot be decoded, is reported as a malformed frame with the underlying
  exception type and leaves the dependency table untouched;
* a capture that ends inside a header or body is reported as truncated and
  never produces an update;
* a bounded but invalid frame is skipped at its declared ``9 + length``
  boundary, so the following healthy control frame (for example a PING on
  stream 0) is decoded with the correct stream attribution;
* each :class:`PriorityChecker` / :class:`PrioritySessionReport` owns its own
  state, so independent recordings (separate connections/sessions) never share
  dependency state.

The module is deliberately single-pass and allocation-light so that scanning
thousands of small frames adds only the bookkeeping required by the audit.

.. versionadded:: 6.2.0
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from .exceptions import HyperframeError
from .frame import Frame, HeadersFrame, PriorityFrame

#: HTTP/2 frame header size: 3 length bytes + 1 type + 1 flags + 4 stream id.
FRAME_HEADER_SIZE = 9

#: PRIORITY payload size: 4 dependency/exclusive bytes + 1 weight byte.
PRIORITY_BODY_LENGTH = 5

#: Wire layout of the nine-byte frame header (see ``Frame.parse_frame_header``).
_HEADER_STRUCT = struct.Struct(">HBBBL")

#: Default read granularity when a binary file object is supplied.
DEFAULT_READ_CHUNK = 65536

#: Issue kind: fewer than nine bytes remain at a header position at EOF.
TRUNCATED_HEADER = "truncated_header"

#: Issue kind: the header is complete but the declared body is missing at EOF.
TRUNCATED_BODY = "truncated_body"

#: Issue kind: a complete declared frame failed construction or body parsing.
MALFORMED_FRAME = "malformed_frame"

#: Issue kind: the nine-byte header could not be decoded at all.
INVALID_HEADER = "invalid_header"

#: Recording consumed without any integrity issue.
INTEGRITY_COMPLETE = "complete"

#: The capture ends inside a frame header or body.
INTEGRITY_TRUNCATED = "truncated"

#: At least one bounded frame failed validation.
INTEGRITY_MALFORMED = "malformed"

Source = bytes | bytearray | memoryview | BinaryIO | Iterable[bytes]


@dataclass(frozen=True)
class PriorityUpdate:
    """
    One confirmed dependency update for the stream named by a frame header.
    """

    #: Session/recording identifier the frame belonged to.
    session_id: str

    #: The stream this PRIORITY information is attached to (header stream id).
    stream_id: int

    #: The stream this stream depends on, with the exclusive bit masked off.
    depends_on: int

    #: The raw eight-bit weight byte from the wire (``0``..``255``).
    #: RFC 9113 encodes the advertised weight as ``stream_weight + 1``.
    stream_weight: int

    #: Whether the exclusive dependency bit was set.
    exclusive: bool

    #: Absolute offset of the frame header in the recording.
    offset: int

    #: Zero-based ordinal of the frame among successfully decoded frames.
    frame_index: int

    #: Class name of the carrying frame (``PriorityFrame`` or ``HeadersFrame``).
    frame_kind: str

    @property
    def rfc_weight(self) -> int:
        """The RFC weight value in the range ``1``..``256``."""
        return self.stream_weight + 1

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "session_id": self.session_id,
            "stream_id": self.stream_id,
            "depends_on": self.depends_on,
            "stream_weight": self.stream_weight,
            "rfc_weight": self.rfc_weight,
            "exclusive": self.exclusive,
            "offset": self.offset,
            "frame_index": self.frame_index,
            "frame_kind": self.frame_kind,
        }


@dataclass(frozen=True)
class PriorityIssue:
    """
    A single framing or validation problem encountered while scanning a recording.
    """

    #: Session/recording identifier.
    session_id: str

    #: One of the ``*_`` issue kind constants.
    kind: str

    #: Absolute offset of the problem frame header relative to the recording.
    offset: int

    #: Human-readable description, including the underlying error text.
    message: str

    #: Actual hyperframe exception class name (for example ``InvalidFrameError``).
    error_type: str | None = None

    #: Body length declared by the frame header, when decoded.
    declared_length: int | None = None

    #: Number of relevant bytes actually available at the failure boundary.
    available_length: int | None = None

    #: Frame type byte from the header, when decoded.
    frame_type: int | None = None

    #: Stream identifier from the header, when decoded.
    stream_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        result: dict[str, Any] = {
            "session_id": self.session_id,
            "kind": self.kind,
            "offset": self.offset,
            "message": self.message,
        }
        if self.error_type is not None:
            result["error_type"] = self.error_type
        if self.declared_length is not None:
            result["declared_length"] = self.declared_length
        if self.available_length is not None:
            result["available_length"] = self.available_length
        if self.frame_type is not None:
            result["frame_type"] = self.frame_type
        if self.stream_id is not None:
            result["stream_id"] = self.stream_id
        return result


@dataclass(frozen=True)
class PriorityFrameRecord:
    """
    A fully decoded frame together with its position in the recording.
    """

    #: Zero-based ordinal among successfully decoded frames.
    index: int

    #: Absolute offset of the nine-byte frame header.
    offset: int

    #: Body length declared by the header.
    length: int

    #: The parsed hyperframe frame object.
    frame: Frame


@dataclass
class PrioritySessionReport:
    """
    Audit result for one independent recording / connection session.
    """

    #: Caller-supplied session identifier.
    session_id: str

    #: Whether PRIORITY sections carried by HEADERS frames also update state.
    include_headers_priority: bool = True

    #: Number of fully decoded frames.
    frame_count: int = 0

    #: Number of decoded frames carrying PRIORITY information.
    priority_count: int = 0

    #: Decoded frame counts keyed by numeric frame type byte.
    frame_type_counts: dict[int, int] = field(default_factory=dict)

    #: Decoded frame counts keyed by hyperframe class name.
    frame_name_counts: dict[str, int] = field(default_factory=dict)

    #: Every confirmed priority update in chronological order.
    updates: list[PriorityUpdate] = field(default_factory=list)

    #: Framing/validation issues in discovery order.
    issues: list[PriorityIssue] = field(default_factory=list)

    @property
    def dependencies(self) -> dict[int, PriorityUpdate]:
        """
        Latest confirmed dependency update for each owning stream id.

        The key is always the frame header's stream identifier; dependency
        targets (``depends_on``) are never used as keys.
        """
        return {update.stream_id: update for update in self.updates}

    @property
    def integrity(self) -> str:
        """Overall integrity: ``complete``, ``truncated`` or ``malformed``."""
        kinds = {issue.kind for issue in self.issues}
        if TRUNCATED_HEADER in kinds or TRUNCATED_BODY in kinds:
            return INTEGRITY_TRUNCATED
        if kinds:
            return INTEGRITY_MALFORMED
        return INTEGRITY_COMPLETE

    @property
    def ok(self) -> bool:
        """True when no framing or validation issue was observed."""
        return not self.issues

    def dependency_for(self, stream_id: int) -> PriorityUpdate | None:
        """Return the latest confirmed dependency update for ``stream_id``."""
        return self.dependencies.get(stream_id)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable report."""
        return {
            "session_id": self.session_id,
            "integrity": self.integrity,
            "ok": self.ok,
            "frame_count": self.frame_count,
            "priority_count": self.priority_count,
            "frame_type_counts": {
                str(frame_type): count
                for frame_type, count in sorted(self.frame_type_counts.items())
            },
            "frame_name_counts": dict(sorted(self.frame_name_counts.items())),
            "dependencies": {
                str(stream_id): update.to_dict()
                for stream_id, update in sorted(self.dependencies.items())
            },
            "updates": [update.to_dict() for update in self.updates],
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass
class PriorityAuditReport:
    """
    Aggregated audit results for several mutually independent sessions.
    """

    #: One report per session, in audit order.
    sessions: list[PrioritySessionReport]

    @property
    def ok(self) -> bool:
        """True only when every session scanned without issues."""
        return bool(self.sessions) and all(session.ok for session in self.sessions)

    @property
    def integrity(self) -> str:
        """Worst integrity state across sessions."""
        if any(session.integrity == INTEGRITY_TRUNCATED for session in self.sessions):
            return INTEGRITY_TRUNCATED
        if any(session.integrity != INTEGRITY_COMPLETE for session in self.sessions):
            return INTEGRITY_MALFORMED
        return INTEGRITY_COMPLETE

    def session(self, session_id: str) -> PrioritySessionReport:
        """Return the report for ``session_id``."""
        for report in self.sessions:
            if report.session_id == session_id:
                return report
        raise KeyError(session_id)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable report."""
        return {
            "ok": self.ok,
            "integrity": self.integrity,
            "session_count": len(self.sessions),
            "sessions": [session.to_dict() for session in self.sessions],
        }


def _decode_header_fields(header: memoryview) -> tuple[int, int, int, int]:
    """Decode ``(declared_length, frame_type, flags, stream_id)`` from 9 bytes."""
    length_high, length_low, frame_type, flags, stream_raw = _HEADER_STRUCT.unpack(header)
    declared_length = (length_high << 8) | length_low
    stream_id = stream_raw & 0x7FFFFFFF  # mask the reserved bit, RFC 9113 §4.1
    return declared_length, frame_type, flags, stream_id


class PriorityRecordingReader:
    """
    Reassemble HTTP/2 frames from arbitrarily chunked raw bytes.

    Feed chunks with :meth:`feed`; every frame that becomes complete is decoded
    and returned as a :class:`PriorityFrameRecord`.  Chunk boundaries never
    affect the result.  After the final chunk call :meth:`finish` to classify
    a leftover partial frame as a :class:`PriorityIssue`.

    A bounded frame whose header construction or body parsing fails is recorded
    as an issue and the reader advances by the declared ``9 + length`` boundary,
    so later frames stay aligned.  No dependency state is touched by this
    reader; state updates are published by :class:`PriorityChecker` only for
    successfully decoded records.
    """

    def __init__(self, session_id: str = "", *, strict_unknown: bool = False) -> None:
        #: Session identifier stamped on every issue.
        self.session_id = session_id

        #: Forwarded to :meth:`Frame.parse_frame_header`.
        self.strict_unknown = strict_unknown

        self._buffer = bytearray()
        #: Parse position relative to the start of ``self._buffer``.
        self._pos = 0
        #: Absolute recording offset corresponding to ``self._buffer[0]``.
        self._absolute = 0
        self._next_index = 0

        #: All issues discovered while draining and finishing.
        self.issues: list[PriorityIssue] = []

    def feed(self, chunk: bytes | bytearray | memoryview | None) -> list[PriorityFrameRecord]:
        """Append one read chunk and decode every frame now complete."""
        if chunk:
            self._buffer.extend(chunk)
        return self._drain()

    def finish(self) -> list[PriorityIssue]:
        """
        Flush the end of a finite recording.

        Classifies any bytes left after the last fully consumed frame as a
        truncated header or truncated body and appends the issue.  Returns the
        newly created residue issues.
        """
        residue = len(self._buffer) - self._pos
        if residue <= 0:
            return []

        offset = self._absolute + self._pos
        if residue < FRAME_HEADER_SIZE:
            issue = PriorityIssue(
                session_id=self.session_id,
                kind=TRUNCATED_HEADER,
                offset=offset,
                message=(
                    f"Truncated frame header at offset {offset}: expected "
                    f"{FRAME_HEADER_SIZE} bytes, {residue} present at end of recording"
                ),
                available_length=residue,
            )
            self.issues.append(issue)
            return [issue]

        header_view = memoryview(self._buffer)[self._pos:self._pos + FRAME_HEADER_SIZE]
        try:
            declared_length, frame_type, _flags, stream_id = _decode_header_fields(header_view)
        except struct.error:
            issue = PriorityIssue(
                session_id=self.session_id,
                kind=INVALID_HEADER,
                offset=offset,
                message=f"Invalid frame header at offset {offset}: could not decode nine header bytes",
                available_length=residue,
            )
            self.issues.append(issue)
            return [issue]
        finally:
            header_view.release()

        body_available = residue - FRAME_HEADER_SIZE
        issue = PriorityIssue(
            session_id=self.session_id,
            kind=TRUNCATED_BODY,
            offset=offset,
            message=(
                f"Truncated frame body at offset {offset} (type 0x{frame_type:02X}, "
                f"stream {stream_id}): header declares {declared_length} body bytes "
                f"but only {body_available} are present before end of recording"
            ),
            declared_length=declared_length,
            available_length=body_available,
            frame_type=frame_type,
            stream_id=stream_id,
        )
        self.issues.append(issue)
        return [issue]

    def _drain(self) -> list[PriorityFrameRecord]:
        produced: list[PriorityFrameRecord] = []
        buffer = self._buffer

        while True:
            remaining = len(buffer) - self._pos
            if remaining < FRAME_HEADER_SIZE:
                break

            header_start = self._pos
            header_view = memoryview(buffer)[header_start:header_start + FRAME_HEADER_SIZE]
            try:
                declared_length, frame_type, _flags, stream_id = _decode_header_fields(header_view)
            except struct.error:
                issue = PriorityIssue(
                    session_id=self.session_id,
                    kind=INVALID_HEADER,
                    offset=self._absolute + header_start,
                    message="Invalid frame header: could not decode the nine header bytes",
                )
                self.issues.append(issue)
                break
            finally:
                header_view.release()

            frame_end = header_start + FRAME_HEADER_SIZE + declared_length
            if len(buffer) < frame_end:
                # The header is complete but the declared body has not arrived.
                break

            try:
                frame, _length = Frame.parse_frame_header(
                    memoryview(buffer)[header_start:header_start + FRAME_HEADER_SIZE],
                    strict=self.strict_unknown,
                )
            except HyperframeError as err:
                # The nine header bytes are self-describing, so the frame has a
                # known declared boundary even when construction/validation
                # rejected it (for example PRIORITY on stream 0, or a strict
                # unknown frame type).  Report it and skip the whole frame so
                # the next frame stays aligned.
                offset = self._absolute + header_start
                issue = PriorityIssue(
                    session_id=self.session_id,
                    kind=MALFORMED_FRAME,
                    offset=offset,
                    message=(
                        f"Malformed frame header at offset {offset} "
                        f"(type 0x{frame_type:02X}, stream {stream_id}): "
                        f"{type(err).__name__}: {err}"
                    ),
                    error_type=type(err).__name__,
                    declared_length=declared_length,
                    available_length=declared_length,
                    frame_type=frame_type,
                    stream_id=stream_id,
                )
                self.issues.append(issue)
                self._pos = frame_end
                continue

            # Copy the body out of the persistent reassembly buffer before
            # parsing: some frame types retain slices of the body view, and a
            # later compaction must not resize an exported buffer.
            body_bytes = bytes(buffer[header_start + FRAME_HEADER_SIZE:frame_end])
            try:
                frame.parse_body(memoryview(body_bytes))
            except HyperframeError as err:
                offset = self._absolute + header_start
                issue = PriorityIssue(
                    session_id=self.session_id,
                    kind=MALFORMED_FRAME,
                    offset=offset,
                    message=(
                        f"Malformed {type(frame).__name__} at offset {offset}: "
                        f"{type(err).__name__}: {err}"
                    ),
                    error_type=type(err).__name__,
                    declared_length=declared_length,
                    available_length=declared_length,
                    frame_type=frame.type if isinstance(frame.type, int) else frame_type,
                    stream_id=frame.stream_id,
                )
                self.issues.append(issue)
            else:
                record = PriorityFrameRecord(
                    index=self._next_index,
                    offset=self._absolute + header_start,
                    length=declared_length,
                    frame=frame,
                )
                self._next_index += 1
                produced.append(record)

            # Always advance by the declared boundary, including on the error
            # path: success state and consumption boundary must move together.
            self._pos = frame_end

        if self._pos:
            del buffer[:self._pos]
            self._absolute += self._pos
            self._pos = 0

        return produced


class PriorityChecker:
    """
    Stateful offline priority inspector for one recording/session.

    Feed chunks with :meth:`feed` and call :meth:`finish` at end of capture.
    The :attr:`report` contains the per-stream dependency table, the ordered
    updates and every issue.  Use a separate checker (or
    :func:`audit_sessions`) for each independent connection.
    """

    def __init__(
        self,
        session_id: str = "",
        *,
        include_headers_priority: bool = True,
        strict_unknown: bool = False,
    ) -> None:
        self.session_id = session_id
        self.include_headers_priority = include_headers_priority
        self.reader = PriorityRecordingReader(session_id, strict_unknown=strict_unknown)
        self.report = PrioritySessionReport(
            session_id=session_id,
            include_headers_priority=include_headers_priority,
        )
        self._synced_issues = 0

    def feed(self, chunk: bytes | bytearray | memoryview | None) -> list[PriorityFrameRecord]:
        """Feed one read chunk and update the dependency state for new frames."""
        records = self.reader.feed(chunk)
        for record in records:
            self._observe(record)
        self._sync_issues()
        return records

    def finish(self) -> PrioritySessionReport:
        """Mark the capture complete and return the final session report."""
        self.reader.finish()
        self._sync_issues()
        return self.report

    def _sync_issues(self) -> None:
        issues = self.reader.issues
        while self._synced_issues < len(issues):
            self.report.issues.append(issues[self._synced_issues])
            self._synced_issues += 1

    def _observe(self, record: PriorityFrameRecord) -> None:
        frame = record.frame
        self.report.frame_count += 1

        frame_name = type(frame).__name__
        self.report.frame_name_counts[frame_name] = (
            self.report.frame_name_counts.get(frame_name, 0) + 1
        )
        if isinstance(frame.type, int):
            self.report.frame_type_counts[frame.type] = (
                self.report.frame_type_counts.get(frame.type, 0) + 1
            )

        if isinstance(frame, PriorityFrame):
            priority_frame: PriorityFrame | HeadersFrame = frame
        elif (
            self.include_headers_priority
            and isinstance(frame, HeadersFrame)
            and "PRIORITY" in frame.flags
        ):
            priority_frame = frame
        else:
            return

        # Both PriorityFrame and HeadersFrame inherit the Priority mixin, so
        # the dependency attributes are available on the narrowed union.
        self.report.priority_count += 1
        update = PriorityUpdate(
            session_id=self.session_id,
            stream_id=priority_frame.stream_id,
            depends_on=priority_frame.depends_on,
            stream_weight=priority_frame.stream_weight,
            exclusive=priority_frame.exclusive,
            offset=record.offset,
            frame_index=record.index,
            frame_kind=frame_name,
        )
        # Append only after parse_body returned successfully; the report's
        # dependency view is derived from this ordered list, so a failed frame
        # can never leave a half-applied update.
        self.report.updates.append(update)


def _iter_source_chunks(source: Source, chunk_size: int | None) -> Iterable[bytes | bytearray | memoryview]:
    if isinstance(source, bytes | bytearray | memoryview):
        if chunk_size is None:
            yield source
            return
        size = max(1, chunk_size)
        for start in range(0, len(source), size):
            yield source[start:start + size]
        return

    read = getattr(source, "read", None)
    if callable(read):
        size = chunk_size or DEFAULT_READ_CHUNK
        while True:
            chunk = read(size)
            if not chunk:
                return
            yield chunk
        return

    for chunk in source:
        yield chunk


def audit_recording(
    source: Source,
    *,
    session_id: str = "recording",
    chunk_size: int | None = None,
    include_headers_priority: bool = True,
    strict_unknown: bool = False,
) -> PrioritySessionReport:
    """
    Audit one complete recording supplied as bytes, a chunk iterable or a file.

    ``chunk_size`` splits an in-memory blob into fixed-size feeds; pass ``None``
    to feed it in one call.  The resulting report is independent of the chosen
    split.
    """
    checker = PriorityChecker(
        session_id=session_id,
        include_headers_priority=include_headers_priority,
        strict_unknown=strict_unknown,
    )
    for chunk in _iter_source_chunks(source, chunk_size):
        checker.feed(chunk)
    return checker.finish()


def audit_sessions(
    sessions: Mapping[str, Source],
    *,
    chunk_size: int | None = None,
    include_headers_priority: bool = True,
    strict_unknown: bool = False,
) -> PriorityAuditReport:
    """
    Audit several independent recordings keyed by session id.

    Each session gets its own reader and dependency table; damage in one
    session cannot affect another.
    """
    reports = [
        audit_recording(
            payload,
            session_id=session_id,
            chunk_size=chunk_size,
            include_headers_priority=include_headers_priority,
            strict_unknown=strict_unknown,
        )
        for session_id, payload in sessions.items()
    ]
    return PriorityAuditReport(sessions=reports)


def _format_frame_line(record: PriorityFrameRecord) -> str:
    frame = record.frame
    frame_type = frame.type if isinstance(frame.type, int) else -1
    return (
        f"FRAME #{record.index} offset={record.offset} "
        f"type={type(frame).__name__}(0x{frame_type:02X}) "
        f"stream={frame.stream_id} length={record.length}"
    )


def _format_update_line(update: PriorityUpdate) -> str:
    return (
        f"PRIORITY offset={update.offset} frame=#{update.frame_index} "
        f"kind={update.frame_kind} stream={update.stream_id} "
        f"depends_on={update.depends_on} weight={update.stream_weight} "
        f"rfc_weight={update.rfc_weight} exclusive={int(update.exclusive)}"
    )


def _format_issue_line(issue: PriorityIssue) -> str:
    boundary = []
    if issue.declared_length is not None:
        boundary.append(f"declared={issue.declared_length}")
    if issue.available_length is not None:
        boundary.append(f"available={issue.available_length}")
    boundary_text = " ".join(boundary)
    error_text = f" error={issue.error_type}" if issue.error_type else ""
    return (
        f"ISSUE {issue.kind} offset={issue.offset}{error_text} "
        f"{boundary_text} {issue.message}"
    )


def _audit_text_file(
    path: str,
    *,
    chunk_size: int | None,
    include_headers_priority: bool,
    strict_unknown: bool,
    out: Any,
) -> int:
    if path == "-":
        session_id = "stdin"
        stream: BinaryIO = sys.stdin.buffer
        close_stream = False
    else:
        session_id = path
        stream = open(path, "rb")  # noqa: SIM115 - closed in finally
        close_stream = True
    try:
        checker = PriorityChecker(
            session_id=session_id,
            include_headers_priority=include_headers_priority,
            strict_unknown=strict_unknown,
        )
        printed_issues = 0
        read_size = chunk_size or DEFAULT_READ_CHUNK
        while True:
            chunk = stream.read(read_size)
            if not chunk:
                break
            records = checker.feed(chunk)
            while printed_issues < len(checker.report.issues):
                print(_format_issue_line(checker.report.issues[printed_issues]), file=out)
                printed_issues += 1
            for record in records:
                print(_format_frame_line(record), file=out)
                frame = record.frame
                carries_priority = isinstance(frame, PriorityFrame) or (
                    include_headers_priority
                    and isinstance(frame, HeadersFrame)
                    and "PRIORITY" in frame.flags
                )
                if carries_priority:
                    print(_format_update_line(checker.report.updates[-1]), file=out)
        report = checker.finish()
        while printed_issues < len(report.issues):
            print(_format_issue_line(report.issues[printed_issues]), file=out)
            printed_issues += 1
        print(
            f"SUMMARY session={report.session_id} integrity={report.integrity} "
            f"frames={report.frame_count} priority_updates={report.priority_count} "
            f"issues={len(report.issues)}",
            file=out,
        )
        for update in report.updates:
            print(
                f"DEPENDENCY stream={update.stream_id} -> depends_on={update.depends_on} "
                f"weight={update.stream_weight} exclusive={int(update.exclusive)}",
                file=out,
            )
        return 1 if report.issues else 0
    finally:
        if close_stream:
            stream.close()


def main(argv: list[str] | None = None) -> int:
    """Command line entry point: audit one or more recording files."""
    parser = argparse.ArgumentParser(
        prog="python -m hyperframe.priority_audit",
        description="Audit PRIORITY frames and dependency state in HTTP/2 recordings.",
    )
    parser.add_argument("paths", nargs="+", help="Recording files to audit (use '-' for stdin).")
    parser.add_argument("--json", action="store_true", help="Emit JSON reports instead of terminal records.")
    parser.add_argument("--chunk-size", type=int, default=None, help="Feed files in fixed-size chunks.")
    parser.add_argument("--strict-unknown", action="store_true", help="Reject unknown frame types via strict header parsing.")
    parser.add_argument(
        "--no-headers-priority",
        action="store_true",
        help="Do not treat the PRIORITY flag on HEADERS frames as dependency updates.",
    )
    args = parser.parse_args(argv)

    kwargs = {
        "chunk_size": args.chunk_size,
        "include_headers_priority": not args.no_headers_priority,
        "strict_unknown": args.strict_unknown,
    }

    if args.json:
        sessions = [
            audit_recording(_read_source(path), session_id=path, **kwargs)
            for path in args.paths
        ]
        if len(sessions) == 1:
            json.dump(sessions[0].to_dict(), sys.stdout, ensure_ascii=False, indent=2)
        else:
            json.dump(
                PriorityAuditReport(sessions=sessions).to_dict(),
                sys.stdout,
                ensure_ascii=False,
                indent=2,
            )
        sys.stdout.write("\n")
        return 1 if any(not session.ok for session in sessions) else 0

    exit_code = 0
    for path in args.paths:
        code = _audit_text_file(
            path,
            chunk_size=args.chunk_size,
            include_headers_priority=not args.no_headers_priority,
            strict_unknown=args.strict_unknown,
            out=sys.stdout,
        )
        exit_code = exit_code or code
    return exit_code


def _read_source(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read()
    with open(path, "rb") as handle:
        return handle.read()


if __name__ == "__main__":
    raise SystemExit(main())
