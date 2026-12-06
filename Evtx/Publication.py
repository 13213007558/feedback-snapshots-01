#    This file is part of python-evtx.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
"""
Bounded, resumable publication of EVTX records as XML fragments.

A checkpoint is only advanced after the sink has durably committed the
corresponding record.  Records are committed one at a time, so a failure in
the middle of a record cannot move the checkpoint past that record.
"""
from __future__ import annotations

import os
import json
import pathlib
import hashlib
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional, Tuple, Union

import Evtx.Evtx as evtx

CHECKPOINT_VERSION = 1

PathLike = Union[str, "os.PathLike[str]"]


__all__ = [
    "CHECKPOINT_VERSION",
    "Checkpoint",
    "CheckpointMismatch",
    "ChunkResult",
    "FailWrite",
    "LocalXmlSink",
    "PublicationError",
    "RecordFailure",
    "RecordPosition",
    "RunReport",
    "SinkWriteError",
    "SourceMismatch",
    "load_checkpoint",
    "publish",
    "save_checkpoint",
    "sha256_file",
]


class PublicationError(Exception):
    """Base class for publication and recovery errors."""


class SourceMismatch(PublicationError):
    """The source log does not match the log named by the checkpoint."""


class CheckpointMismatch(PublicationError):
    """The checkpoint and the receiver manifest disagree."""


class SinkWriteError(PublicationError):
    """A sink failed before it could commit a complete XML fragment."""

    def __init__(self, message: str, partial_bytes: int = 0):
        super(SinkWriteError, self).__init__(message)
        self.partial_bytes = partial_bytes


@dataclass(frozen=True)
class RecordPosition:
    """Uniquely locates one record in a source log."""

    source_path: str
    source_sha256: str
    chunk_index: int
    chunk_offset: int
    record_index: int
    record_offset: int
    record_number: int

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class Checkpoint:
    """The last record that the receiver has durably committed."""

    source_path: str
    source_sha256: str
    source_size: int
    chunk_index: int
    chunk_offset: int
    record_index: int
    record_offset: int
    record_number: int
    manifest_entries: int
    manifest_sha256: str
    version: int = CHECKPOINT_VERSION

    @classmethod
    def from_dict(cls, value: Dict[str, object]) -> "Checkpoint":
        if value.get("version") != CHECKPOINT_VERSION:
            raise CheckpointMismatch("unsupported checkpoint version: {!r}".format(value.get("version")))
        return cls(
            source_path=value["source_path"],
            source_sha256=value["source_sha256"],
            source_size=value["source_size"],
            chunk_index=value["chunk_index"],
            chunk_offset=value["chunk_offset"],
            record_index=value["record_index"],
            record_offset=value["record_offset"],
            record_number=value["record_number"],
            manifest_entries=value["manifest_entries"],
            manifest_sha256=value["manifest_sha256"],
            version=value["version"],
        )

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class ChunkResult:
    """Verification and delivery outcome for one chunk in one run."""

    chunk_index: int
    chunk_offset: int
    status: str
    verified: bool
    magic_ok: bool
    header_checksum_ok: bool
    data_checksum_ok: bool
    expected_record_count: int
    committed_count: int = 0
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class RecordFailure:
    """A record that could not be delivered after its chunk verified."""

    status: str
    position: RecordPosition
    chunk_verified: bool
    error: str
    xml_sha256: Optional[str] = None
    xml_bytes: Optional[int] = None
    partial_bytes: Optional[int] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class RunReport:
    """Reconciliation record for one publish attempt."""

    source_path: str
    source_sha256: str
    source_size: int
    status: str
    resumed_from: Optional[Checkpoint]
    first_attempt: Optional[RecordPosition]
    chunks: List[ChunkResult] = field(default_factory=list)
    committed: List[RecordPosition] = field(default_factory=list)
    failures: List[RecordFailure] = field(default_factory=list)
    manifest_entries: int = 0
    checkpoints_saved: int = 0
    manifest_recovered_entries: int = 0

    def to_dict(self) -> Dict[str, object]:
        result = asdict(self)
        result["resumed_from"] = self.resumed_from.to_dict() if self.resumed_from else None
        return result


@dataclass(frozen=True)
class FailWrite:
    """Inject one failure part-way through the matching record write."""

    chunk_index: int
    record_index: int
    fraction: float = 0.5

    def matches(self, position: RecordPosition) -> bool:
        return position.chunk_index == self.chunk_index and position.record_index == self.record_index


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: PathLike) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def fragment_name(position: RecordPosition) -> str:
    return "{:04d}-{:05d}-{}.xml".format(position.chunk_index, position.record_index, position.record_number)


def _fsync_directory(path: pathlib.Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class LocalXmlSink:
    """
    A local receiver that commits one XML fragment per record.

    A fragment is written to a staging file, fsynced, and atomically renamed
    into the incoming directory before it is added to the success manifest.
    A failure part-way through a stage write therefore leaves only a partial
    staging artifact, never a committed fragment or a manifest entry.
    """

    def __init__(self, root: PathLike, fail_write: Optional[FailWrite] = None):
        self.root = pathlib.Path(root)
        self.incoming_dir = self.root / "incoming"
        self.staging_dir = self.root / "staging"
        self.manifest_path = self.root / "manifest.jsonl"
        self.incoming_dir.mkdir(parents=True, exist_ok=True)
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self._fail_write = fail_write
        self._entries: List[Dict[str, object]] = []
        self._lines: List[bytes] = []
        self._digest = hashlib.sha256()
        self._load_manifest()

    def _load_manifest(self) -> None:
        if not self.manifest_path.exists():
            return
        with open(self.manifest_path, "rb") as f:
            for raw_line in f:
                if not raw_line.strip():
                    continue
                self._lines.append(raw_line)
                self._digest.update(raw_line)
                self._entries.append(json.loads(raw_line.decode("utf-8")))

    def manifest_entries(self) -> List[Dict[str, object]]:
        return [dict(entry) for entry in self._entries]

    def find_entry(self, position: RecordPosition) -> Optional[Dict[str, object]]:
        """Return the manifest entry for a record, if it was committed."""
        for entry in self._entries:
            if (
                entry["chunk_index"] == position.chunk_index
                and entry["record_index"] == position.record_index
                and entry["record_number"] == position.record_number
            ):
                return dict(entry)
        return None

    def manifest_stats(self) -> Tuple[int, str]:
        return len(self._lines), self._digest.hexdigest()

    def manifest_prefix_sha256(self, entries: int) -> str:
        if not 0 <= entries <= len(self._lines):
            raise CheckpointMismatch("manifest checkpoint index is out of range")
        if entries == len(self._lines):
            return self._digest.hexdigest()
        digest = hashlib.sha256()
        for line in self._lines[:entries]:
            digest.update(line)
        return digest.hexdigest()

    def fragment_path(self, position: RecordPosition) -> pathlib.Path:
        return self.incoming_dir / fragment_name(position)

    def staging_path(self, position: RecordPosition) -> pathlib.Path:
        return self.staging_dir / (fragment_name(position) + ".partial")

    def commit(self, position: RecordPosition, xml: str, source_size: int) -> Dict[str, object]:
        data = xml.encode("utf-8")
        staged = self.staging_path(position)
        fail = self._fail_write if self._fail_write and self._fail_write.matches(position) else None

        with open(staged, "wb") as f:
            if fail is not None:
                partial_bytes = int(len(data) * fail.fraction)
                f.write(data[:partial_bytes])
                f.flush()
                os.fsync(f.fileno())
                self._fail_write = None
                raise SinkWriteError(
                    "injected failure while writing {}".format(fragment_name(position)),
                    partial_bytes=partial_bytes,
                )
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

        os.replace(staged, self.fragment_path(position))
        _fsync_directory(self.incoming_dir)

        entry = {
            "sequence": len(self._entries) + 1,
            "source_path": position.source_path,
            "source_sha256": position.source_sha256,
            "source_size": source_size,
            "chunk_index": position.chunk_index,
            "chunk_offset": position.chunk_offset,
            "record_index": position.record_index,
            "record_offset": position.record_offset,
            "record_number": position.record_number,
            "xml_sha256": _sha256_bytes(data),
            "xml_bytes": len(data),
            "fragment": fragment_name(position),
        }
        line = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        with open(self.manifest_path, "ab") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        _fsync_directory(self.root)

        self._entries.append(entry)
        self._lines.append(line)
        self._digest.update(line)
        return dict(entry)


def load_checkpoint(path: PathLike) -> Optional[Checkpoint]:
    checkpoint_path = pathlib.Path(path)
    if not checkpoint_path.exists():
        return None
    with open(checkpoint_path, "r", encoding="utf-8") as f:
        return Checkpoint.from_dict(json.load(f))


def save_checkpoint(path: PathLike, checkpoint: Checkpoint) -> None:
    checkpoint_path = pathlib.Path(path)
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = checkpoint_path.with_name(checkpoint_path.name + ".tmp")
    with open(temporary, "w", encoding="utf-8") as f:
        json.dump(checkpoint.to_dict(), f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporary, checkpoint_path)
    _fsync_directory(checkpoint_path.parent)


def _chunk_integrity(chunk) -> Tuple[bool, bool, bool, Optional[str]]:
    magic_ok = False
    header_ok = False
    data_ok = False
    error = None
    try:
        magic_ok = chunk.check_magic()
        header_ok = chunk.calculate_header_checksum() == chunk.header_checksum()
        data_ok = chunk.calculate_data_checksum() == chunk.data_checksum()
    except Exception as e:
        # Malformed chunks can overrun or misparse while calculating checksums;
        # report them as unverified instead of aborting the whole publication.
        error = "{}: {}".format(type(e).__name__, e)
    return magic_ok, header_ok, data_ok, error


def _expected_record_count(chunk) -> int:
    first = chunk.log_first_record_number()
    last = chunk.log_last_record_number()
    return max(0, last - first + 1)


def _checkpoint_from_position(
    position: RecordPosition, source_size: int, manifest_entries: int, manifest_sha256: str
) -> Checkpoint:
    return Checkpoint(
        source_path=position.source_path,
        source_sha256=position.source_sha256,
        source_size=source_size,
        chunk_index=position.chunk_index,
        chunk_offset=position.chunk_offset,
        record_index=position.record_index,
        record_offset=position.record_offset,
        record_number=position.record_number,
        manifest_entries=manifest_entries,
        manifest_sha256=manifest_sha256,
    )


def _recovery_start(
    checkpoint: Optional[Checkpoint],
    entries: List[Dict[str, object]],
    manifest_sha256_at_prefix: Callable[[int], str],
    source_path: str,
    source_sha256: str,
) -> Tuple[Optional[Checkpoint], Optional[Dict[str, object]], int]:
    """
    Validate a checkpoint against the manifest and determine where to resume.

    The manifest is authoritative.  A checkpoint that lags a durably committed
    manifest is advanced to the last manifest entry; a checkpoint that claims
    an entry absent from the manifest is rejected.
    """
    if checkpoint is not None:
        if checkpoint.source_path != source_path or checkpoint.source_sha256 != source_sha256:
            raise SourceMismatch("checkpoint belongs to a different source log")
        if checkpoint.manifest_entries > len(entries):
            raise CheckpointMismatch("checkpoint is ahead of the receiver manifest")
        prefix_hash = manifest_sha256_at_prefix(checkpoint.manifest_entries)
        if prefix_hash != checkpoint.manifest_sha256:
            raise CheckpointMismatch("checkpoint manifest hash does not match the receiver manifest")
        if checkpoint.manifest_entries:
            entry = entries[checkpoint.manifest_entries - 1]
            for name in (
                "source_path",
                "source_sha256",
                "source_size",
                "chunk_index",
                "chunk_offset",
                "record_index",
                "record_offset",
                "record_number",
            ):
                if entry[name] != getattr(checkpoint, name):
                    raise CheckpointMismatch("checkpoint does not describe manifest entry {}".format(name))
        else:
            raise CheckpointMismatch("checkpoint must describe a committed manifest entry")

    if entries:
        last = entries[-1]
        recovered = len(entries) - (checkpoint.manifest_entries if checkpoint is not None else 0)
        return checkpoint, last, max(0, recovered)
    if checkpoint is not None and checkpoint.manifest_entries != 0:
        raise CheckpointMismatch("checkpoint is ahead of an empty receiver manifest")
    return checkpoint, None, 0


def publish(
    source_path: PathLike,
    sink: LocalXmlSink,
    checkpoint_path: Optional[PathLike] = None,
    max_chunks: Optional[int] = None,
) -> RunReport:
    """
    Publish verified records from an EVTX file into a local sink.

    Chunk verification happens before any record in that chunk is traversed.
    A record is added to the success manifest and checkpoint only after its
    complete XML fragment has been atomically committed.
    """
    source_text = os.fspath(source_path)
    source_size = os.path.getsize(source_path)
    source_sha256 = sha256_file(source_path)
    checkpoint_path = pathlib.Path(checkpoint_path) if checkpoint_path is not None else sink.root / "checkpoint.json"
    checkpoint = load_checkpoint(checkpoint_path)
    entries = sink.manifest_entries()
    checkpoint, recovery_entry, recovered_entries = _recovery_start(
        checkpoint,
        entries,
        sink.manifest_prefix_sha256,
        source_text,
        source_sha256,
    )

    start_chunk = 0
    start_record_index = -1
    if recovery_entry is not None:
        start_chunk = recovery_entry["chunk_index"]
        start_record_index = recovery_entry["record_index"]

    if entries:
        for entry in entries:
            if entry["source_path"] != source_text or entry["source_sha256"] != source_sha256:
                raise SourceMismatch("receiver manifest belongs to a different source log")

    report = RunReport(
        source_path=source_text,
        source_sha256=source_sha256,
        source_size=source_size,
        status="completed",
        resumed_from=checkpoint,
        first_attempt=None,
        manifest_recovered_entries=recovered_entries,
    )

    with evtx.Evtx(source_text) as log:
        total_chunks = log.get_file_header().chunk_count()
        for chunk_index, chunk in enumerate(log.chunks()):
            if max_chunks is not None and chunk_index >= max_chunks:
                if chunk_index < total_chunks:
                    report.status = "partial"
                break
            if chunk_index < start_chunk:
                continue

            magic_ok, header_ok, data_ok, integrity_error = _chunk_integrity(chunk)
            verified = magic_ok and header_ok and data_ok and integrity_error is None
            chunk_result = ChunkResult(
                chunk_index=chunk_index,
                chunk_offset=chunk.offset(),
                status="verified" if verified else "chunk_verification_failed",
                verified=verified,
                magic_ok=magic_ok,
                header_checksum_ok=header_ok,
                data_checksum_ok=data_ok,
                expected_record_count=_expected_record_count(chunk),
                error=integrity_error,
            )
            report.chunks.append(chunk_result)

            if not verified:
                report.status = "chunk_unverified"
                break

            for record_index, record in enumerate(chunk.records()):
                if chunk_index == start_chunk and record_index <= start_record_index:
                    continue

                position = RecordPosition(
                    source_path=source_text,
                    source_sha256=source_sha256,
                    chunk_index=chunk_index,
                    chunk_offset=chunk.offset(),
                    record_index=record_index,
                    record_offset=record.chunk_offset(),
                    record_number=record.record_num(),
                )
                if report.first_attempt is None:
                    report.first_attempt = position

                try:
                    xml = record.xml()
                except Exception as e:
                    report.failures.append(
                        RecordFailure(
                            status="serialization_failed",
                            position=position,
                            chunk_verified=True,
                            error="{}: {}".format(type(e).__name__, e),
                        )
                    )
                    report.status = "serialization_failed"
                    return report

                xml_bytes = xml.encode("utf-8")
                try:
                    entry = sink.commit(position, xml, source_size)
                except SinkWriteError as e:
                    report.failures.append(
                        RecordFailure(
                            status="write_failed",
                            position=position,
                            chunk_verified=True,
                            error=str(e),
                            xml_sha256=_sha256_bytes(xml_bytes),
                            xml_bytes=len(xml_bytes),
                            partial_bytes=e.partial_bytes,
                        )
                    )
                    report.status = "write_failed"
                    report.manifest_entries, _ = sink.manifest_stats()
                    return report

                report.committed.append(position)
                chunk_result.committed_count += 1
                report.manifest_entries, manifest_sha256 = sink.manifest_stats()
                checkpoint = _checkpoint_from_position(
                    position, source_size, report.manifest_entries, manifest_sha256
                )
                save_checkpoint(checkpoint_path, checkpoint)
                report.checkpoints_saved += 1

    if report.committed and report.status == "completed":
        numbers = [position.record_number for position in report.committed]
        if numbers != list(range(numbers[0], numbers[0] + len(numbers))):
            raise CheckpointMismatch("published records are not contiguous")

    report.manifest_entries, _ = sink.manifest_stats()
    return report
