##############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE.
#
##############################################################################
"""Pack-safe, resumable and bounded transaction-range archive reading.

An archive/replication service reads a FileStorage transaction log in
batches and records how far it has delivered.  The progress credential
must be the immutable transaction id (TID, an 8-byte monotonic
time-stamp), *not* a physical file offset:

* A pack rewrites the data file.  Reachable transactions are copied to
  ``<file>.pack`` with newly assigned offsets and the packed file is
  atomically renamed over the live ``<file>``.  Transactions whose
  records are all garbage are omitted altogether.
* New transactions are appended to the replacement file and keep their
  original, monotonically increasing TIDs.

Resuming from a byte offset therefore makes the same numeric position
point at a different transaction after a pack, while resuming with an
inclusive ``iterator(start=tid)`` silently re-delivers the checkpoint
transaction when it survives or jumps to the next surviving transaction
when the checkpoint interval was recycled.

This module resolves a TID checkpoint against the *current* physical log
and gives the archive service one of four explicit outcomes:

``start``
    No checkpoint: delivery begins at the first transaction.
``exact``
    The checkpoint TID is present; delivery continues strictly after
    it, so the acknowledged transaction is never delivered twice.
``gap``
    The checkpoint TID (and possibly a run of published transactions
    around it) was removed by pack.  A :class:`ArchiveGap` records the
    real TID bounds of the hole and streaming resumes at the first
    surviving transaction.  The hole is reported, never silently filled
    with a different range.
``ahead``
    The checkpoint TID is newer than every TID in the opened file
    (a foreign or empty generation).  Nothing is fabricated.

Reading is streaming: transaction headers are walked with bounded
seeks and transactions/data records are yielded one at a time.  No list
of transactions or payloads is accumulated, so archiving a 32 MiB
incremental range adds only a small, bounded amount of RSS.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any
from typing import Iterator
from typing import Optional
from typing import Union

from ZODB.FileStorage.FileStorage import FileStorageFormatError
from ZODB.FileStorage.FileStorage import TransactionRecord
from ZODB.FileStorage.FileStorage import packed_version
from ZODB.FileStorage.format import TRANS_HDR_LEN
from ZODB.FileStorage.format import CorruptedDataError
from ZODB.FileStorage.format import FileStorageFormatter
from ZODB.POSException import StorageError
from ZODB.utils import p64
from ZODB.utils import u64
from ZODB.utils import z64


logger = logging.getLogger("ZODB.FileStorage.archive")

#: Default bound on the number of transactions per batch.  The byte
#: bound is intentionally opt-in because a single transaction may be
#: larger than any sensible batch target.
DEFAULT_MAX_TRANSACTIONS = 256

_CHECKPOINT_FORMAT = 1
_EPOCH_DOMAIN = b"ZODB-FileStorage-archive-epoch-v1"


class ArchiveError(StorageError):
    """Base class for archive cursor errors."""


class ArchiveCheckpointError(ArchiveError):
    """A continuation credential cannot be interpreted for this log."""


def coerce_tid(value: Union[bytes, int, str, None]) -> Optional[bytes]:
    """Normalize a TID (8-byte bytes, integer or hex string) to bytes."""
    if value is None:
        return None
    if isinstance(value, bytes):
        tid = value
    elif isinstance(value, int):
        if value < 0 or value > 0xFFFFFFFFFFFFFFFF:
            raise ArchiveCheckpointError(
                "TID out of uint64 range: %r" % (value,))
        tid = p64(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if len(text) != 16:
            raise ArchiveCheckpointError(
                "TID hex must be 16 characters: %r" % (value,))
        try:
            tid = bytes.fromhex(text)
        except ValueError as exc:
            raise ArchiveCheckpointError(
                "Invalid TID hex: %r" % (value,)) from exc
    else:
        raise ArchiveCheckpointError("Unsupported TID value: %r" % (value,))
    if len(tid) != 8:
        raise ArchiveCheckpointError(
            "TID must be exactly 8 bytes: %r" % (tid,))
    return tid


def tid_hex(tid: Optional[bytes]) -> Optional[str]:
    return None if tid is None else tid.hex()


@dataclasses.dataclass(frozen=True)
class ArchiveCheckpoint:
    """Durable continuation credential for an archive consumer.

    ``tid`` is the last transaction id fully delivered and acknowledged
    downstream.  ``epoch`` is an advisory fingerprint of the physical
    log generation the credential was produced against; it is never
    used as a resume offset and a mismatch only flags a pack handoff.
    """

    tid: bytes
    epoch: Optional[str] = None
    batches: int = 0

    def __post_init__(self) -> None:
        tid = coerce_tid(self.tid)
        if tid is None:
            raise ArchiveCheckpointError("ArchiveCheckpoint requires a TID")
        object.__setattr__(self, "tid", tid)
        if self.batches < 0:
            raise ArchiveCheckpointError("batches must be non-negative")

    @property
    def tid_hex(self) -> str:
        return self.tid.hex()

    @property
    def tid_int(self) -> int:
        return u64(self.tid)

    def advanced(
        self,
        tid: Union[bytes, int, str],
        epoch: Optional[str] = None,
    ) -> "ArchiveCheckpoint":
        """Return the credential after delivering ``tid``."""
        return dataclasses.replace(
            self,
            tid=coerce_tid(tid),
            epoch=self.epoch if epoch is None else epoch,
            batches=self.batches + 1,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": _CHECKPOINT_FORMAT,
            "tid": self.tid.hex(),
            "epoch": self.epoch,
            "batches": self.batches,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ArchiveCheckpoint":
        if (not isinstance(data, dict)
                or data.get("format") != _CHECKPOINT_FORMAT):
            raise ArchiveCheckpointError(
                "Unsupported checkpoint document: %r" % (data,))
        return cls(
            tid=data["tid"],
            epoch=data.get("epoch"),
            batches=int(data.get("batches", 0)),
        )

    def to_token(self) -> str:
        """Serialize to a URL-safe opaque token for external ledgers."""
        payload = json.dumps(
            self.to_dict(), separators=(",", ":"), sort_keys=True)
        encoded = base64.urlsafe_b64encode(payload.encode("utf-8"))
        return encoded.decode("ascii")

    @classmethod
    def from_token(cls, token: str) -> "ArchiveCheckpoint":
        try:
            raw = base64.urlsafe_b64decode(token.encode("ascii"))
            return cls.from_dict(json.loads(raw.decode("utf-8")))
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ArchiveCheckpointError(
                "Invalid archive checkpoint token") from exc

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "ArchiveCheckpoint":
        return cls.from_dict(json.loads(text))


@dataclasses.dataclass(frozen=True)
class ArchiveGap:
    """An explicitly reported interval that pack recycled.

    The archive had published progress up to ``checkpoint`` (the
    credential TID).  In the current log that TID is absent.
    ``first_available`` is the first real transaction TID now readable at
    or after the hole (``None`` if the file ends before it), and
    ``nearest_before`` is the last real TID still present before the
    credential (``None`` if the hole reaches the start of the file).
    All bounds are genuine transaction ids from the storage.
    """

    checkpoint: bytes
    first_available: Optional[bytes]
    nearest_before: Optional[bytes]
    reason: str = "packed_away"

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "checkpoint", coerce_tid(self.checkpoint))
        object.__setattr__(
            self, "first_available", coerce_tid(self.first_available))
        object.__setattr__(
            self, "nearest_before", coerce_tid(self.nearest_before))

    @property
    def checkpoint_hex(self) -> str:
        return self.checkpoint.hex()

    @property
    def first_available_hex(self) -> Optional[str]:
        return tid_hex(self.first_available)

    @property
    def nearest_before_hex(self) -> Optional[str]:
        return tid_hex(self.nearest_before)

    def to_dict(self) -> dict[str, Any]:
        return {
            "reason": self.reason,
            "checkpoint_tid": self.checkpoint.hex(),
            "first_available_tid": tid_hex(self.first_available),
            "nearest_before_tid": tid_hex(self.nearest_before),
        }

    def describe(self) -> str:
        upper = self.first_available.hex() if self.first_available else "<eof>"
        lower = self.nearest_before.hex() if self.nearest_before else "<start>"
        return (
            "archive gap: published checkpoint %s was recycled by pack; "
            "retained history resumes at %s (nearest retained predecessor %s)"
            % (self.checkpoint.hex(), upper, lower)
        )


@dataclasses.dataclass(frozen=True)
class LogBoundary:
    """Immutable boundary facts of one physical log file generation."""

    path: str
    first_tid: Optional[bytes]
    last_tid: Optional[bytes]
    size: int
    epoch: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "first_tid": tid_hex(self.first_tid),
            "last_tid": tid_hex(self.last_tid),
            "size": self.size,
            "epoch": self.epoch,
        }


@dataclasses.dataclass
class Resolution:
    """Result of anchoring a checkpoint against a physical log."""

    status: str  # one of "start", "exact", "gap", "ahead"
    boundary: LogBoundary
    resume_pos: int
    resume_tid: Optional[bytes]
    checkpoint: Optional[ArchiveCheckpoint] = None
    gap: Optional[ArchiveGap] = None
    handoff: bool = False

    @property
    def gaps(self) -> tuple[ArchiveGap, ...]:
        return (self.gap,) if self.gap is not None else ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "handoff": self.handoff,
            "resume_pos": self.resume_pos,
            "resume_tid": tid_hex(self.resume_tid),
            "checkpoint": (
                self.checkpoint.to_dict() if self.checkpoint else None),
            "gap": self.gap.to_dict() if self.gap else None,
            "boundary": self.boundary.to_dict(),
        }


class _LogReader(FileStorageFormatter):
    """Low-level streaming reader over one FileStorage data file.

    Owns a single binary handle for the duration of a batch so that the
    gap decision and the streamed records always describe the same
    physical generation (an open fd keeps the old inode after a pack
    rename).
    """

    def __init__(self, path: Union[str, os.PathLike[str]]):
        self._path = os.path.abspath(os.fspath(path))
        self._file = open(self._path, "rb")
        try:
            magic = self._file.read(4)
            if magic != packed_version:
                raise FileStorageFormatError(
                    "%s is not a FileStorage data file (bad magic %r)"
                    % (self._path, magic)
                )
            self._size = os.fstat(self._file.fileno()).st_size
        except BaseException:
            self._file.close()
            raise

    @property
    def path(self) -> str:
        return self._path

    @property
    def size(self) -> int:
        return self._size

    @property
    def file(self):
        return self._file

    def close(self) -> None:
        if self._file is not None:
            try:
                self._file.close()
            finally:
                self._file = None  # type: ignore[assignment]

    def __enter__(self) -> "_LogReader":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def txn_header(self, pos: int):
        return self._read_txn_header(pos)

    def redundant_length(self, tend: int) -> int:
        self._file.seek(tend)
        raw = self._file.read(8)
        if len(raw) != 8:
            return -1
        return u64(raw)

    def iter_headers(self) -> Iterator[tuple[int, object]]:
        """Yield ``(position, TxnHeader)`` for the plausible log prefix.

        A checkpoint flag (``'c'``) or a truncated/inconsistent tail
        ends the scan, mirroring :class:`FileIterator` recovery
        tolerance.  Only headers and length suffixes are read; data
        payloads are skipped by seeking.
        """
        pos = 4
        while pos + TRANS_HDR_LEN <= self._size:
            try:
                header = self.txn_header(pos)
            except CorruptedDataError as err:
                if not err.buf:
                    break
                raise
            if header.status == "c":
                break
            stride = header.tlen + 8
            if header.tlen < header.headerlen() or pos + stride > self._size:
                logger.warning(
                    "%s: truncated or damaged transaction header at %s",
                    self._path,
                    pos,
                )
                break
            if self.redundant_length(pos + header.tlen) != header.tlen:
                logger.warning(
                    "%s: redundant transaction length mismatch at %s",
                    self._path,
                    pos + header.tlen,
                )
                break
            if header.status not in " up":
                logger.warning(
                    "%s: invalid transaction status %r at %s",
                    self._path,
                    header.status,
                    pos,
                )
            yield pos, header
            pos += stride


def _epoch_for(reader: _LogReader, first_tid: Optional[bytes],
               last_tid: Optional[bytes] = None) -> str:
    """Stable fingerprint of a physical log generation.

    Appends do not change the inode or the first transaction TID; a pack
    handoff replaces the path's inode (rename of ``.pack`` over the live
    file) and may also move the first surviving TID.  Size and last TID
    are intentionally excluded because they grow with new writes.
    """
    stat = os.fstat(reader.file.fileno())
    digest = hashlib.sha256()
    digest.update(_EPOCH_DOMAIN)
    digest.update(packed_version)
    digest.update(p64(stat.st_dev & 0xFFFFFFFFFFFFFFFF))
    digest.update(p64(stat.st_ino & 0xFFFFFFFFFFFFFFFF))
    digest.update(first_tid or z64)
    return digest.hexdigest()


def scan_tids(path: Union[str, os.PathLike[str]]) -> list[bytes]:
    """Return the ordered TIDs of all valid committed transactions.

    Diagnostic/reconciliation helper; the result is small (one 8-byte
    TID per transaction) and is not used on the hot batch path.
    """
    tids: list[bytes] = []
    with _LogReader(path) as reader:
        for _pos, header in reader.iter_headers():
            tids.append(header.tid)
    return tids


def reconcile_gap_tids(
    gap: ArchiveGap,
    old_path: Union[str, os.PathLike[str]],
) -> list[bytes]:
    """Enumerate the TIDs a pack removed around ``gap``.

    Given the pre-pack generation file (typically ``<datafile>.old``
    when ``pack_keep_old=True``), return the ordered TIDs from that
    generation in the interval ``[checkpoint, first_available)``.
    """
    old_path = os.fspath(old_path)
    if not os.path.exists(old_path):
        raise FileNotFoundError(old_path)
    lower = gap.checkpoint
    upper = gap.first_available
    missing: list[bytes] = []
    with _LogReader(old_path) as reader:
        for _pos, header in reader.iter_headers():
            tid = header.tid
            if tid < lower:
                continue
            if upper is not None and tid >= upper:
                break
            missing.append(tid)
    return missing


class ArchiveBatch:
    """A bounded, streaming batch of transactions from one log generation.

    Iterate the batch to receive :class:`~ZODB.FileStorage.FileStorage.
    TransactionRecord` objects.  ``batch.checkpoint`` advances to the
    TID of every transaction yielded; persist it only after the
    downstream delivery succeeded.  The batch owns one file handle and
    must be closed (or used as a context manager) when abandoned early.
    """

    def __init__(
        self,
        reader: _LogReader,
        resolution: Resolution,
        max_transactions: int,
        max_bytes: Optional[int],
        stop: Optional[bytes],
    ):
        self._reader = reader
        self.resolution = resolution
        self.gaps: tuple[ArchiveGap, ...] = resolution.gaps
        self.checkpoint: Optional[ArchiveCheckpoint] = resolution.checkpoint
        self.max_transactions = max_transactions
        self.max_bytes = max_bytes
        self.stop = stop
        self.count = 0
        self.bytes_read = 0
        self._generator: Optional[Iterator[TransactionRecord]] = None
        self._closed = False

    @property
    def path(self) -> str:
        return self._reader.path

    def __iter__(self) -> Iterator[TransactionRecord]:
        if self._closed:
            raise ArchiveError("archive batch already closed")
        if self._generator is None:
            self._generator = self._stream()
        return self._generator

    def _stream(self) -> Iterator[TransactionRecord]:
        reader = self._reader
        pos = self.resolution.resume_pos
        while self.count < self.max_transactions:
            if self.max_bytes is not None and self.count > 0:
                if self.bytes_read >= self.max_bytes:
                    break
            try:
                header = reader.txn_header(pos)
            except CorruptedDataError as err:
                if not err.buf:
                    break
                raise
            if header.status == "c":
                break
            stride = header.tlen + 8
            if header.tlen < header.headerlen() or pos + stride > reader.size:
                logger.warning(
                    "%s: truncated transaction at %s while archiving",
                    reader.path,
                    pos,
                )
                break
            if reader.redundant_length(pos + header.tlen) != header.tlen:
                logger.warning(
                    "%s: length check failed at %s while archiving",
                    reader.path,
                    pos + header.tlen,
                )
                break
            if self.stop is not None and header.tid > self.stop:
                break
            if (
                self.max_bytes is not None
                and self.count > 0
                and self.bytes_read + header.tlen > self.max_bytes
            ):
                break

            tpos = pos
            data_pos = tpos + header.headerlen()
            record = TransactionRecord(
                header.tid,
                header.status,
                header.user,
                header.descr,
                header.ext,
                data_pos,
                tpos + header.tlen,
                reader.file,
                tpos,
            )
            self.count += 1
            self.bytes_read += stride
            epoch = self.resolution.boundary.epoch
            if self.checkpoint is None:
                self.checkpoint = ArchiveCheckpoint(
                    header.tid, epoch=epoch, batches=1)
            else:
                self.checkpoint = self.checkpoint.advanced(
                    header.tid, epoch=epoch)
            pos = tpos + stride
            yield record

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        generator = self._generator
        if generator is not None:
            close = getattr(generator, "close", None)
            if close is not None:
                close()
        self._reader.close()

    def __enter__(self) -> "ArchiveBatch":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class TransactionArchive:
    """TID-anchored, pack-safe reader for a FileStorage data file.

    Parameters
    ----------
    storage_or_path:
        Either a :class:`~ZODB.FileStorage.FileStorage` instance (its
        live file name is used) or a path to a ``Data.fs`` file.  The
        archive opens its own read-only binary handle and never takes
        the storage lock, so it can run alongside commits and pack.
    """

    def __init__(self, storage_or_path: Union[str, os.PathLike[str], Any]):
        path = storage_or_path
        if not isinstance(path, (str, os.PathLike)):
            file_name = getattr(storage_or_path, "_file_name", None)
            if file_name is None:
                raise ArchiveCheckpointError(
                    "TransactionArchive needs a path or FileStorage instance, "
                    "got %r" % (storage_or_path,)
                )
            path = file_name
        self._path = os.path.abspath(os.fspath(path))
        self._closed = False

    @property
    def path(self) -> str:
        return self._path

    def _check_open(self) -> None:
        if self._closed:
            raise ArchiveError("TransactionArchive is closed")

    def _resolve(
        self,
        reader: _LogReader,
        checkpoint: Optional[ArchiveCheckpoint],
    ) -> Resolution:
        first_tid: Optional[bytes] = None
        last_tid: Optional[bytes] = None
        end_pos = 4
        previous_header = None
        target = checkpoint.tid if checkpoint is not None else None

        status = "start"
        resume_pos = 4
        resume_tid: Optional[bytes] = first_tid
        gap: Optional[ArchiveGap] = None

        for pos, header in reader.iter_headers():
            if first_tid is None:
                first_tid = header.tid
                resume_tid = first_tid
            last_tid = header.tid
            next_pos = pos + header.tlen + 8
            end_pos = next_pos

            if target is None:
                continue

            if header.tid == target:
                # Checkpoint transaction is still present: resume strictly
                # after it so the acknowledged TID is never re-delivered.
                status = "exact"
                resume_pos = next_pos
                resume_tid = None
                try:
                    following = reader.txn_header(next_pos)
                    if next_pos + following.tlen + 8 <= reader.size:
                        resume_tid = following.tid
                except CorruptedDataError:
                    resume_tid = None
                break

            if header.tid > target:
                # The checkpoint TID is absent and this is the first real
                # transaction at/after it: the interval in between is a gap.
                status = "gap"
                gap = ArchiveGap(
                    checkpoint=target,
                    first_available=header.tid,
                    nearest_before=(
                        previous_header.tid
                        if previous_header is not None else None),
                )
                resume_pos = pos
                resume_tid = header.tid
                break

            previous_header = header

        epoch = _epoch_for(reader, first_tid, last_tid)
        boundary = LogBoundary(
            path=reader.path,
            first_tid=first_tid,
            last_tid=last_tid,
            size=reader.size,
            epoch=epoch,
        )
        handoff = bool(
            checkpoint is not None
            and checkpoint.epoch is not None
            and checkpoint.epoch != epoch
        )

        if checkpoint is None:
            return Resolution(
                status="start",
                boundary=boundary,
                resume_pos=4,
                resume_tid=first_tid,
            )

        if status == "start":
            # Every readable TID is older than the credential.
            return Resolution(
                status="ahead",
                boundary=boundary,
                resume_pos=end_pos,
                resume_tid=None,
                checkpoint=checkpoint,
                handoff=handoff,
            )

        return Resolution(
            status=status,
            boundary=boundary,
            resume_pos=resume_pos,
            resume_tid=resume_tid,
            checkpoint=checkpoint,
            gap=gap,
            handoff=handoff,
        )

    def boundary(self) -> LogBoundary:
        """Return the TID boundaries and generation fingerprint."""
        self._check_open()
        with _LogReader(self._path) as reader:
            first_tid = last_tid = None
            for _pos, header in reader.iter_headers():
                if first_tid is None:
                    first_tid = header.tid
                last_tid = header.tid
            return LogBoundary(
                path=self._path,
                first_tid=first_tid,
                last_tid=last_tid,
                size=reader.size,
                epoch=_epoch_for(reader, first_tid, last_tid),
            )

    def resolve(
        self,
        checkpoint: Union[ArchiveCheckpoint, bytes, int, str, None] = None,
    ) -> Resolution:
        """Resolve a credential against the current log.

        Opens a short-lived reader and does not stream a batch.
        """
        self._check_open()
        cp = self._coerce_checkpoint(checkpoint)
        with _LogReader(self._path) as reader:
            return self._resolve(reader, cp)

    def read_batch(
        self,
        checkpoint: Union[ArchiveCheckpoint, bytes, int, str, None] = None,
        *,
        max_transactions: int = DEFAULT_MAX_TRANSACTIONS,
        max_bytes: Optional[int] = None,
        stop: Union[bytes, int, str, None] = None,
    ) -> ArchiveBatch:
        """Open one bounded streaming batch.

        The returned :class:`ArchiveBatch` must be iterated and closed.
        ``checkpoint`` is the last delivered TID (an
        :class:`ArchiveCheckpoint` or raw TID).  ``max_transactions``
        bounds the number of transactions; ``max_bytes`` is a soft
        bound on the summed physical transaction spans.  ``stop`` is an
        exclusive-ish upper TID: transactions with ``tid > stop`` are
        not yielded.
        """
        self._check_open()
        if not isinstance(max_transactions, int) or max_transactions < 1:
            raise ValueError("max_transactions must be a positive integer")
        if max_bytes is not None and max_bytes < 0:
            raise ValueError("max_bytes must be non-negative")
        cp = self._coerce_checkpoint(checkpoint)
        stop_tid = coerce_tid(stop)
        reader = _LogReader(self._path)
        try:
            resolution = self._resolve(reader, cp)
        except BaseException:
            reader.close()
            raise
        return ArchiveBatch(
            reader,
            resolution,
            max_transactions,
            max_bytes,
            stop_tid,
        )

    @staticmethod
    def _coerce_checkpoint(
        checkpoint: Union[ArchiveCheckpoint, bytes, int, str, None],
    ) -> Optional[ArchiveCheckpoint]:
        if checkpoint is None or isinstance(checkpoint, ArchiveCheckpoint):
            return checkpoint
        return ArchiveCheckpoint(
            coerce_tid(checkpoint))  # type: ignore[arg-type]

    def close(self) -> None:
        """Mark the archive closed; per-batch handles are closed by batches."""
        self._closed = True

    def __enter__(self) -> "TransactionArchive":
        self._check_open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class CheckpointStore:
    """Crash-safe on-disk ledger for an archive continuation credential.

    The ledger is a small JSON file written atomically (temp file,
    fsync, ``os.replace``, directory fsync).  It lives next to the
    archive's own state, not inside the FileStorage data file.
    """

    def __init__(self, path: Union[str, os.PathLike[str]]):
        self._path = Path(os.fspath(path))

    @property
    def path(self) -> Path:
        return self._path

    def load(self) -> Optional[ArchiveCheckpoint]:
        try:
            text = self._path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        return ArchiveCheckpoint.from_json(text)

    def save(self, checkpoint: ArchiveCheckpoint) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        directory = self._path.parent
        fd, tmp_name = tempfile.mkstemp(
            prefix=".%s." % self._path.name, suffix=".tmp", dir=str(directory)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(checkpoint.to_json())
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self._path)
            self._fsync_directory(directory)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def clear(self) -> None:
        try:
            self._path.unlink()
        except FileNotFoundError:
            pass

    @staticmethod
    def _fsync_directory(directory: Path) -> None:
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        try:
            dir_fd = os.open(str(directory), flags)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        except OSError:
            # Some platforms/filesystems do not support directory fsync.
            pass
        finally:
            os.close(dir_fd)


def _main(argv: Optional[list[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description=(
            "Inspect a FileStorage log through the pack-safe archive "
            "cursor."
        )
    )
    parser.add_argument("path", help="Path to a FileStorage Data.fs file")
    parser.add_argument(
        "--after",
        help=("Checkpoint TID as 16 hex characters "
              "(last delivered transaction)"),
    )
    parser.add_argument(
        "--max-transactions", type=int, default=DEFAULT_MAX_TRANSACTIONS)
    parser.add_argument(
        "--json", action="store_true", help="Print resolution as JSON")
    args = parser.parse_args(argv)

    checkpoint = ArchiveCheckpoint.from_dict(
        {"format": 1, "tid": args.after}
    ) if args.after else None
    archive = TransactionArchive(args.path)
    resolution = archive.resolve(checkpoint)
    if args.json:
        print(json.dumps(resolution.to_dict(), indent=2, ensure_ascii=False))
    else:
        print("status:", resolution.status)
        print("boundary:", resolution.boundary.to_dict())
        if resolution.gap is not None:
            print(resolution.gap.describe())
        print("resume at offset", resolution.resume_pos,
              "tid", tid_hex(resolution.resume_tid))

    with archive.read_batch(
        checkpoint, max_transactions=args.max_transactions
    ) as batch:
        for txn in batch:
            record_count = sum(1 for _record in txn)
            print(
                txn.tid.hex(),
                "status=%r" % txn.status,
                "user=%r" % txn.user,
                "records=%d" % record_count,
                "span=%d" % (txn._tend - txn._tpos + 8),
            )
        print("batch transactions:", batch.count,
              "bytes:", batch.bytes_read,
              "next checkpoint:",
              batch.checkpoint.tid.hex() if batch.checkpoint else None)
    archive.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
