"""Selective background restore from a (solid) 7z archive.

This module restores only the members on an allow-list, even though reading a
solid 7z block forces the decompressor to pass through neighboring members that
the caller is not allowed to restore. Two information channels are kept
strictly separate:

* The public progress callback and :class:`RestoreProgress` only ever mention
  allow-listed members. Neighbor names and sizes never appear there, regardless
  of how many solid-block members are traversed internally.
* A privileged diagnostic callback may write anonymized traversal evidence
  (block index and an opaque member index) to a permission-restricted log file,
  for observers that hold broader access.

Callers learn that a file is fully available only from the completed set / the
finished event, which is set after py7zr has flushed and CRC-checked the output.
"""

from __future__ import annotations

import dataclasses
import pathlib
import threading
from typing import Iterable

import py7zr
from py7zr.callbacks import DiagnosticCallback, ExtractCallback


@dataclasses.dataclass
class RestoreProgress:
    """Public, leak-free view of a restore operation.

    Only allow-listed member names are stored. ``finished`` becomes ``True``
    only after the archive is closed and every requested file has been written
    and verified, so it is the reliable "complete file available" signal.
    """

    total: int
    started: list[str] = dataclasses.field(default_factory=list)
    finished_files: list[str] = dataclasses.field(default_factory=list)
    written_bytes: dict[str, int] = dataclasses.field(default_factory=dict)
    finished: bool = False
    error: BaseException | None = None

    @property
    def completed_count(self) -> int:
        return len(self.finished_files)

    @property
    def fraction(self) -> float:
        if self.total == 0:
            return 1.0
        return self.completed_count / self.total


class PublicProgress(ExtractCallback):
    """Public progress sink; records allow-listed members only."""

    def __init__(self, progress: RestoreProgress, allowed: Iterable[str]):
        self._progress = progress
        self._allowed = set(allowed)

    def report_start_preparation(self) -> None:
        pass

    def report_start(self, processing_file_path: str, processing_bytes: str) -> None:
        # py7zr only forwards selected members here, but keep an explicit guard
        # so a future library change cannot leak a neighbor name or size.
        if processing_file_path not in self._allowed:
            return
        if processing_file_path not in self._progress.started:
            self._progress.started.append(processing_file_path)
            self._progress.written_bytes.setdefault(processing_file_path, 0)

    def report_update(self, decompressed_bytes: str) -> None:
        pass

    def report_end(self, processing_file_path: str, wrote_bytes: str) -> None:
        if processing_file_path not in self._allowed:
            return
        if processing_file_path not in self._progress.finished_files:
            self._progress.finished_files.append(processing_file_path)
        self._progress.written_bytes[processing_file_path] = int(wrote_bytes)

    def report_warning(self, message: str) -> None:
        pass

    def report_postprocess(self) -> None:
        pass


class PrivilegedDiagnostics(DiagnosticCallback):
    """Writes anonymized solid-traversal evidence for privileged observers.

    The log never contains member names or sizes. Lines reference a solid block
    index and an opaque per-block member index assigned in archive order.
    """

    def __init__(self, log_path: pathlib.Path):
        self._log_path = pathlib.Path(log_path)
        self._lock = threading.Lock()
        self.traversals: list[tuple[int, int]] = []
        self.blocks: list[tuple[int, int]] = []

    def _write(self, line: str) -> None:
        with self._lock:
            with self._log_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")

    def report_solid_traversal(self, folder_index: int, member_index: int) -> None:
        self.traversals.append((folder_index, member_index))
        self._write(
            f"solid-traversal folder={folder_index} member_ref={member_index} "
            "name=<redacted> size=<redacted>"
        )

    def report_solid_block(self, folder_index: int, traversed: int) -> None:
        self.blocks.append((folder_index, traversed))
        self._write(f"solid-block-end folder={folder_index} traversed_members={traversed}")


class BackgroundRestore:
    """Restore allow-listed members in a background thread."""

    def __init__(
        self,
        archive_path: pathlib.Path | str,
        dest_dir: pathlib.Path | str,
        allowed: Iterable[str],
        diagnostic_log: pathlib.Path | str | None = None,
    ):
        self.archive_path = pathlib.Path(archive_path)
        self.dest_dir = pathlib.Path(dest_dir)
        self.allowed = list(dict.fromkeys(allowed))
        self.progress = RestoreProgress(total=len(self.allowed))
        self._diagnostic_log = pathlib.Path(diagnostic_log) if diagnostic_log is not None else None
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._run, name="selective-restore", daemon=True)

    def start(self) -> "BackgroundRestore":
        self._thread.start()
        return self

    def wait(self, timeout: float | None = None) -> bool:
        """Block until the restore finishes; return True if it completed."""
        return self._done.wait(timeout)

    @property
    def completed_event(self) -> threading.Event:
        """Set exactly once the full restore (and CRC checks) has finished."""
        return self._done

    def _run(self) -> None:
        diagnostic = None
        try:
            self.dest_dir.mkdir(parents=True, exist_ok=True)
            if self._diagnostic_log is not None:
                self._diagnostic_log.parent.mkdir(parents=True, exist_ok=True)
                # Restrict the privileged trail to the owning user.
                self._diagnostic_log.touch(mode=0o600, exist_ok=True)
                self._diagnostic_log.chmod(0o600)
                diagnostic = PrivilegedDiagnostics(self._diagnostic_log)
            with py7zr.SevenZipFile(self.archive_path, mode="r") as archive:
                archive.extract(
                    path=self.dest_dir,
                    targets=self.allowed,
                    callback=PublicProgress(self.progress, self.allowed),
                    diagnostic=diagnostic,
                )
            self.progress.finished = True
        except BaseException as exc:  # surfaced through progress and wait()
            self.progress.error = exc
        finally:
            self._done.set()


def restore(
    archive_path: pathlib.Path | str,
    dest_dir: pathlib.Path | str,
    allowed: Iterable[str],
    diagnostic_log: pathlib.Path | str | None = None,
) -> RestoreProgress:
    """Convenience wrapper: run the restore in the foreground and return progress."""
    job = BackgroundRestore(archive_path, dest_dir, allowed, diagnostic_log).start()
    job.wait()
    return job.progress
