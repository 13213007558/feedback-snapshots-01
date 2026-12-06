"""Durable local state for the Watch-driven permission cache.

Three independent ledgers are kept under one state directory so the three
parts of every consumption step can be checked separately:

* ``received.jsonl`` -- one record per Watch response *received*, including the
  verbatim ``changes_through`` ZedToken token and the update payloads.
* ``commits.jsonl`` -- one record per batch that was fully applied to the
  cache and durably committed. This journal is the source for cache replay.
* ``cursor.json`` -- the single resume cursor, written only after the matching
  commit is durable. Its ``token`` is the exact string returned by the server;
  it is never computed from event counts or token ordering.

All writes are crash-safe enough for the "process rebuild" regression model:
JSONL appends are flushed and fsynced, and the cursor file is replaced
atomically via a temp file in the same directory.
"""

from __future__ import annotations

import base64
import json
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from authzed.api.v1.core_pb2 import RelationshipUpdate

from .model import relationship_key

CURSOR_FILENAME = "cursor.json"
RECEIVED_FILENAME = "received.jsonl"
COMMITS_FILENAME = "commits.jsonl"


@dataclass(frozen=True)
class UpdateEntry:
    """One relationship update stored in a ledger record."""

    operation: int
    key: str
    wire: str  # base64-encoded serialized RelationshipUpdate

    @classmethod
    def from_update(cls, update: RelationshipUpdate) -> UpdateEntry:
        return cls(
            operation=int(update.operation),
            key=relationship_key(update.relationship),
            wire=base64.b64encode(update.SerializeToString()).decode("ascii"),
        )

    def to_update(self) -> RelationshipUpdate:
        update = RelationshipUpdate()
        update.ParseFromString(base64.b64decode(self.wire))
        return update

    def to_json(self) -> dict[str, Any]:
        return {"operation": self.operation, "key": self.key, "wire": self.wire}

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> UpdateEntry:
        return cls(
            operation=int(data["operation"]),
            key=str(data["key"]),
            wire=str(data["wire"]),
        )


@dataclass(frozen=True)
class ReceivedBatch:
    """Evidence that one Watch response (one batch) arrived."""

    received_seq: int
    cursor_token: str | None
    is_checkpoint: bool
    updates: tuple[UpdateEntry, ...] = field(default_factory=tuple)

    def to_json(self) -> dict[str, Any]:
        return {
            "received_seq": self.received_seq,
            "cursor_token": self.cursor_token,
            "is_checkpoint": self.is_checkpoint,
            "updates": [entry.to_json() for entry in self.updates],
        }

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> ReceivedBatch:
        return cls(
            received_seq=int(data["received_seq"]),
            cursor_token=data.get("cursor_token"),
            is_checkpoint=bool(data.get("is_checkpoint", False)),
            updates=tuple(UpdateEntry.from_json(item) for item in data.get("updates", [])),
        )


@dataclass(frozen=True)
class CommitRecord:
    """A fully applied batch plus the cursor it advanced through."""

    commit_seq: int
    received_seq: int
    cursor_token: str | None
    is_checkpoint: bool
    updates: tuple[UpdateEntry, ...] = field(default_factory=tuple)

    def to_json(self) -> dict[str, Any]:
        return {
            "commit_seq": self.commit_seq,
            "received_seq": self.received_seq,
            "cursor_token": self.cursor_token,
            "is_checkpoint": self.is_checkpoint,
            "update_count": len(self.updates),
            "updates": [entry.to_json() for entry in self.updates],
        }

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> CommitRecord:
        return cls(
            commit_seq=int(data["commit_seq"]),
            received_seq=int(data["received_seq"]),
            cursor_token=data.get("cursor_token"),
            is_checkpoint=bool(data.get("is_checkpoint", False)),
            updates=tuple(UpdateEntry.from_json(item) for item in data.get("updates", [])),
        )


def _append_jsonl(path: Path, record: Any) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record.to_json(), ensure_ascii=False) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


JsonRecordLoader = Callable[[dict[str, Any]], Any]


def _read_jsonl(path: Path, loader: JsonRecordLoader) -> list[Any]:
    if not path.exists():
        return []
    records: list[Any] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                records.append(loader(json.loads(line)))
            except (KeyError, ValueError, json.JSONDecodeError) as exc:
                raise ValueError(f"Corrupt ledger line {line_number} in {path}: {exc}") from exc
    return records


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        try:
            directory_fd = os.open(path.parent, os.O_RDONLY)
        except OSError:
            directory_fd = -1
        if directory_fd >= 0:
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


class StateStore:
    """Loads and appends the three durable ledgers in a state directory."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.cursor_path = self.directory / CURSOR_FILENAME
        self.received_path = self.directory / RECEIVED_FILENAME
        self.commits_path = self.directory / COMMITS_FILENAME

        self.received: list[ReceivedBatch] = _read_jsonl(
            self.received_path, ReceivedBatch.from_json
        )
        self.commits: list[CommitRecord] = _read_jsonl(self.commits_path, CommitRecord.from_json)
        self.cursor_history: list[str] = []
        self._cursor_token: str | None = self._load_cursor()

    def _load_cursor(self) -> str | None:
        if not self.cursor_path.exists():
            return None
        with self.cursor_path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
        token = payload.get("token")
        if token is None:
            return None
        return str(token)

    @property
    def cursor_token(self) -> str | None:
        """The exact ZedToken token string to send as ``optional_start_cursor``."""
        return self._cursor_token

    def record_received(self, batch: ReceivedBatch) -> None:
        _append_jsonl(self.received_path, batch)
        self.received.append(batch)

    def record_commit(self, commit: CommitRecord) -> None:
        _append_jsonl(self.commits_path, commit)
        self.commits.append(commit)

    def save_cursor(self, token: str) -> None:
        """Persist the resume cursor verbatim from ``WatchResponse.changes_through``."""
        if not isinstance(token, str) or not token:
            raise ValueError("A non-empty ZedToken token string is required")
        _atomic_write_json(self.cursor_path, {"token": token})
        self._cursor_token = token
        self.cursor_history.append(token)

    def replay_updates(self) -> list[list[RelationshipUpdate]]:
        """Return committed batches as update protos in commit order."""
        return [[entry.to_update() for entry in commit.updates] for commit in self.commits]
