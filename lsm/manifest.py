"""The manifest: the single source of truth for "what SSTable files and
WAL segment currently make up this database."

It's the pivot that makes flush and compaction crash-safe. The rule
followed everywhere in ``engine.py`` is:

    1. Write the new file(s) (SSTable and/or manifest) to a ``.tmp`` path.
    2. fsync it.
    3. ``os.replace`` it into place -- POSIX guarantees this rename is
       atomic, so a reader never observes a half-written file.
    4. Only *after* the manifest is durably updated to point at the new
       state, delete whatever it superseded (an old WAL segment, or the
       SSTables that were just compacted away).

If the process dies at any point before step 3, the on-disk manifest
still describes the last known-good state, and startup recovery (which
replays the WAL named in the manifest, and deletes any SSTable file that
exists on disk but isn't listed in the manifest) puts the engine back
into a consistent state either way.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

MANIFEST_FILENAME = "MANIFEST.json"


@dataclass
class Manifest:
    directory: Path
    sstables: list[str] = field(default_factory=list)  # newest-first
    current_wal: str = ""
    next_id: int = 1

    @classmethod
    def load_or_create(cls, directory: Path) -> "Manifest":
        directory.mkdir(parents=True, exist_ok=True)
        manifest_path = directory / MANIFEST_FILENAME
        if manifest_path.exists():
            data = json.loads(manifest_path.read_text())
            return cls(
                directory=directory,
                sstables=data["sstables"],
                current_wal=data["current_wal"],
                next_id=data["next_id"],
            )
        manifest = cls(directory=directory, sstables=[], current_wal="", next_id=1)
        manifest.current_wal = manifest.allocate_name("wal")
        manifest.save()
        return manifest

    def allocate_name(self, prefix: str) -> str:
        name = f"{prefix}-{self.next_id:010d}.{'log' if prefix == 'wal' else 'sst'}"
        self.next_id += 1
        return name

    def save(self) -> None:
        manifest_path = self.directory / MANIFEST_FILENAME
        tmp_path = self.directory / f"{MANIFEST_FILENAME}.tmp"
        payload = {
            "sstables": self.sstables,
            "current_wal": self.current_wal,
            "next_id": self.next_id,
        }
        with open(tmp_path, "w") as handle:
            json.dump(payload, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, manifest_path)

    def sweep_orphans(self) -> None:
        """Delete on-disk sstable/wal files the manifest doesn't reference.

        These can only be left over from a crash between "file written"
        and "manifest committed" -- by definition their data either never
        left the WAL (still safe to replay) or was already folded into a
        file the manifest *does* list (a compaction output), so removing
        them is always safe.
        """
        known_sstables = set(self.sstables)
        for path in self.directory.glob("*.sst"):
            if path.name not in known_sstables:
                path.unlink()
        for path in self.directory.glob("*.log"):
            if path.name != self.current_wal:
                path.unlink()
        for path in self.directory.glob("*.tmp"):
            path.unlink()
