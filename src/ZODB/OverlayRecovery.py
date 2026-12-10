##############################################################################
#
# Recovery view for a read-only ZODB base layered with a writable overlay.
#
# The investigation view described in FB-20261209-SS-W19 is a
# :class:`ZODB.DemoStorage.DemoStorage` whose ``base`` is an immutable
# FileStorage (the populated 底库) and whose ``changes`` is a durable,
# writable FileStorage (the 补录层).  A pack (整理) of the changes layer
# that dies in its rename swap window leaves the live changes file
# missing while ``changes.fs.old`` / ``changes.fs.pack`` survive.
# Opening the broken layer naively creates an empty changes store and
# every supplemented object silently resolves back to the base.
#
# This module builds the recovered read/query view and, unlike a plain
# fallback-to-base lookup, keeps the three origins distinguishable:
#
# * :data:`SOURCE_BASE` -- a value inherited from the immutable base;
# * :data:`SOURCE_CONFIRMED` -- a supplement committed in the changes layer
#   (a successful commit, backed by a valid transaction in a recoverable
#   image);
# * :data:`SOURCE_UNFINISHED` -- a write left in a checkpoint / truncated
#   tail (the connection that was still writing when compaction died).  It
#   is never served as current data and never masks a confirmed revision.
#
# Reference resolution stays layer-correct because the recovered view is a
# ordinary DemoStorage over the repaired changes image:
# ``loadBefore(oid, tid)`` bounds base records by the first overlay revision
# of the same oid, so a reference from a confirmed overlay revision cannot
# cross into an older base version.
#
# The default recovery is non-destructive: the selected image is copied into
# a per-recovery directory and the copy is opened, so the original crashed
# artifacts (and the read-only base) remain untouched.  ``mode="inplace"``
# repairs the original changes path via
# :func:`ZODB.FileStorage.crashrecovery.recover_interrupted_pack`.
#
##############################################################################

"""Recover and inspect a layered (base + supplement) ZODB view."""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import os
import shutil
import time
import uuid

from ZODB import DB
from ZODB.DemoStorage import DemoStorage
from ZODB.FileStorage import FileStorage
from ZODB.FileStorage.crashrecovery import ArtifactInventory
from ZODB.FileStorage.crashrecovery import RecoveryError
from ZODB.FileStorage.crashrecovery import choose_image
from ZODB.FileStorage.crashrecovery import recover_interrupted_pack
from ZODB.utils import oid_repr

logger = logging.getLogger("ZODB.OverlayRecovery")

#: Effective value comes from the read-only base (底库继承).
SOURCE_BASE = "base_inherited"
#: Effective value is a committed supplement in the overlay (已确认补录).
SOURCE_CONFIRMED = "confirmed_overlay"
#: The oid is only present in an incomplete / uncommitted tail
#: (未完成写入).
SOURCE_UNFINISHED = "unfinished_write"
#: The oid exists in neither layer nor any recoverable tail.
SOURCE_ABSENT = "absent"

SOURCE_LABELS = {
    SOURCE_BASE: "底库继承",
    SOURCE_CONFIRMED: "已确认补录",
    SOURCE_UNFINISHED: "未完成写入",
    SOURCE_ABSENT: "不存在",
}

MAGIC_LEN = 4


@dataclasses.dataclass
class UnfinishedWrite:
    """A write that never reached a confirmed transaction."""

    kind: str
    image: str
    pos: int
    tid: str | None = None
    status: str | None = None
    oids: list = dataclasses.field(default_factory=list)
    detail: str = ""

    def to_dict(self):
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Provenance:
    """Where the value currently served for ``oid`` really comes from."""

    oid: bytes
    source: str
    tid: bytes | None = None
    layer: str = ""
    position: int | None = None
    pending: dict | None = None
    note: str = ""

    @property
    def label(self):
        return SOURCE_LABELS.get(self.source, self.source)

    def to_dict(self):
        return {
            "oid": oid_repr(self.oid),
            "source": self.source,
            "source_label": self.label,
            "tid": self.tid.hex() if isinstance(self.tid, (bytes, bytearray))
            else self.tid,
            "layer": self.layer,
            "position": self.position,
            "pending": _jsonable(self.pending),
            "note": self.note,
        }


def _jsonable(value):
    """Recursively convert bytes to hex strings for JSON output."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


class RecoveryReport:
    """Structured result of inspecting / opening a recovery view."""

    def __init__(self, *, base_path, changes_path, inventory, source_image,
                 source_reason, mode, recovered_path, elapsed,
                 base_objects=0, changes_objects=0, action="inspect"):
        self.base_path = base_path
        self.changes_path = changes_path
        self.inventory = inventory
        self.source_image = source_image
        self.source_reason = source_reason
        self.mode = mode
        self.recovered_path = recovered_path
        self.elapsed = elapsed
        self.base_objects = base_objects
        self.changes_objects = changes_objects
        self.action = action
        self.unfinished = self._collect_unfinished(inventory)
        self.pending_oids = {}
        for write in self.unfinished:
            for oid in write.oids:
                self.pending_oids.setdefault(oid, write.to_dict())

    @staticmethod
    def _tail_from_info(image, info):
        if info is None or info.tail is None:
            return None
        tail = info.tail
        return UnfinishedWrite(
            kind=tail.kind, image=image, pos=tail.pos,
            tid=tail.tid.hex() if isinstance(tail.tid, (bytes, bytearray))
            else tail.tid,
            status=tail.status, oids=list(tail.oids), detail=tail.detail)

    @classmethod
    def _collect_unfinished(cls, inventory):
        writes = []
        for image, info in (
            (inventory.main, inventory.main_info),
            (inventory.pack, inventory.pack_info),
            (inventory.old, inventory.old_info),
        ):
            write = cls._tail_from_info(image, info)
            if write is not None:
                writes.append(write)
        for salvage_path, info in zip(inventory.salvage,
                                     inventory.salvage_info):
            write = cls._tail_from_info(salvage_path, info)
            if write is not None:
                writes.append(write)
        return writes

    def summary(self):
        return {
            "base_path": self.base_path,
            "changes_path": self.changes_path,
            "mode": self.mode,
            "action": self.action,
            "recovered_path": self.recovered_path,
            "source_image": self.source_image,
            "source_reason": self.source_reason,
            "elapsed_seconds": round(self.elapsed, 4),
            "base_objects": self.base_objects,
            "confirmed_overlay_objects": self.changes_objects,
            "unfinished_writes": len(self.unfinished),
            "unfinished_objects": len(self.pending_oids),
            "unfinished_detail": [w.to_dict() for w in self.unfinished],
            "artifacts": self.inventory.as_dict(),
        }

    def to_json(self, indent=2):
        return json.dumps(self.summary(), ensure_ascii=False, indent=indent,
                          default=str)

    def text(self):
        lines = [
            "ZODB overlay recovery report",
            "  base (read-only) : %s (%d objects)"
            % (self.base_path, self.base_objects),
            "  changes layer    : %s (%d confirmed objects)"
            % (self.changes_path, self.changes_objects),
            "  recovery mode    : %s (%s)" % (self.mode, self.action),
            "  image selected   : %s" % (self.source_image or "-"),
            "  selection reason : %s" % (self.source_reason or "-"),
            "  recovered at     : %s" % (self.recovered_path or "-"),
            "  elapsed          : %.3f s" % self.elapsed,
            "  unfinished writes: %d touching %d oid(s)"
            % (len(self.unfinished), len(self.pending_oids)),
        ]
        for write in self.unfinished:
            oids = ", ".join(oid_repr(o) for o in write.oids) or "-"
            lines.append("    - %s @%d in %s [%s] oids=%s %s"
                         % (write.kind, write.pos,
                            os.path.basename(write.image),
                            write.status or "", oids, write.detail))
        return "\n".join(lines)


class RecoveryView:
    """A readable, queryable recovered layered ZODB view.

    Use :func:`open_recovery_view` to construct one.  The view owns the
    opened base/changes storages, the :class:`DemoStorage` and the
    :class:`ZODB.DB.DB`; call :meth:`close` (or use it as a context
    manager) when done.
    """

    def __init__(self, *, base_storage, changes_storage, storage, db,
                 report):
        self.base = base_storage
        self.changes = changes_storage
        self.storage = storage
        self.db = db
        self.report = report
        self._pending_oids = dict(report.pending_oids)

    def open(self):
        """Open a ZODB :class:`~ZODB.Connection.Connection` for reads."""
        return self.db.open()

    # Backwards-friendly alias for callers that prefer ``connection()``.
    connection = open

    def close(self):
        try:
            self.db.close()
        finally:
            # DemoStorage.close closes both child storages according to the
            # flags set at construction (both were provided by us).
            self.storage.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def confirmed_oids(self):
        """Yield oids currently served by the confirmed overlay layer."""
        index = self.changes._index
        try:
            keys = list(index.keys())
        except Exception:  # noqa: BLE001
            keys = list(iter(index))
        for oid in keys:
            yield bytes(oid) if not isinstance(oid, bytes) else oid

    def base_oids(self):
        index = self.base._index
        try:
            keys = list(index.keys())
        except Exception:  # noqa: BLE001
            keys = list(iter(index))
        for oid in keys:
            yield bytes(oid) if not isinstance(oid, bytes) else oid

    def _header_tid(self, storage, oid, pos):
        try:
            with storage._files.get() as file_obj:
                header = storage._read_data_header(pos, oid, _file=file_obj)
                return header.tid, pos
        except Exception:  # noqa: BLE001 - provenance is best effort
            logger.debug("provenance header read failed for %r", oid,
                         exc_info=True)
            return None, pos

    def provenance(self, oid):
        """Return the accurate :class:`Provenance` for ``oid``.

        The source reflects the value the view actually serves now: a
        committed overlay revision wins over the base; an oid that only
        appears in an unfinished tail is reported as
        :data:`SOURCE_UNFINISHED`.
        """
        oid = bytes(oid)
        pending = self._pending_oids.get(oid)

        if oid in self.changes._index:
            pos = self.changes._index[oid]
            tid, pos = self._header_tid(self.changes, oid, pos)
            return Provenance(
                oid, SOURCE_CONFIRMED, tid=tid, layer="changes",
                position=pos, pending=pending,
                note="committed supplement in recovered overlay")

        if oid in self.base._index:
            pos = self.base._index[oid]
            tid, pos = self._header_tid(self.base, oid, pos)
            return Provenance(
                oid, SOURCE_BASE, tid=tid, layer="base", position=pos,
                pending=pending,
                note="inherited from the immutable read-only base")

        if pending is not None:
            return Provenance(
                oid, SOURCE_UNFINISHED,
                tid=bytes.fromhex(pending["tid"])
                if pending.get("tid") else None,
                layer="tail", position=pending.get("pos"), pending=pending,
                note="only observed in an incomplete write; not served")

        return Provenance(oid, SOURCE_ABSENT,
                          note="not present in base, overlay or tails")

    def classify(self, oid):
        """Return one of the ``SOURCE_*`` constants for ``oid``."""
        return self.provenance(oid).source

    def is_unfinished(self, oid):
        """True if an uncommitted/torn write touched ``oid``."""
        return bytes(oid) in self._pending_oids

    def unfinished_writes(self):
        return list(self.report.unfinished)


def _healthy_live_main(inventory):
    info = inventory.main_info
    return info is not None and info.exists and info.magic_ok and \
        info.size > MAGIC_LEN


def inspect_recovery(base_path, changes_path):
    """Non-mutating inspection of a crashed layered store.

    Opens the base read-only only to count its objects; scans every changes
    artifact without modifying anything.  Returns a :class:`RecoveryReport`
    with ``mode="inspect"`` and no live view attached.
    """
    started = time.perf_counter()
    base_path = os.path.abspath(base_path)
    changes_path = os.path.abspath(changes_path)
    inventory = ArtifactInventory(changes_path)

    source_image = changes_path if _healthy_live_main(inventory) else None
    source_reason = "live changes file is intact" if source_image else None
    source_count = len(inventory.main_info.oid_index) \
        if inventory.main_info is not None else 0
    if source_image is None:
        chosen, chosen_info, reason = choose_image(inventory)
        source_image = chosen
        source_reason = reason
        source_count = len(chosen_info.oid_index) if chosen_info else 0

    base_objects = 0
    base_storage = None
    try:
        if os.path.exists(base_path):
            base_storage = FileStorage(base_path, read_only=True)
            base_objects = len(base_storage._index)
    finally:
        if base_storage is not None:
            base_storage.close()

    elapsed = time.perf_counter() - started
    return RecoveryReport(
        base_path=base_path, changes_path=changes_path, inventory=inventory,
        source_image=source_image, source_reason=source_reason,
        mode="inspect", recovered_path=None, elapsed=elapsed,
        base_objects=base_objects, changes_objects=source_count,
        action="inspect")


def open_recovery_view(base_path, changes_path, *, mode="copy",
                       recovered_dir=None):
    """Open the recovered layered view for reading (and continued writes).

    :param base_path: path of the immutable base ``.fs`` file.
    :param changes_path: path of the writable overlay ``.fs`` file
        (e.g. ``.../changes.fs``); crash sidecars are looked up from it.
    :param mode: ``"copy"`` (default) copies the best recoverable image into
        a new directory and opens the copy, leaving the crashed scene and
        the base untouched; ``"inplace"`` promotes the best image over the
        missing/empty live changes file via the FileStorage recovery hook.
    :param recovered_dir: destination directory for the copy mode.  Defaults
        to ``<changes dir>/.overlay-recovery/<timestamp>-<uuid>``.
    :returns: a :class:`RecoveryView`.
    """
    if mode not in ("copy", "inplace"):
        raise ValueError("mode must be 'copy' or 'inplace', got %r" % mode)

    started = time.perf_counter()
    base_path = os.path.abspath(base_path)
    changes_path = os.path.abspath(changes_path)
    inventory = ArtifactInventory(changes_path)

    base_storage = FileStorage(base_path, read_only=True)
    changes_storage = None
    try:
        if mode == "inplace":
            action = "opened"
            outcome = None
            if not _healthy_live_main(inventory):
                outcome = recover_interrupted_pack(changes_path)
                action = outcome.get("action", "recovered")
            changes_storage = FileStorage(changes_path)
            recovered_path = changes_path
            source_image = changes_path if _healthy_live_main(inventory) \
                else (outcome.get("chosen") if action == "promoted"
                      else changes_path)
            source_reason = "in-place reconciliation"

        else:
            healthy_and_committed = (
                _healthy_live_main(inventory)
                and inventory.main_info.tail is None)
            if healthy_and_committed:
                # Healthy, fully committed live layer: use it directly so
                # queries and continued supplementation hit the original
                # store exactly as with an ordinary DemoStorage.
                source_image = changes_path
                source_reason = "live changes file is intact"
                changes_storage = FileStorage(changes_path)
                recovered_path = changes_path
                action = "opened"
            else:
                if _healthy_live_main(inventory):
                    source_image = changes_path
                    source_reason = "live changes file carries a tail; " \
                                    "recovering a copy"
                else:
                    source_image, _source_info, source_reason = \
                        choose_image(inventory)
                    if source_image is None:
                        raise RecoveryError(
                            "No recoverable changes image for %s: %s"
                            % (changes_path, source_reason))

                if recovered_dir is None:
                    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
                    recovered_dir = os.path.join(
                        os.path.dirname(changes_path), ".overlay-recovery",
                        "%s-%s" % (stamp, uuid.uuid4().hex[:8]))
                os.makedirs(recovered_dir, exist_ok=True)
                recovered_path = os.path.join(
                    recovered_dir, os.path.basename(changes_path))
                shutil.copyfile(source_image, recovered_path)
                # Preserve modification times for forensic comparability.
                try:
                    shutil.copystat(source_image, recovered_path)
                except OSError:  # noqa: BLE001
                    pass

                changes_storage = FileStorage(recovered_path)
                action = "copied"

        storage = DemoStorage(
            base=base_storage, changes=changes_storage,
            close_base_on_close=True, close_changes_on_close=True)
        db = DB(storage)

        elapsed = time.perf_counter() - started
        report = RecoveryReport(
            base_path=base_path, changes_path=changes_path,
            inventory=inventory, source_image=source_image,
            source_reason=source_reason, mode=mode,
            recovered_path=recovered_path, elapsed=elapsed,
            base_objects=len(base_storage._index),
            changes_objects=len(changes_storage._index),
            action=action)
        return RecoveryView(
            base_storage=base_storage, changes_storage=changes_storage,
            storage=storage, db=db, report=report)
    except Exception:
        # Do not leak opened handles if construction of the view fails.
        if changes_storage is not None:
            try:
                changes_storage.close()
            except Exception:  # noqa: BLE001
                pass
        try:
            base_storage.close()
        except Exception:  # noqa: BLE001
            pass
        raise


def recover_view(base_path, changes_path, **kwargs):
    """Alias for :func:`open_recovery_view`."""
    return open_recovery_view(base_path, changes_path, **kwargs)


def _main(argv=None):
    parser = argparse.ArgumentParser(
        description="Inspect and recover a layered ZODB investigation view")
    parser.add_argument("base", help="path to the read-only base Data.fs")
    parser.add_argument("changes", help="path to the overlay changes Data.fs")
    parser.add_argument("--inplace", action="store_true",
                        help="repair the changes path in place instead of "
                             "copying the recovered image")
    parser.add_argument("--json", action="store_true",
                        help="emit the recovery report as JSON")
    parser.add_argument("--query", default=None,
                        help="hex oid to classify after opening the view")
    args = parser.parse_args(argv)

    view = open_recovery_view(
        args.base, args.changes,
        mode="inplace" if args.inplace else "copy")
    try:
        if args.json:
            print(view.report.to_json())
        else:
            print(view.report.text())
        if args.query:
            oid = bytes.fromhex(args.query)
            print(json.dumps(view.provenance(oid).to_dict(),
                             ensure_ascii=False, indent=2))
            conn = view.open()
            try:
                obj = conn.get(oid)
                print("object repr:", repr(obj))
                attrs = {k: v for k, v in vars(obj).items()
                         if not k.startswith("_p_")}
                print("attributes:", json.dumps(
                    attrs, ensure_ascii=False, default=repr)[:2000])
            except Exception as exc:  # noqa: BLE001
                print("object not readable as current value: %s: %s"
                      % (type(exc).__name__, exc))
            finally:
                conn.close()
    finally:
        view.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
