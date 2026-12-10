##############################################################################
#
# Crash recovery for interrupted FileStorage pack swaps.
#
# A FileStorage pack builds ``<name>.pack`` and then swaps files with two
# renames:
#
#     <name>        -> <name>.old
#     <name>.pack   -> <name>
#
# If the process exits (or an exception is raised) in the window between the
# two renames, the live data file ``<name>`` no longer exists while the
# complete pre-pack log ``<name>.old`` and the packed replacement
# ``<name>.pack`` are both left on disk.  A naive reopen creates a fresh empty
# ``<name>``.  When that file is used as the changes layer of a
# :class:`ZODB.DemoStorage.DemoStorage`, every oid is then reported missing
# from the overlay and silently resolved from the read-only base, so
# confirmed supplements appear to revert to old base values even though both
# objects stay readable.
#
# This module provides:
#
# * :func:`scan_image` -- a strict, non-mutating structural scan of a
#   FileStorage data image that reports the committed boundary, the current
#   oid index and any torn / checkpoint tail (an unfinished write);
# * :class:`ArtifactInventory` -- inventory and scan of the pack/crash
#   sidecar files (``.pack`` / ``.old`` / ``.trN``);
# * :func:`recover_interrupted_pack` -- cheap, idempotent reconciliation
#   used by :class:`ZODB.FileStorage.FileStorage.FileStorage` at open time;
# * :func:`choose_image` -- the conservative selection rule shared with
#   the higher level recovery view.
#
# The scanner only reads headers and walks record bounds; it never
# unpickles object data and never modifies the image, so scanning a 32 MiB
# dataset stays well inside the recovery budget and adds negligible RSS.
#
##############################################################################

import glob
import logging
import os
import re
from struct import unpack

from ZODB.FileStorage.format import DATA_HDR_LEN
from ZODB.FileStorage.format import TRANS_HDR
from ZODB.FileStorage.format import TRANS_HDR_LEN
from ZODB.FileStorage.format import DataHeaderFromString
from ZODB.utils import u64
from ZODB.utils import z64

logger = logging.getLogger("ZODB.FileStorage.crashrecovery")

MAGIC_LEN = 4

PACK_SUFFIX = ".pack"
OLD_SUFFIX = ".old"
INDEX_SUFFIX = ".index"
TMP_SUFFIX = ".tmp"

# Stock FileStorage saves a chopped tail as ``<storage>.tr<N>``.
TRUNC_SALVAGE_RE = re.compile(r"^(?P<path>.+\.fs)\.tr(?P<index>\d+)$")

# Tail kinds reported by :func:`scan_image`.
TAIL_CHECKPOINT = "checkpoint"          # status 'c': voted, never finished
TAIL_TRUNCATED_TXN = "truncated_txn"     # transaction record cut by EOF
TAIL_SHORT_HEADER = "short_header"
TAIL_SHORT_METADATA = "short_metadata"
TAIL_BAD_DATA = "bad_data_record"
TAIL_DATA_LENGTH = "data_length_mismatch"
TAIL_BAD_REDUNDANT = "bad_redundant_length"
TAIL_INVALID_STATUS = "invalid_status"


class RecoveryError(Exception):
    """No recoverable FileStorage image could be found."""


class TailInfo:
    """Description of the incomplete trailing record of an image."""

    __slots__ = (
        "kind", "pos", "tid", "status", "txn_length", "expected_end",
        "file_size", "oids", "detail",
    )

    def __init__(self, kind, pos, tid=z64, status=None, txn_length=None,
                 expected_end=None, file_size=None, oids=None, detail=""):
        self.kind = kind
        self.pos = pos
        self.tid = tid
        self.status = status
        self.txn_length = txn_length
        self.expected_end = expected_end
        self.file_size = file_size
        self.oids = list(oids or ())
        self.detail = detail

    def as_dict(self):
        return {
            "kind": self.kind,
            "pos": self.pos,
            "tid": self.tid.hex() if isinstance(self.tid, (bytes, bytearray))
            else self.tid,
            "status": self.status,
            "txn_length": self.txn_length,
            "expected_end": self.expected_end,
            "file_size": self.file_size,
            "oids": [oid.hex() for oid in self.oids],
            "detail": self.detail,
        }

    def __repr__(self):
        return "TailInfo(%s, pos=%d, tid=%s, oids=%d)" % (
            self.kind, self.pos,
            self.tid.hex() if isinstance(self.tid, (bytes, bytearray))
            else self.tid,
            len(self.oids))


class ImageInfo:
    """Structural result of scanning one FileStorage data image."""

    def __init__(self, path):
        self.path = path
        self.exists = False
        self.size = 0
        self.magic_ok = False
        # Offset immediately after the last fully valid committed
        # transaction (the position a stock scan would return).
        self.committed_end = MAGIC_LEN
        self.last_tid = z64
        self.transaction_count = 0
        # oid -> file offset of its current committed data record.
        self.oid_index = {}
        self.tail = None
        self.scan_error = None

    @property
    def clean(self):
        """True if the image ends on a complete transaction boundary."""
        return self.scan_error is None and self.tail is None and \
            self.magic_ok and self.committed_end >= MAGIC_LEN

    @property
    def has_committed_data(self):
        return self.transaction_count > 0 or bool(self.oid_index)

    def as_dict(self):
        return {
            "path": self.path,
            "exists": self.exists,
            "size": self.size,
            "magic_ok": self.magic_ok,
            "committed_end": self.committed_end,
            "last_tid": (self.last_tid.hex()
                         if isinstance(self.last_tid, (bytes, bytearray))
                         else self.last_tid),
            "transaction_count": self.transaction_count,
            "object_count": len(self.oid_index),
            "clean": self.clean,
            "tail": self.tail.as_dict() if self.tail else None,
            "scan_error": self.scan_error,
        }


def _walk_tail_oids(f, body_start, body_end):
    """Best-effort list of oids referenced by a partial tail transaction."""
    oids = []
    pos = body_start
    try:
        while pos < body_end:
            f.seek(pos)
            header_bytes = f.read(DATA_HDR_LEN)
            if len(header_bytes) != DATA_HDR_LEN:
                break
            header = DataHeaderFromString(header_bytes)
            record_len = header.recordlen()
            if record_len <= 0 or pos + record_len > body_end + DATA_HDR_LEN:
                # Be lenient for a half-written final record: still report
                # the oid from the header we managed to read.
                oids.append(header.oid)
                break
            oids.append(header.oid)
            pos += record_len
    except Exception:  # noqa: BLE001 - tail probing must never raise
        logger.debug("tail oid walk failed at %s", pos, exc_info=True)
    return oids


def scan_image(path, require_magic=True):
    """Scan ``path`` without modifying it.

    Returns an :class:`ImageInfo`.  The scan is strictly bounded by the
    declared transaction lengths and EOF; malformed trailing data is
    reported as ``tail`` rather than raising so callers can decide which
    image is safe to recover.

    ``require_magic=False`` is used for stock ``.trN`` salvage files, which
    contain a raw chopped tail starting at a transaction header rather than
    the four-byte storage magic.
    """
    info = ImageInfo(path)
    if not path or not os.path.exists(path):
        return info
    info.exists = True
    try:
        info.size = os.path.getsize(path)
        with open(path, "rb") as f:
            if info.size < (MAGIC_LEN if require_magic else TRANS_HDR_LEN):
                info.tail = TailInfo(
                    TAIL_SHORT_HEADER, 0, file_size=info.size,
                    detail="file smaller than expected header")
                return info

            if require_magic:
                magic = f.read(MAGIC_LEN)
                from ZODB._compat import FILESTORAGE_MAGIC
                info.magic_ok = magic == FILESTORAGE_MAGIC
                if not info.magic_ok:
                    info.scan_error = "bad magic %r" % (magic,)
                    return info
                pos = MAGIC_LEN
            else:
                # Salvage tail: the first bytes are a transaction header.
                info.magic_ok = True
                pos = 0

            committed_end = pos
            ltid = z64

            while pos < info.size:
                txn_start = pos
                header_bytes = f.read(TRANS_HDR_LEN)
                if len(header_bytes) < TRANS_HDR_LEN:
                    info.tail = TailInfo(
                        TAIL_SHORT_HEADER, txn_start,
                        file_size=info.size,
                        detail="transaction header truncated")
                    break

                tid, txn_len, status_raw, ulen, dlen, elen = unpack(
                    TRANS_HDR, header_bytes)
                status = status_raw.decode("ascii", "replace")
                header_len = TRANS_HDR_LEN + ulen + dlen + elen
                metadata_len = ulen + dlen + elen
                metadata = f.read(metadata_len)
                if len(metadata) < metadata_len:
                    info.tail = TailInfo(
                        TAIL_SHORT_METADATA, txn_start, tid, status,
                        txn_len, file_size=info.size,
                        detail="transaction metadata truncated")
                    break

                txn_end = txn_start + txn_len
                full_end = txn_end + 8  # redundant length trailer

                if full_end > info.size or status == "c":
                    kind = TAIL_CHECKPOINT if status == "c" else \
                        TAIL_TRUNCATED_TXN
                    body_start = txn_start + header_len
                    body_end = min(txn_end, info.size)
                    oids = _walk_tail_oids(f, body_start, body_end)
                    info.tail = TailInfo(
                        kind, txn_start, tid, status, txn_len,
                        expected_end=full_end, file_size=info.size,
                        oids=oids,
                        detail=("checkpoint not finished" if status == "c"
                                else "transaction exceeds EOF"))
                    break

                if status not in (" ", "p", "u"):
                    info.tail = TailInfo(
                        TAIL_INVALID_STATUS, txn_start, tid, status,
                        txn_len, expected_end=full_end,
                        file_size=info.size,
                        detail="invalid transaction status")
                    break

                if status == "u":
                    # Uncertain/undone transaction: stock scan skips its
                    # body and does not update the object index.
                    f.seek(txn_end)
                    trailer = f.read(8)
                    if len(trailer) != 8 or u64(trailer) != txn_len:
                        info.tail = TailInfo(
                            TAIL_BAD_REDUNDANT, txn_start, tid, status,
                            txn_len, expected_end=full_end,
                            file_size=info.size)
                        break
                    ltid = tid
                    committed_end = full_end
                    pos = full_end
                    continue

                body_pos = txn_start + header_len
                valid_body = True
                txn_oids = []
                while body_pos < txn_end:
                    f.seek(body_pos)
                    data_header_bytes = f.read(DATA_HDR_LEN)
                    if len(data_header_bytes) < DATA_HDR_LEN:
                        info.tail = TailInfo(
                            TAIL_BAD_DATA, body_pos, tid=tid, status=status,
                            txn_length=txn_len, file_size=info.size,
                            oids=txn_oids,
                            detail="data header truncated")
                        valid_body = False
                        break
                    data_header = DataHeaderFromString(data_header_bytes)
                    record_len = data_header.recordlen()
                    if (body_pos + record_len > txn_end or
                            data_header.tloc != txn_start):
                        info.tail = TailInfo(
                            TAIL_BAD_DATA, body_pos, data_header.oid,
                            status=status, txn_length=txn_len,
                            expected_end=txn_end, file_size=info.size,
                            oids=txn_oids + [data_header.oid],
                            detail="data record exceeds transaction or "
                                   "bad transaction back-pointer")
                        valid_body = False
                        break
                    txn_oids.append(data_header.oid)
                    info.oid_index[data_header.oid] = body_pos
                    body_pos += record_len

                if not valid_body:
                    break
                if body_pos != txn_end:
                    info.tail = TailInfo(
                        TAIL_DATA_LENGTH, txn_start, tid, status,
                        txn_len, expected_end=txn_end,
                        file_size=info.size, oids=txn_oids,
                        detail="data records do not fill transaction")
                    break

                f.seek(txn_end)
                trailer = f.read(8)
                if len(trailer) != 8 or u64(trailer) != txn_len:
                    info.tail = TailInfo(
                        TAIL_BAD_REDUNDANT, txn_start, tid, status,
                        txn_len, expected_end=full_end,
                        file_size=info.size, oids=txn_oids,
                        detail="redundant transaction length mismatch")
                    break

                ltid = tid
                info.transaction_count += 1
                committed_end = full_end
                pos = full_end

            info.committed_end = committed_end
            info.last_tid = ltid
            return info
    except Exception as exc:  # noqa: BLE001 - report and let caller decide
        logger.debug("scan_image(%s) failed", path, exc_info=True)
        info.scan_error = "%s: %s" % (type(exc).__name__, exc)
        return info


class ArtifactInventory:
    """Paths and scan results for a changes storage directory."""

    def __init__(self, path):
        self.path = os.path.abspath(path)
        self.main = self.path
        self.pack = self.path + PACK_SUFFIX
        self.old = self.path + OLD_SUFFIX
        self.index = self.path + INDEX_SUFFIX
        self.tmp = self.path + TMP_SUFFIX
        self.salvage = sorted(
            glob.glob(self.path + ".tr[0-9]*"),
            key=lambda p: int(m.group("index"))
            if (m := TRUNC_SALVAGE_RE.match(p)) else 0)
        self.main_info = scan_image(self.main) if os.path.exists(self.main) \
            else None
        self.pack_info = scan_image(self.pack) if os.path.exists(self.pack) \
            else None
        self.old_info = scan_image(self.old) if os.path.exists(self.old) \
            else None
        self.salvage_info = [
            scan_image(p, require_magic=False) for p in self.salvage]

    def as_dict(self):
        return {
            "path": self.path,
            "main": self.main_info.as_dict() if self.main_info else None,
            "pack": self.pack_info.as_dict() if self.pack_info else None,
            "old": self.old_info.as_dict() if self.old_info else None,
            "salvage": [p.as_dict() for p in self.salvage_info],
        }


def _is_empty_image(info):
    return info is not None and info.exists and info.magic_ok and \
        info.size <= MAGIC_LEN and not info.has_committed_data


def choose_image(inventory):
    """Select the best image to restore the live changes file from.

    The complete pre-pack log (``<name>.old``) is preferred: it contains
    every committed transaction up to the swap and is never a partial pack
    product.  A fully valid ``<name>.pack`` is the fallback when ``.old``
    is absent.  Returns ``(path, info, reason)`` or ``(None, None, reason)``.
    """
    old_info = inventory.old_info
    if old_info is not None and old_info.magic_ok and \
            old_info.committed_end >= MAGIC_LEN and \
            (old_info.has_committed_data or old_info.clean):
        return inventory.old, old_info, "complete pre-pack log (.old)"

    pack_info = inventory.pack_info
    if pack_info is not None and pack_info.magic_ok and pack_info.clean and \
            pack_info.has_committed_data:
        return inventory.pack, pack_info, "complete packed image (.pack)"

    # The .old image may carry a checkpoint tail (an unfinished writer)
    # but its committed prefix is still the authoritative confirmed set.
    if old_info is not None and old_info.magic_ok and \
            old_info.committed_end > MAGIC_LEN and old_info.transaction_count:
        return inventory.old, old_info, \
            "pre-pack log with recoverable committed prefix (.old)"

    if pack_info is not None and pack_info.magic_ok and \
            pack_info.committed_end > MAGIC_LEN and \
            pack_info.transaction_count:
        return inventory.pack, pack_info, \
            "packed image with recoverable committed prefix (.pack)"

    return None, None, "no valid committed image found in pack artifacts"


def _remove_empty_main(path):
    try:
        if os.path.exists(path) and os.path.getsize(path) <= MAGIC_LEN:
            with open(path, "rb") as f:
                magic = f.read(MAGIC_LEN)
            from ZODB._compat import FILESTORAGE_MAGIC
            if magic == FILESTORAGE_MAGIC:
                os.remove(path)
                return True
    except OSError:
        logger.warning("could not remove empty placeholder %s", path,
                       exc_info=True)
    return False


def recover_interrupted_pack(path):
    """Reconcile an interrupted pack swap so ``path`` is a usable store.

    This is a cheap no-op for healthy storages: it only acts when the live
    file is missing or an empty magic-only placeholder while pack sidecars
    exist.  The chosen image is promoted with :func:`os.rename` (atomic on
    the same filesystem).  No sidecar is deleted and the read-only base is
    never touched.

    Returns a dict describing the action taken.
    """
    path = os.path.abspath(path)
    result = {"path": path, "action": "intact", "chosen": None,
              "reason": None}

    main_exists = os.path.exists(path)
    main_size = os.path.getsize(path) if main_exists else 0
    has_sidecars = os.path.exists(path + OLD_SUFFIX) or \
        os.path.exists(path + PACK_SUFFIX)

    if main_exists and main_size > MAGIC_LEN:
        # Healthy live file.  A retained .old is normal when
        # pack_keep_old is set; a partial .pack from a crashed copy is
        # ignored by normal open and overwritten by the next pack.
        return result
    if not has_sidecars:
        # Genuine first open / creation; let FileStorage create the file.
        return result

    inventory = ArtifactInventory(path)
    chosen, info, reason = choose_image(inventory)
    if chosen is None:
        raise RecoveryError(
            "Interrupted pack for %s but %s" % (path, reason))

    if main_exists:
        _remove_empty_main(path)

    os.rename(chosen, path)
    logger.warning(
        "Recovered interrupted pack for %s: promoted %s (%s, %d committed "
        "transactions)",
        path, os.path.basename(chosen), reason, info.transaction_count)

    result.update(action="promoted", chosen=chosen, reason=reason,
                  transactions=info.transaction_count,
                  objects=len(info.oid_index),
                  tail=info.tail.as_dict() if info.tail else None)
    return result
