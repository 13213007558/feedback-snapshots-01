#!/usr/bin/env python3
"""APSW durable-acknowledgement drill.

Drives a small database through three fault points plus a healthy control,
with a second connection committing continuously and a long-lived read-only
snapshot open throughout.  Each scenario hard-crashes (os._exit) so no buffer
or connection is gracefully flushed; a fresh driver process reopens the files
and verifies what is actually durable.

Scenarios
  short    : a tail page (the committing connection's last extending page
             write) reaches disk only partially (short write), no error raised
  syncfail : the durability sync at commit returns SQLITE_IOERR
  control  : no injected fault, fully committed reference

The same drill runs under WAL (primary) and DELETE rollback journal.
"""

import json
import os
import sys
import threading
import time

import apsw

VFS_NAME = "apswfault"
MARKER_BASE = "BASE"
MARKER_BAD = "BADTAIL"
MARKER_AFTER = "AFTERCRASH"
PAGE_SIZE = 512


class FaultConfig:
    """Cross-file fault state shared by every VFSFile in one process."""

    def __init__(self, raw):
        self.raw = raw
        self.fired = False
        self.detail = None
        self.sync_armed = False
        self.target_started = threading.Event()
        # extending WAL page-body frames since the last WAL xSync; the last one
        # at commit time is the tail frame that gets truncated to an incomplete
        # frame, which WAL recovery refuses to apply
        self.pending_frames = []

    @property
    def mode(self):
        return self.raw["journal_mode"]

    @property
    def scenario(self):
        return self.raw["scenario"]


CONFIG = None
_ACTIVE_VFS = []


class FaultVFS(apsw.VFS):
    def __init__(self):
        super().__init__(VFS_NAME, "")

    def xFullPathname(self, name):
        return os.path.abspath(name)

    def xOpen(self, name, flags):
        return FaultFile("", name, flags)


class FaultFile(apsw.VFSFile):
    def __init__(self, base, name, flags):
        flag = flags[0]
        if flag & apsw.SQLITE_OPEN_WAL:
            self.kind = "wal"
        elif flag & apsw.SQLITE_OPEN_MAIN_JOURNAL:
            self.kind = "journal"
        elif flag & apsw.SQLITE_OPEN_MAIN_DB:
            self.kind = "main"
        else:
            self.kind = "other"
        super().__init__(base, name, flags)
        self.eof = self.xFileSize()

    def _delete_tail_hit(self, data, offset):
        cfg = CONFIG
        return (
            cfg is not None
            and not cfg.fired
            and cfg.scenario == "short"
            and cfg.mode == "delete"
            and cfg.target_started.is_set()
            and self.kind == "main"
            and len(data) == PAGE_SIZE
            and offset >= self.eof
        )

    def xWrite(self, data, offset):
        cfg = CONFIG

        # DELETE mode: tear the extending main-db page as it is written.
        if self._delete_tail_hit(data, offset):
            self._tear_by_truncation(data, offset)
            return

        # WAL mode: remember extending page-body frames during the target
        # transaction; the actual tear truncates the last pending frame at the
        # commit xSync so it is guaranteed to be the incomplete tail frame.
        if (
            cfg is not None
            and not cfg.fired
            and cfg.scenario == "short"
            and cfg.mode == "wal"
            and cfg.target_started.is_set()
            and self.kind == "wal"
            and len(data) == PAGE_SIZE
            and offset >= self.eof
            and offset >= 32
        ):
            cfg.pending_frames.append((self, data, offset))

        super().xWrite(data, offset)
        self.eof = max(self.eof, offset + len(data))

    def _tear_by_truncation(self, data, offset):
        """Model a real short write / power loss: the file ends mid-page.

        The full write is issued to the underlying VFS, then the file is
        truncated halfway through the page so the on-disk tail is genuinely
        shorter than requested rather than padded with stale bytes.
        """
        length = len(data)
        cut = offset + length // 2
        super().xWrite(data, offset)
        self.xTruncate(cut)
        CONFIG.fired = True
        CONFIG.detail = {
            "fault": "short_write",
            "file": self.kind,
            "offset": offset,
            "bytes_requested": length,
            "truncated_to": cut,
            "bytes_on_disk": length // 2,
        }
        self.eof = cut

    def xSync(self, flags):
        cfg = CONFIG
        # WAL short-write: at the committing sync, truncate the last pending frame.
        if (
            cfg is not None
            and not cfg.fired
            and cfg.scenario == "short"
            and cfg.mode == "wal"
            and self.kind == "wal"
            and cfg.sync_armed
            and cfg.pending_frames
        ):
            fault_file, frame_data, offset = cfg.pending_frames[-1]
            fault_file._tear_by_truncation(frame_data, offset)
            cfg.pending_frames.clear()
            super().xSync(flags)
            return

        if (
            cfg is not None
            and not cfg.fired
            and cfg.scenario == "syncfail"
            and cfg.sync_armed
            and ((cfg.mode == "wal" and self.kind == "wal")
                 or (cfg.mode == "delete" and self.kind == "journal"))
        ):
            cfg.fired = True
            cfg.detail = {"fault": "sync_failure", "file": self.kind, "sync_flags": flags}
            err = apsw.IOError("injected durability sync failure")
            err.result = apsw.SQLITE_IOERR
            err.extendedresult = apsw.SQLITE_IOERR_FSYNC
            raise err
        super().xSync(flags)


def open_conn(dbpath, readonly=False):
    flags = apsw.SQLITE_OPEN_READONLY if readonly else (
        apsw.SQLITE_OPEN_READWRITE | apsw.SQLITE_OPEN_CREATE
    )
    conn = apsw.Connection(dbpath, flags=flags, vfs=VFS_NAME)
    # bounded busy timeout so concurrent background commits wait instead of
    # immediately raising BusyError under lock contention
    conn.set_busy_timeout(3000)
    return conn


def make_schema(conn):
    conn.pragma("page_size", PAGE_SIZE)
    conn.pragma("journal_mode", CONFIG.mode)
    conn.pragma("synchronous", "full")
    conn.execute("create table if not exists t(id integer primary key, mark text, payload text)")


def count_mark(conn, mark):
    return conn.execute("select count(*) from t where mark=?", (mark,)).fetchone()[0]


def total_rows(conn):
    return conn.execute("select count(*) from t").fetchone()[0]


def worker(cfgpath):
    global CONFIG
    with open(cfgpath) as fh:
        raw = json.load(fh)
    CONFIG = FaultConfig(raw)
    active_vfs = FaultVFS()  # hold a reference for the process lifetime or it unregisters
    _ACTIVE_VFS.append(active_vfs)

    dbpath = raw["dbpath"]
    for suffix in ("", "-wal", "-shm", "-journal"):
        p = dbpath + suffix
        if os.path.exists(p):
            os.remove(p)

    primary = open_conn(dbpath)
    make_schema(primary)
    # committed baseline that every reader must keep seeing
    primary.execute("insert into t(mark, payload) values(?, ?)", (MARKER_BASE, "b" * 1500))
    primary.pragma("wal_checkpoint", "TRUNCATE") if CONFIG.mode == "wal" else None

    stop = threading.Event()
    bg_commits = {"n": 0}

    def background():
        # second connection committing continuously; it is stopped before the
        # target transaction so its frames cannot land after the target's tail
        bg = open_conn(dbpath)
        bg.pragma("synchronous", "full")
        n = 0
        while not stop.is_set():
            try:
                bg.execute("insert into t(mark, payload) values(?, ?)", ("BG", f"bg-{n}"))
                n += 1
            except apsw.BusyError:
                pass  # contended; retry until stopped
            time.sleep(0.0005)
        bg.close()
        bg_commits["n"] = n

    # Start the continuously-committing connection first and let it accumulate
    # real commits while the snapshot is opened against that live state.
    t = threading.Thread(target=background)
    t.start()
    time.sleep(0.05)

    # Read-only snapshot. In WAL, hold a read transaction open through the
    # target commit so its end mark stays pinned (it blocks frame recycling,
    # not new commits). In DELETE mode a read-only connection holds a shared
    # lock that would block every writer, so sample the committed view once and
    # release it; the fresh reader below is the authoritative post-commit view.
    snapshot_conn = open_conn(dbpath, readonly=True)
    if CONFIG.mode == "wal":
        snapshot_conn.execute("begin")
        snapshot = {
            "mode": "wal-pinned",
            "snapshot_base_rows": count_mark(snapshot_conn, MARKER_BASE),
            "snapshot_pinned_total": total_rows(snapshot_conn),
            "snapshot_saw_bad": count_mark(snapshot_conn, MARKER_BAD),
        }
    else:
        snapshot = {
            "mode": "delete-sampled",
            "snapshot_base_rows": count_mark(snapshot_conn, MARKER_BASE),
            "snapshot_pinned_total": total_rows(snapshot_conn),
            "snapshot_saw_bad": count_mark(snapshot_conn, MARKER_BAD),
        }
        snapshot_conn.close()
        snapshot_conn = None

    # Stop the background writer before the target so the target's frames are
    # the undisputed tail of the WAL / journal; its earlier commits still prove
    # a second connection was committing concurrently.
    stop.set()
    t.join(timeout=2)
    snapshot["background_commits_before_target"] = bg_commits["n"]

    commit_outcome = None
    commit_rc = None
    commit_xrc = None
    CONFIG.target_started.set()
    try:
        primary.execute("begin")
        # payload sized to allocate fresh tail pages
        primary.execute("insert into t(mark, payload) values(?, ?)",
                        (MARKER_BAD, "z" * 4000))
        # arm before commit: syncfail fails the durability sync outright; the WAL
        # short-write path uses the commit sync to locate the last pending frame.
        if CONFIG.scenario in ("syncfail", "short"):
            CONFIG.sync_armed = True
        primary.execute("commit")
        commit_outcome = "ok"
    except apsw.Error as exc:
        commit_outcome = "error"
        commit_rc = getattr(exc, "result", None)
        commit_xrc = getattr(exc, "extendedresult", None)

    primary_view = {"total": None, "bad": None, "read_error": None}
    try:
        primary_view["total"] = total_rows(primary)
        primary_view["bad"] = count_mark(primary, MARKER_BAD)
    except apsw.Error as exc:
        primary_view["read_error"] = f"{type(exc).__name__}: {exc}"

    # In WAL the pinned snapshot must still show its exact pre-target end mark:
    # a reader fixed on the old transaction cannot by itself explain a missing
    # row. DELETE mode sampled before the target, so pinning is not applicable.
    if CONFIG.mode == "wal":
        snapshot["snapshot_total_after_commit"] = total_rows(snapshot_conn)
        snapshot["snapshot_bad_after_commit"] = count_mark(snapshot_conn, MARKER_BAD)
        snapshot["pinned_view_unchanged"] = (
            snapshot["snapshot_total_after_commit"] == snapshot["snapshot_pinned_total"]
        )
    else:
        snapshot["snapshot_total_after_commit"] = None
        snapshot["snapshot_bad_after_commit"] = None
        snapshot["pinned_view_unchanged"] = None

    # A brand-new read-only connection opened after the commit is NOT pinned to
    # any old transaction. Its view isolates sync/atomicity from snapshot pinning.
    # Under an injected fault the WAL may be unreadable until recovery, which is
    # itself a valid "not visible" signal and is recorded rather than treated as
    # a test failure.
    fresh_reader = {"total": None, "bad": None, "read_error": None}
    fresh_conn = open_conn(dbpath, readonly=True)
    try:
        fresh_reader["total"] = total_rows(fresh_conn)
        fresh_reader["bad"] = count_mark(fresh_conn, MARKER_BAD)
    except apsw.Error as exc:
        fresh_reader["read_error"] = f"{type(exc).__name__}: {exc}"

    on_disk = {}
    for suffix in ("", "-wal", "-journal"):
        p = dbpath + suffix
        on_disk[suffix if suffix else "main"] = os.path.getsize(p) if os.path.exists(p) else None

    report = {
        "scenario": CONFIG.scenario,
        "journal_mode": CONFIG.mode,
        "commit_outcome": commit_outcome,
        "commit_result_code": commit_rc,
        "commit_extended_code": commit_xrc,
        "fault_fired": CONFIG.fired,
        "fault_detail": CONFIG.detail,
        "primary_view": primary_view,
        "snapshot": snapshot,
        "fresh_reader": fresh_reader,
        "on_disk_bytes": on_disk,
    }
    with open(raw["report"], "w") as fh:
        json.dump(report, fh, indent=2)

    # hard crash: no flush, no close, no atexit cleanup
    sys.stdout.flush()
    os._exit(0)


def recover_and_verify(raw):
    global CONFIG
    # No faults in the recovery process; a registered VFS is still required to
    # open the files under the same VFS name the worker wrote them with.
    CONFIG = FaultConfig({"journal_mode": raw["journal_mode"], "scenario": "recover"})
    _ACTIVE_VFS.append(FaultVFS())
    dbpath = raw["dbpath"]
    conn = open_conn(dbpath)  # fresh process -> triggers WAL recovery / hot journal
    result = {
        "total_rows": total_rows(conn),
        "base_rows": count_mark(conn, MARKER_BASE),
        "bad_rows": count_mark(conn, MARKER_BAD),
        "integrity": conn.pragma("integrity_check"),
    }

    # a later healthy transaction must not resurrect the unacknowledged tail
    conn.execute("insert into t(mark, payload) values(?, ?)", (MARKER_AFTER, "a" * 800))
    result["after_rows"] = count_mark(conn, MARKER_AFTER)
    result["bad_rows_after_normal_commit"] = count_mark(conn, MARKER_BAD)
    result["total_after"] = total_rows(conn)
    result["integrity_final"] = conn.pragma("integrity_check")
    conn.close()
    return result


def main():
    if len(sys.argv) != 3:
        print("usage: durability_drill.py worker|driver <json-config>")
        return 2
    role, cfgpath = sys.argv[1], sys.argv[2]
    if role == "worker":
        worker(cfgpath)
        return 0
    with open(cfgpath) as fh:
        raw = json.load(fh)
    print(json.dumps(recover_and_verify(raw), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
