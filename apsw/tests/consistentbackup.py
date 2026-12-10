#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# See the accompanying LICENSE file.

"""Tests for apsw.consistent_backup: crash-safe point-in-time delivery."""

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import apsw

from apsw.consistent_backup import (
    CANDIDATE_COMPLETE_UNPUBLISHED,
    CANDIDATE_INTERRUPTED,
    STATE_FAILED,
    BackupVerificationError,
    consistent_backup,
    correlation_check,
    inspect_file,
    main as consistent_backup_cli_main,
    recover_work,
    scan_candidates,
)

GROUPS = [
    ("checkout_batches", "batch_no"),
    ("report_pages", "batch_no"),
    ("confirmed_transactions", "batch_no"),
]
POINT_SQL = "SELECT batch_no FROM commit_marker ORDER BY seq DESC LIMIT 1"


def build_report_db(path: pathlib.Path, *, batches: int = 3, pages_per_batch: int = 4, tx_per_batch: int = 6) -> None:
    conn = apsw.Connection(str(path))
    conn.pragma("journal_mode", "wal")
    conn.pragma("busy_timeout", 10000)
    conn.execute("CREATE TABLE checkout_batches(batch_no INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT)")
    conn.execute("CREATE TABLE report_pages(id INTEGER PRIMARY KEY, batch_no INTEGER, page_no INTEGER, data BLOB)")
    conn.execute("CREATE TABLE confirmed_transactions(id INTEGER PRIMARY KEY, batch_no INTEGER, ref TEXT UNIQUE, amount INTEGER)")
    conn.execute("CREATE TABLE commit_marker(seq INTEGER PRIMARY KEY, batch_no INTEGER)")
    for batch_no in range(1, batches + 1):
        conn.execute("BEGIN")
        conn.execute("INSERT INTO checkout_batches(label) VALUES(?)", (f"batch-{batch_no}",))
        for page_no in range(pages_per_batch):
            conn.execute(
                "INSERT INTO report_pages(batch_no, page_no, data) VALUES(?, ?, randomblob(128))",
                (batch_no, page_no),
            )
        for tx_index in range(tx_per_batch):
            conn.execute(
                "INSERT INTO confirmed_transactions(batch_no, ref, amount) VALUES(?, ?, ?)",
                (batch_no, f"tx-{batch_no}-{tx_index}", tx_index),
            )
        conn.execute("INSERT INTO commit_marker(seq, batch_no) VALUES(?, ?)", (batch_no, batch_no))
        conn.execute("COMMIT")
    conn.close()


class ConcurrentWriters(threading.Thread):
    """Two writer sessions committing atomic three-table checkouts."""

    def __init__(self, path: pathlib.Path, duration: float):
        super().__init__(daemon=True)
        self.path = path
        self.duration = duration
        self.stop_event = threading.Event()
        self.errors: list[str] = []

    def run(self) -> None:
        def writer(name: str) -> None:
            conn = apsw.Connection(str(self.path))
            conn.pragma("busy_timeout", 10000)
            sequence = 0
            deadline = time.monotonic() + self.duration
            while time.monotonic() < deadline and not self.stop_event.is_set():
                sequence += 1
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute("INSERT INTO checkout_batches(label) VALUES(?)", (f"{name}-{sequence}",))
                    batch_no = int(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
                    conn.execute(
                        "INSERT INTO report_pages(batch_no, page_no, data) VALUES(?, 0, randomblob(64))",
                        (batch_no,),
                    )
                    conn.execute(
                        "INSERT INTO confirmed_transactions(batch_no, ref, amount) VALUES(?, ?, 1)",
                        (batch_no, f"{name}-{batch_no}"),
                    )
                    conn.execute("INSERT INTO commit_marker(seq, batch_no) VALUES(?, ?)", (batch_no, batch_no))
                    conn.execute("COMMIT")
                except Exception as exc:  # noqa: BLE001
                    self.errors.append(f"{name}: {type(exc).__name__}: {exc}")
                    try:
                        conn.execute("ROLLBACK")
                    except Exception:
                        pass
                time.sleep(0.002)
            conn.close()

        threads = [threading.Thread(target=writer, args=(name,), daemon=True) for name in ("A", "B")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    def stop(self) -> None:
        self.stop_event.set()


class ConsistentBackupTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="apsw-cb-test-")
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()
        gc_collect()

    def test_backup_publishes_verified_copy_and_manifest(self) -> None:
        source = self.tmp / "source.db"
        destination = self.tmp / "deliver" / "report.db"
        build_report_db(source)

        result = consistent_backup(
            source,
            destination,
            point_sql=POINT_SQL,
            groups=GROUPS,
            chunk_pages=8,
            yield_seconds=0,
        )

        self.assertTrue(result.ok)
        self.assertEqual(result.status, "published")
        self.assertTrue(destination.is_file())
        manifest_path = self.tmp / "deliver" / "report.db.manifest.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["status"], "published")
        self.assertEqual(manifest["format"], "apsw-consistent-backup/1")
        self.assertEqual(manifest["destination"]["sha256"], result.sha256)
        self.assertEqual(manifest["source"]["point"]["value"], 3)
        # Work directory is removed after a successful publish.
        self.assertFalse((self.tmp / "deliver" / ".report.db.backup-work").exists())

        report = inspect_file(destination, groups=GROUPS)
        self.assertTrue(report.deliverable, report.errors)
        self.assertTrue(report.integrity_ok)
        self.assertTrue(report.correlation_ok)
        self.assertTrue(report.manifest_ok)

        reopen = apsw.Connection(str(destination))
        self.assertEqual(
            reopen.execute("SELECT count(DISTINCT batch_no) FROM checkout_batches").fetchone()[0],
            reopen.execute("SELECT count(DISTINCT batch_no) FROM report_pages").fetchone()[0],
        )
        reopen.close()

    def test_backup_matches_pinned_point_under_concurrent_writers(self) -> None:
        source = self.tmp / "source.db"
        destination = self.tmp / "report.db"
        build_report_db(source, batches=2)

        old_reader = apsw.Connection(str(source))
        old_reader.pragma("busy_timeout", 10000)
        old_reader.execute("BEGIN")
        old_fp = old_reader.execute("SELECT max(batch_no), count(*) FROM checkout_batches").fetchone()

        writers = ConcurrentWriters(source, duration=1.2)
        writers.start()
        time.sleep(0.2)
        result = consistent_backup(
            source,
            destination,
            point_sql=POINT_SQL,
            groups=GROUPS,
            chunk_pages=16,
            yield_seconds=0.002,
        )
        writers.stop()
        writers.join(timeout=10)
        self.assertEqual(writers.errors, [])

        # The old reader's pinned snapshot is untouched.
        self.assertEqual(old_reader.execute("SELECT max(batch_no), count(*) FROM checkout_batches").fetchone(), old_fp)
        old_reader.close()

        self.assertTrue(result.ok)
        report = inspect_file(destination, groups=GROUPS)
        self.assertTrue(report.deliverable, report.errors)

        point_batch = result.point.value
        copy_conn = apsw.Connection(str(destination))
        counts = copy_conn.execute(
            "SELECT (SELECT count(*) FROM checkout_batches WHERE batch_no=?), "
            "(SELECT count(*) FROM report_pages WHERE batch_no=?), "
            "(SELECT count(*) FROM confirmed_transactions WHERE batch_no=?)",
            (point_batch, point_batch, point_batch),
        ).fetchone()
        copy_conn.close()
        self.assertEqual(counts[0], 1)
        self.assertGreater(counts[1], 0)
        self.assertGreater(counts[2], 0)

        source_conn = apsw.Connection(str(source))
        marker = source_conn.execute("SELECT 1 FROM commit_marker WHERE batch_no=?", (point_batch,)).fetchone()
        source_conn.close()
        self.assertIsNotNone(marker)

    def test_verification_failure_blocks_publication_and_records_state(self) -> None:
        source = self.tmp / "source.db"
        destination = self.tmp / "report.db"
        build_report_db(source)

        def bad_check(source_conn, target_conn, point):
            raise BackupVerificationError("simulated correlation failure")

        with self.assertRaises(BackupVerificationError):
            consistent_backup(source, destination, check=bad_check, yield_seconds=0)

        self.assertFalse(destination.exists())
        candidates = scan_candidates(destination)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].classification, STATE_FAILED)
        self.assertEqual(candidates[0].status, STATE_FAILED)
        self.assertTrue(pathlib.Path(candidates[0].attempt_dir, "state.json").is_file())

    def test_inspect_rejects_openable_but_mismatched_file(self) -> None:
        source = self.tmp / "source.db"
        good = self.tmp / "good.db"
        build_report_db(source)
        consistent_backup(source, good, groups=GROUPS, yield_seconds=0)

        bad = self.tmp / "leftover.db"
        shutil_copy(good, bad)
        conn = apsw.Connection(str(bad))
        conn.execute("UPDATE report_pages SET batch_no = batch_no + 100000 WHERE rowid <= 3")
        conn.close()

        report = inspect_file(bad, groups=GROUPS)
        self.assertTrue(report.openable)
        self.assertTrue(report.integrity_ok)
        self.assertFalse(report.correlation_ok)
        self.assertFalse(report.deliverable)
        self.assertTrue(any("correlation mismatch" in error for error in report.errors))

        missing = inspect_file(self.tmp / "does-not-exist.db", groups=GROUPS)
        self.assertFalse(missing.exists)
        self.assertFalse(missing.deliverable)

    def test_killed_candidate_classified_and_quarantined(self) -> None:
        destination = self.tmp / "scene" / "kill1.db"
        destination.parent.mkdir(parents=True)
        work_root = destination.parent / f".{destination.name}.backup-work"
        dead_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.05)"])
        dead_proc.wait()
        attempt = work_root / f"{dead_proc.pid}-deadbeef"
        attempt.mkdir(parents=True)
        (attempt / "staging.db").write_bytes(b"not a real db yet")
        (attempt / "state.json").write_text(
            json.dumps({"format": "apsw-consistent-backup/1", "status": "copying", "pid": dead_proc.pid}),
            encoding="utf-8",
        )

        candidates = scan_candidates(destination)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].classification, CANDIDATE_INTERRUPTED)

        quarantine_root = self.tmp / "quarantine"
        summary = recover_work(destination, action="quarantine", quarantine_root=quarantine_root)
        self.assertEqual(len(summary["moved"]), 1)
        self.assertEqual(scan_candidates(destination), [])
        preserved = list(quarantine_root.rglob("state.json"))
        self.assertEqual(len(preserved), 1)

    def test_complete_unpublished_candidate_can_be_published(self) -> None:
        source = self.tmp / "source.db"
        destination = self.tmp / "report.db"
        build_report_db(source)

        staged = consistent_backup(source, destination, groups=GROUPS, publish=False, yield_seconds=0)
        self.assertEqual(staged.status, "complete")
        self.assertTrue(pathlib.Path(staged.staging_path).is_file())

        candidates = scan_candidates(destination)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0].classification, CANDIDATE_COMPLETE_UNPUBLISHED)

        summary = recover_work(destination, action="publish", groups=GROUPS)
        self.assertEqual(len(summary["published"]), 1)
        self.assertTrue(destination.is_file())
        report = inspect_file(destination, groups=GROUPS)
        self.assertTrue(report.deliverable, report.errors)
        self.assertEqual(scan_candidates(destination), [])

    def test_correlation_check_validates_identifiers(self) -> None:
        with self.assertRaises(apsw.Error):
            correlation_check([("checkout_batches; DROP TABLE x;", "batch_no")])

    def test_cli_backup_inspect_and_reject(self) -> None:
        source = self.tmp / "source.db"
        destination = self.tmp / "cli-report.db"
        build_report_db(source, batches=2)
        group_args = []
        for table, column in GROUPS:
            group_args += ["--group", f"{table}:{column}"]

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = consistent_backup_cli_main(
                ["backup", str(source), str(destination), "--point-sql", POINT_SQL] + group_args
            )
        self.assertEqual(rc, 0, stdout.getvalue())
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["ok"])

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = consistent_backup_cli_main(["inspect", str(destination)] + group_args)
        self.assertEqual(rc, 0, stdout.getvalue())
        self.assertTrue(json.loads(stdout.getvalue())["deliverable"])

        bad = self.tmp / "cli-bad.db"
        shutil_copy(destination, bad)
        conn = apsw.Connection(str(bad))
        conn.execute("UPDATE report_pages SET batch_no = batch_no + 1000 WHERE rowid <= 2")
        conn.close()
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = consistent_backup_cli_main(["inspect", str(bad)] + group_args)
        self.assertEqual(rc, 3)
        self.assertFalse(json.loads(stdout.getvalue())["deliverable"])

    def test_busy_retry_then_success(self) -> None:
        # A writer holding an exclusive lock makes the first step busy; the
        # orchestrator retries and completes once the lock is released.
        source = self.tmp / "source.db"
        destination = self.tmp / "report.db"
        build_report_db(source)

        blocker = apsw.Connection(str(source))
        blocker.execute("BEGIN EXCLUSIVE")
        released = threading.Event()

        def release_lock() -> None:
            released.wait(0.4)
            blocker.execute("COMMIT")
            blocker.close()

        releaser = threading.Thread(target=release_lock, daemon=True)
        releaser.start()
        try:
            result = consistent_backup(
                source,
                destination,
                chunk_pages=4,
                yield_seconds=0,
                max_busy_retries=100,
                retry_delay_seconds=0.01,
            )
            self.assertTrue(result.ok)
        finally:
            released.set()
            releaser.join(timeout=5)
        self.assertTrue(destination.is_file())


def shutil_copy(src: pathlib.Path, dst: pathlib.Path) -> None:
    import shutil

    shutil.copy2(src, dst)


def gc_collect() -> None:
    import gc

    gc.collect()


__all__ = ["ConsistentBackupTests"]


if __name__ == "__main__":
    unittest.main()
