# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import os
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite.backup import (
    BackupApproval,
    BackupRevokedError,
    BackupState,
    StagingKind,
    publish_backup,
)
from .helpers import setup_logger

ROWS = 200
BLOB = "x" * 2000


class PublishBackupTest(IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        setup_logger()

    def setUp(self):
        td = TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self._root = Path(td.name).resolve()

    def _use_workspace(self, label: str):
        self.dir = self._root / label
        self.dir.mkdir()
        self.source_path = self.dir / "source.db"
        self.destination = self.dir / "published.db"

    async def _seed_source(self):
        async with aiosqlite.connect(self.source_path) as db:
            await db.execute(
                "create table secret (id integer primary key, blob text)"
            )
            await db.executemany(
                "insert into secret (blob) values (?)",
                [(BLOB,) for _ in range(ROWS)],
            )
            await db.commit()

    def _seed_legacy_copy(self):
        # A previously published, still-compliant copy that must survive any
        # failed attempt to publish a new revision.
        with sqlite3.connect(self.destination) as legacy:
            legacy.execute("create table legacy (tag text)")
            legacy.execute("insert into legacy values (?)", ("compliant",))
            legacy.commit()

    async def _open_tables(self, path: Path):
        async with aiosqlite.connect(path) as check:
            cursor = await check.execute(
                "select name from sqlite_master where type = 'table' "
                "order by name"
            )
            return [row[0] for row in await cursor.fetchall()]

    def _staging_leftovers(self):
        return [
            entry
            for entry in os.listdir(self.dir)
            if entry.startswith(f".{self.destination.name}.")
            and entry.endswith(".part")
        ]

    async def test_delivers_complete_copy_for_each_staging_kind(self):
        for kind in StagingKind:
            with self.subTest(kind=kind):
                self._use_workspace(f"deliver-{kind.value}")
                target = self.dir / f"published-{kind.value}.db"
                progress_calls = []
                await self._seed_source()

                async with aiosqlite.connect(self.source_path) as source:
                    result = await publish_backup(
                        source,
                        target,
                        BackupApproval(),
                        pages=1,
                        progress=lambda *args: progress_calls.append(args),
                        sleep=0,
                        staging=kind,
                    )

                # page progress happened over many checkpoints...
                self.assertGreater(len(progress_calls), 1)
                # ...the copy completed and was delivered under one name.
                self.assertTrue(result.complete)
                self.assertEqual(result.state, BackupState.DELIVERED)
                self.assertEqual(result.destination, target)
                self.assertTrue(result.delivered)
                self.assertEqual(result.pages, len(progress_calls))
                self.assertTrue(target.exists())
                self.assertEqual(await self._open_tables(target), ["secret"])

                async with aiosqlite.connect(target) as published:
                    cursor = await published.execute(
                        "select count(*) from secret"
                    )
                    self.assertEqual((await cursor.fetchone())[0], ROWS)

                # source database stays fully usable
                async with aiosqlite.connect(self.source_path) as source:
                    cursor = await source.execute("select count(*) from secret")
                    self.assertEqual((await cursor.fetchone())[0], ROWS)

                self.assertEqual(self._staging_leftovers(), [])

    async def test_revocation_after_first_page_blocks_delivery(self):
        for kind in StagingKind:
            with self.subTest(kind=kind):
                self._use_workspace(f"revoke-{kind.value}")
                self._seed_legacy_copy()
                approval = BackupApproval()
                checkpoints = 0

                def on_progress(*_args):
                    nonlocal checkpoints
                    checkpoints += 1
                    if checkpoints == 1:
                        # first page is written, but no name has been handed out
                        approval.revoke()

                await self._seed_source()
                async with aiosqlite.connect(self.source_path) as source:
                    with self.assertRaises(BackupRevokedError):
                        await publish_backup(
                            source,
                            self.destination,
                            approval,
                            pages=1,
                            progress=on_progress,
                            sleep=0,
                            staging=kind,
                        )

                # page progress stopped at the first checkpoint
                self.assertEqual(checkpoints, 1)
                # no new copy published; the compliant legacy copy survives
                self.assertEqual(
                    await self._open_tables(self.destination), ["legacy"]
                )
                with sqlite3.connect(self.destination) as legacy:
                    self.assertEqual(
                        legacy.execute("select tag from legacy").fetchall(),
                        [("compliant",)],
                    )
                self.assertEqual(self._staging_leftovers(), [])
                # source untouched
                async with aiosqlite.connect(self.source_path) as source:
                    cursor = await source.execute("select count(*) from secret")
                    self.assertEqual((await cursor.fetchone())[0], ROWS)

    async def test_cancellation_after_first_page_blocks_delivery(self):
        for kind in StagingKind:
            with self.subTest(kind=kind):
                self._use_workspace(f"cancel-{kind.value}")
                self._seed_legacy_copy()
                checkpoints = 0
                cancel_event = asyncio.Event()
                await self._seed_source()

                def on_progress(*_args):
                    nonlocal checkpoints
                    checkpoints += 1
                    if checkpoints == 1:
                        # first page written; the caller cancels before any
                        # name is available to it.
                        cancel_event.set()

                async with aiosqlite.connect(self.source_path) as source:
                    with self.assertRaises(asyncio.CancelledError):
                        await publish_backup(
                            source,
                            self.destination,
                            BackupApproval(),
                            pages=1,
                            progress=on_progress,
                            sleep=0,
                            staging=kind,
                            cancel_event=cancel_event,
                        )

                self.assertEqual(checkpoints, 1)
                # legacy compliant copy and source both remain available
                self.assertEqual(
                    await self._open_tables(self.destination), ["legacy"]
                )
                self.assertEqual(self._staging_leftovers(), [])
                async with aiosqlite.connect(self.source_path) as source:
                    cursor = await source.execute("select count(*) from secret")
                    self.assertEqual((await cursor.fetchone())[0], ROWS)
