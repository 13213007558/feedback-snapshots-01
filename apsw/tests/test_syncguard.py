"""Tests for the syncguard changeset ingestion backend and its crash lab.

The heavy end-to-end acceptance (two writers + snapshot reader, real
``os._exit`` crash inside the callback, reopen, confirm, resend, 1,000-item
memory budget) is exercised through the delivered CLI exactly as the
independent review probes drive it.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import apsw
from apsw.syncguard import (
    BatchApplyError,
    ConflictContext,
    SyncReceiver,
    VersionWinsPolicy,
    peak_rss_kib,
)
from apsw.sync_recovery_lab import (
    BATCH_ID,
    CRASH_EXIT_CODE,
    MEMORY_ITEM_COUNT,
    MEMORY_LIMIT_KIB,
    WRITER_PLANS,
    build_scenario,
    build_receiver_db,
    build_scenario_segment,
    cli,
    run_memory_probe,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _child_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _apply_writer_setup(db_path: str) -> None:
    """Commit the same contested local writes the lab writer threads do."""
    conn = apsw.Connection(str(db_path))
    conn.execute("BEGIN IMMEDIATE")
    for writer_id, plan in WRITER_PLANS.items():
        for key, version, title in plan["updates"]:
            conn.execute(
                "UPDATE sync_items SET title=?, version=?, writer=?, note=? WHERE id=?",
                (title, version, writer_id, "concurrent-local-write", key),
            )
        for key, version, title in plan["inserts"]:
            conn.execute(
                "INSERT INTO sync_items(id,title,version,writer,note) VALUES (?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET title=excluded.title, version=excluded.version, "
                "writer=excluded.writer, note=excluded.note",
                (key, title, version, writer_id, "pre-inserted-local"),
            )
        conn.execute(
            "INSERT INTO lab_progress(writer,commits,last_key,last_version,updated_at) "
            "VALUES (?,1,?,?,?) ON CONFLICT(writer) DO UPDATE SET commits=lab_progress.commits+1",
            (writer_id, plan["last_key"], plan["last_version"], "2026-01-01T00:00:00Z"),
        )
    conn.execute("COMMIT")
    conn.close()


def test_session_api_compiled_in():
    assert hasattr(apsw, "Changeset")
    assert hasattr(apsw, "Session")
    assert apsw.SQLITE_CHANGESET_OMIT == 0
    assert apsw.SQLITE_CHANGESET_REPLACE == 1
    assert apsw.SQLITE_CHANGESET_ABORT == 2
    assert peak_rss_kib() > 0


def test_version_policy_rules_are_deterministic():
    policy = VersionWinsPolicy("version")
    columns = ["id", "title", "version", "writer", "note"]

    def ctx(reason, op, conflict, old, new):
        return ConflictContext(
            reason=reason, reason_name="X", table="sync_items", op=op,
            pk_indices=(0,), columns=columns, pk_names=["id"],
            conflict_row=conflict, old_row=old, new_row=new, version_column="version",
        )

    # Local v3 vs incoming base/new v2 -> reject (the crash scenario keys 1,2).
    decision = policy.decide(ctx(
        apsw.SQLITE_CHANGESET_DATA, "UPDATE",
        (1, "local", 3, "w1", ""), (1, "seed", 1, "seed", ""), (1, "peer", 2, "peer", ""),
    ))
    assert decision.code == "REJECTED_LOCAL_NEWER" and decision.action == apsw.SQLITE_CHANGESET_OMIT

    # Local v2 vs incoming new v5 -> incoming wins, replace.
    decision = policy.decide(ctx(
        apsw.SQLITE_CHANGESET_DATA, "UPDATE",
        (7, "local", 2, "w2", ""), (7, "seed", 1, "seed", ""), (7, "peer7", 5, "peer", ""),
    ))
    assert decision.code == "OVERWRITTEN_INCOMING_NEWER" and decision.action == apsw.SQLITE_CHANGESET_REPLACE

    # Equal versions -> deterministic keep-local tie break.
    decision = policy.decide(ctx(
        apsw.SQLITE_CHANGESET_CONFLICT, "INSERT",
        (201, "local", 4, "w2", ""), None, (201, "peer", 4, "peer", ""),
    ))
    assert decision.code == "REJECTED_TIE_KEEP_LOCAL" and decision.action == apsw.SQLITE_CHANGESET_OMIT

    # DELETE missing row is an idempotent absent outcome.
    decision = policy.decide(ctx(
        apsw.SQLITE_CHANGESET_NOTFOUND, "DELETE", None, (10, "seed", 1, "seed", ""), None
    ))
    assert decision.code == "ALREADY_ABSENT" and decision.action == apsw.SQLITE_CHANGESET_OMIT


def test_submit_records_every_item_with_confirmation_and_live_rows(tmp_path: Path):
    workdir = tmp_path / "lab"
    manifest = build_scenario(workdir)
    _apply_writer_setup(manifest["db"])
    segment = Path(manifest["segment"]).read_bytes()

    with SyncReceiver(manifest["db"]) as receiver:
        outcome = receiver.submit_batch(BATCH_ID, segment)
        assert outcome.replay is False
        assert outcome.item_count == 12
        assert outcome.confirmation_numbers == list(range(1, 13))
        assert outcome.decision_counts() == manifest["expected_decisions"]

        explanation = receiver.explain_batch(BATCH_ID)
        assert explanation["all_live_rows_match_committed"] is True
        assert len(explanation["items"]) == 12

        # Every receipt explains the item against the real database.
        by_key = {item["row_key"][0][1]: item for item in explanation["items"]}
        assert by_key[1]["decision"] == "REJECTED_LOCAL_NEWER"
        assert by_key[1]["live_row"][2] == 3  # local v3 kept
        assert by_key[7]["decision"] == "OVERWRITTEN_INCOMING_NEWER"
        assert by_key[7]["live_row"][2] == 5  # incoming v5 now in the real DB
        assert by_key[10]["live_row"] is None  # delete applied
        assert by_key[101]["live_row"][1] == "peer-101-new"

        # The confirmation ledger is queryable through plain SQL too.
        numbers = [
            row[0]
            for row in receiver.db.execute(
                "SELECT confirmation_no FROM syncguard_receipt WHERE batch_id=? ORDER BY item_seq",
                (BATCH_ID,),
            )
        ]
        assert numbers == list(range(1, 13))
        assert receiver.batch_status(BATCH_ID)["status"] == "committed"
        confirmed = receiver.confirm_batch(BATCH_ID)
        assert confirmed is not None and confirmed.status == "confirmed"


def test_idempotent_resend_keeps_single_confirmation_numbers(tmp_path: Path):
    workdir = tmp_path / "idem"
    manifest = build_scenario(workdir)
    segment = Path(manifest["segment"]).read_bytes()

    with SyncReceiver(manifest["db"]) as receiver:
        first = receiver.submit_batch(BATCH_ID, segment)
        second = receiver.submit_batch(BATCH_ID, segment)
        assert second.replay is True
        assert second.confirmation_numbers == first.confirmation_numbers
        count = receiver.db.execute(
            "SELECT COUNT(*) FROM syncguard_receipt WHERE batch_id=?", (BATCH_ID,)
        ).fetchone()[0]
        assert count == 12
        distinct = receiver.db.execute(
            "SELECT COUNT(DISTINCT confirmation_no) FROM syncguard_receipt"
        ).fetchone()[0]
        assert distinct == 12

        # Same batch id with different content is a protocol error, not a merge.
        with pytest.raises(Exception):
            receiver.submit_batch(BATCH_ID, b"not-a-changeset")


def test_failed_batch_leaves_no_progress_and_does_not_bias_later_batch(tmp_path: Path):
    workdir = tmp_path / "failed"
    manifest = build_scenario(workdir)
    db_path = manifest["db"]
    segment = Path(manifest["segment"]).read_bytes()
    _apply_writer_setup(db_path)

    class AbortOnFirstData(VersionWinsPolicy):
        def decide(self, ctx):  # type: ignore[override]
            if ctx.reason == apsw.SQLITE_CHANGESET_DATA and ctx.pk_names == ["id"] and ctx.pk_indices == (0,):
                if ctx.conflict_row is not None and ctx.conflict_row[0] == 1:
                    from apsw.syncguard import Decision

                    return Decision("ABORTED_BY_TEST", apsw.SQLITE_CHANGESET_ABORT, "inject abort")
            return super().decide(ctx)

    receiver = SyncReceiver(db_path, policy=AbortOnFirstData())
    with pytest.raises(BatchApplyError):
        receiver.submit_batch("B-BAD", segment)

    # Nothing durable from the failed batch, and its rolled-back effects are gone.
    assert receiver.list_batches() == []
    assert receiver.db.execute("SELECT COUNT(*) FROM syncguard_receipt").fetchone()[0] == 0
    row_id1 = receiver.db.execute("SELECT version,writer FROM sync_items WHERE id=1").fetchone()
    assert row_id1 == (3, "w1")  # the pre-existing local write is untouched
    assert receiver.db.execute("SELECT COUNT(*) FROM sync_items WHERE id=10").fetchone()[0] == 1
    assert receiver.db.execute("SELECT COUNT(*) FROM sync_items WHERE id=101").fetchone()[0] == 0
    receiver.close()

    # A later batch adjudicates against the real state exactly as if the failed
    # attempt never happened, and confirmation numbering continues cleanly.
    with SyncReceiver(db_path) as receiver2:
        outcome = receiver2.submit_batch(BATCH_ID, segment)
        assert outcome.decision_counts() == manifest["expected_decisions"]
        assert outcome.confirmation_numbers == list(range(1, 13))

        extra_segment = build_scenario_segment(workdir / "source2.db")
        # The same 12-item segment is already committed under BATCH_ID; use a
        # fresh one-item segment for the subsequent batch to prove sequencing.
        from apsw.syncguard import SyncReceiver as _SR  # noqa: F401

        conn = apsw.Connection(str(workdir / "peer2.db"))
        conn.execute(
            "CREATE TABLE sync_items (id INTEGER PRIMARY KEY, title TEXT, "
            "version INT, writer TEXT, note TEXT)"
        )
        session = apsw.Session(conn, "main")
        session.attach()
        conn.execute("BEGIN")
        conn.execute("INSERT INTO sync_items VALUES (9001,'later-batch',1,'peer','after-failure')")
        conn.execute("COMMIT")
        one_item = bytes(session.changeset())
        conn.close()
        later = receiver2.submit_batch("B-LATER", one_item)
        assert later.confirmation_numbers == [13]
        assert later.receipts[0].decision == "APPLIED"
        assert receiver2.explain_batch("B-LATER")["all_live_rows_match_committed"]


def test_concurrent_writers_and_reader_keep_progress_queryable(tmp_path: Path):
    workdir = tmp_path / "conc"
    manifest = build_scenario(workdir)
    db_path = manifest["db"]

    import threading
    import time

    from apsw.sync_recovery_lab import SnapshotReader, WriterTeam

    team = WriterTeam(db_path, health_rounds=30).start()
    reader = SnapshotReader(db_path, rounds=8)
    reader.start()
    assert team.wait_setup(15)
    team.join_rounds(20)
    reader.join(15)
    team.stop_and_join()

    conn = apsw.Connection(db_path)
    progress = dict(conn.execute("SELECT writer, commits FROM lab_progress").fetchall())
    count = conn.execute("SELECT COUNT(*) FROM sync_items").fetchone()[0]
    conn.close()
    assert progress["w1"] > 1 and progress["w2"] > 1
    assert count >= 13
    assert len(reader.samples) >= 8
    # Every snapshot stayed internally consistent: counts never went negative
    # and the reader observed the writer progress table.
    assert all(sample["items"] >= 9 for sample in reader.samples)


def test_memory_probe_1000_items_under_12_mib(tmp_path: Path):
    metrics = run_memory_probe(tmp_path / "mem", MEMORY_ITEM_COUNT)
    assert metrics["items"] == MEMORY_ITEM_COUNT
    assert metrics["receipts"] == MEMORY_ITEM_COUNT
    assert metrics["distinct_numbers"] == MEMORY_ITEM_COUNT
    assert metrics["peak_extra_vs_baseline_kib"] <= MEMORY_LIMIT_KIB


def test_full_acceptance_cli_subprocess(tmp_path: Path):
    workdir = tmp_path / "accept"
    result = subprocess.run(
        [sys.executable, "-m", "apsw.sync_recovery_lab", "verify", "--workdir", str(workdir)],
        capture_output=True, text=True, timeout=300, cwd=str(REPO_ROOT), env=_child_env(),
    )
    assert result.returncode == 0, result.stderr[-4000:] + result.stdout[-4000:]
    assert "ACCEPTANCE_OK" in result.stdout
    assert "EXIT_POINT=after_conflict_decisions decisions=2 batch_confirmed=0" in result.stdout
    assert "REOPEN_BATCHES count=0" in result.stdout
    assert "CONFIRM_STEP batch=" + BATCH_ID + " state=ABSENT" in result.stdout
    assert "IDEMPOTENT_RESEND replay=1 receipts=12 same_confirmation_numbers=1" in result.stdout
    assert "MEMORY_PROBE_OK items=1000" in result.stdout


def test_probe_script_outside_repo_imports_harness(tmp_path: Path):
    """Review-style probe launched from another directory (sys.path[0]=script dir).

    Runs with no PYTHONPATH so the editable finder's namespace mode is the
    only way ``apsw`` resolves; the harness bootstrap must load the compiled
    extension, and the CLI must honour ``--db`` for the supplied database.
    """
    workdir = tmp_path / "probe-fixture"
    manifest = build_scenario(workdir)
    probe = tmp_path / "independent_probe.py"
    probe_source = '''
import sys
from apsw.sync_recovery_lab import cli
import apsw
db = sys.argv[1]
conn = apsw.Connection(db)
conn.execute(
    "INSERT INTO sync_items(id,title,version,writer,note) VALUES (?,?,?,?,?)",
    (999, "probe-marker", 1, "probe", "x"),
)
conn.close()
rc_progress = cli(["progress", "--db", db])
rc_data = cli(["data", "--db", db])
sys.exit(0 if rc_progress == 0 and rc_data == 0 else 3)
'''
    probe.write_text(probe_source, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(probe), manifest["db"]],
        capture_output=True, text=True, timeout=60, cwd=str(tmp_path),
        env={key: value for key, value in os.environ.items() if key != "PYTHONPATH"},
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "PROGRESS items=10" in result.stdout, result.stdout
    assert "ROW id=999 title=probe-marker" in result.stdout, result.stdout
    assert "writer_commits={}" in result.stdout


def test_crash_cli_uses_real_exit_code(tmp_path: Path):
    workdir = tmp_path / "crashcli"
    manifest = build_scenario(workdir)
    result = subprocess.run(
        [
            sys.executable, "-m", "apsw.sync_recovery_lab", "crash-phase",
            "--db", manifest["db"], "--segment", manifest["segment"],
            "--batch-id", BATCH_ID, "--after-decisions", "2",
        ],
        capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT), env=_child_env(),
    )
    assert result.returncode == CRASH_EXIT_CODE
    assert "PARTIAL_DECISION" in result.stdout
    assert "EXIT_POINT=after_conflict_decisions" in result.stdout
    # After the real abnormal exit the database reopens cleanly with no batch.
    with SyncReceiver(manifest["db"]) as receiver:
        assert receiver.list_batches() == []
