import os
import sys

import psycopg2

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cdc_migration.receiver as receiver_mod
from cdc_migration.journal import ReceiverJournal
from cdc_migration.receiver import LogicalReceiver, ReceiverConfig
from cdc_migration.topology import Server
from tests_cdc.fake_pg import FakeBackend


def _server():
    return Server(
        name="old", host="x", port=1, dbname="d", user="u",
        password="p", slot="s_old")


def _patch_connect(monkeypatch, backend):
    monkeypatch.setattr(
        receiver_mod.psycopg2, "connect",
        lambda *a, **k: backend.make_connection(*a, **k))


def test_receiver_applies_then_acks_only_durable_lsn(tmp_path, monkeypatch):
    backend = FakeBackend()
    conn = backend.make_connection()
    conn.cursor().create_replication_slot("s_old", output_plugin="t")
    backend.emit_transaction("s_old", base_lsn=0x1000, xid=100,
                             seq_values=[1, 2])

    _patch_connect(monkeypatch, backend)
    journal = ReceiverJournal(str(tmp_path / "j.db"))
    recv = LogicalReceiver(ReceiverConfig(
        server=_server(), slot="s_old", journal=journal, source="old",
        poll_timeout=0.01, idle_rounds_to_stop=2))
    stats = recv.run(ensure_slot=False)

    assert stats.applied_rows == 2
    # Slot advanced exactly to the durable commit LSN, never past it. BEGIN at
    # 0x1000, two INSERTs at 0x1100/0x1200, COMMIT at 0x1300.
    assert backend.slots["s_old"].confirmed_flush == 0x1300
    assert journal.distinct_seqs() == 2
    journal.close()


def test_fault_after_read_redelivers_without_duplicate(tmp_path, monkeypatch):
    backend = FakeBackend()
    conn = backend.make_connection()
    conn.cursor().create_replication_slot("s_old", output_plugin="t")
    # Two transactions; the first read triggers the disconnect.
    first_commit = backend.emit_transaction(
        "s_old", base_lsn=0x1000, xid=100, seq_values=[1])
    second_commit = backend.emit_transaction(
        "s_old", base_lsn=0x5000, xid=101, seq_values=[2, 3])

    _patch_connect(monkeypatch, backend)
    journal = ReceiverJournal(str(tmp_path / "j.db"))

    calls = {"n": 0}

    def fault(source, seq):
        calls["n"] += 1

    recv = LogicalReceiver(ReceiverConfig(
        server=_server(), slot="s_old", journal=journal, source="old",
        poll_timeout=0.01, fault_after_read=fault, fault_budget=1,
        idle_rounds_to_stop=2))
    stats = recv.run(ensure_slot=False)

    # Fault fired, a reconnect happened, all three rows applied exactly once.
    assert calls["n"] == 1
    assert stats.faults == 1
    assert stats.reconnects >= 2
    assert stats.applied_rows == 3
    assert journal.distinct_seqs() == 3
    # Because the disconnect happened before any durable journal write, the
    # faulted transaction was applied exactly once on replay (no duplicate).
    assert journal.redelivery_count() == 0
    # Slot never advanced beyond the last durable commit.
    assert backend.slots["s_old"].confirmed_flush == second_commit
    journal.close()


def test_ack_lost_after_journal_is_deduped(tmp_path, monkeypatch):
    """If feedback is lost *after* the journal commit, the retained change is
    replayed and must be de-duplicated (the traceable redelivery path)."""
    backend = FakeBackend()
    conn = backend.make_connection()
    conn.cursor().create_replication_slot("s_old", output_plugin="t")
    commit_lsn = backend.emit_transaction(
        "s_old", base_lsn=0x1000, xid=100, seq_values=[1, 2])

    _patch_connect(monkeypatch, backend)
    journal = ReceiverJournal(str(tmp_path / "j.db"))

    # Journal the transaction without acknowledging the slot, then start a
    # fresh receiver that replays the still-retained WAL.
    journal.apply_transaction(
        source="old", commit_lsn=commit_lsn, first_change_lsn=0x1000,
        xid=100,
        rows=[{"seq": s, "op": "INSERT", "table": "orders",
               "payload": {"seq": s}} for s in (1, 2)])

    recv = LogicalReceiver(ReceiverConfig(
        server=_server(), slot="s_old", journal=journal, source="old",
        poll_timeout=0.01, idle_rounds_to_stop=2))
    stats = recv.run(ensure_slot=False)

    assert stats.applied_rows == 0
    assert stats.redelivered_transactions == 1
    assert journal.distinct_seqs() == 2          # no duplicate application
    assert journal.redelivery_count() == 1       # redelivery is traceable
    assert backend.slots["s_old"].confirmed_flush == commit_lsn
    journal.close()


def test_reconnect_resumes_from_journal_checkpoint(tmp_path, monkeypatch):
    backend = FakeBackend()
    conn = backend.make_connection()
    conn.cursor().create_replication_slot("s_old", output_plugin="t")
    backend.emit_transaction("s_old", 0x1000, 100, [1])
    backend.emit_transaction("s_old", 0x5000, 101, [2])

    _patch_connect(monkeypatch, backend)
    path = str(tmp_path / "j.db")

    journal = ReceiverJournal(path)
    recv1 = LogicalReceiver(ReceiverConfig(
        server=_server(), slot="s_old", journal=journal, source="old",
        poll_timeout=0.01, idle_rounds_to_stop=2))
    recv1.run(ensure_slot=False)
    flush_after = backend.slots["s_old"].confirmed_flush
    journal.close()

    # New process: journal remembers the checkpoint; slot retained position
    # matches, so nothing is re-applied.
    journal2 = ReceiverJournal(path)
    recv2 = LogicalReceiver(ReceiverConfig(
        server=_server(), slot="s_old", journal=journal2, source="old",
        poll_timeout=0.01, idle_rounds_to_stop=2))
    stats2 = recv2.run(ensure_slot=False)
    assert stats2.applied_rows == 0
    assert journal2.distinct_seqs() == 2
    assert backend.slots["s_old"].confirmed_flush == flush_after
    journal2.close()
