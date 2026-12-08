"""End-to-end orchestration driven by two in-memory fake clusters.

This exercises the threading, continuous-write, cutover-fence and boundary
resolution logic of MigrationOrchestrator without real PostgreSQL.  The real
two-server behaviour is covered separately by test_integration_lab.
"""

import os
import sys

import psycopg2

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cdc_migration.orchestrator as orch_mod
import cdc_migration.receiver as recv_mod
import cdc_migration.writer as writer_mod
from cdc_migration.journal import ReceiverJournal
from cdc_migration.orchestrator import MigrationOrchestrator
from cdc_migration.topology import Topology, Server
from tests_cdc.fake_pg import FakeBackend, FakeReplicationConnection


class FakePool:
    def __init__(self):
        self.backends = {"old": FakeBackend(), "new": FakeBackend()}
        self.writer_rows = {"old": [], "new": []}

    def connect(self, dsn, **kwargs):
        source = "old" if "host=old" in dsn else "new"
        if kwargs.get("connection_factory") is not None:
            return FakeReplicationConnection(self.backends[source])
        return FakeWriterConnection(self, source)


class FakeWriterCursor:
    def __init__(self, pool, source):
        self.pool, self.source = pool, source
        self._xid = 0

    def execute(self, query, params=None):
        q = query.strip()
        if q.startswith("CREATE TABLE"):
            return
        if q.startswith("INSERT"):
            seq = params[0]
            self.pool.writer_rows[self.source].append(seq)
            backend = self.pool.backends[self.source]
            slot = f"s_{self.source}"
            self._xid += 1
            lsn_base = 0x1000 + seq * 0x1000
            backend.emit_transaction(slot, lsn_base, 1000 + seq, [seq])
        elif q.startswith("SELECT txid_current"):
            self._result = (self._xid,)

    def fetchone(self):
        return getattr(self, "_result", (0,))


class FakeWriterConnection:
    def __init__(self, pool, source):
        self.pool, self.source = pool, source
        self.closed = False
        self.autocommit = False

    def cursor(self):
        return FakeWriterCursor(self.pool, self.source)

    def commit(self):
        pass

    def close(self):
        self.closed = True


def _topo():
    common = dict(dbname="d", user="u", password="p")
    old = Server("old", "old", 1, slot="s_old", **common)
    new = Server("new", "new", 1, slot="s_new", **common)
    return Topology(old=old, new=new)


def test_full_orchestration_cutover(tmp_path, monkeypatch):
    topo = _topo()
    pool = FakePool()

    # Pre-create the slots the orchestrator expects.
    for source in ("old", "new"):
        conn = FakeReplicationConnection(pool.backends[source])
        conn.cursor().create_replication_slot(f"s_{source}", output_plugin="t")

    monkeypatch.setattr(recv_mod.psycopg2, "connect", pool.connect)
    monkeypatch.setattr(writer_mod.psycopg2, "connect", pool.connect)
    # Backlog reads against the fake report an already-stable zero lag.
    monkeypatch.setattr(orch_mod, "slot_lag",
                        lambda server, slot: {"lag_bytes": 0, "active": True})

    journal = ReceiverJournal(str(tmp_path / "j.db"))
    orch = MigrationOrchestrator(
        topology=topo, journal=journal, state_dir=str(tmp_path),
        rate_per_sec=200.0, stable_lag_bytes=1_048_576)
    result = orch.execute(pre_cutover_writes=20, post_cutover_writes=20,
                          drain_idle_rounds=2)

    c = result.consistency
    assert result.write_report["zero_failed"], result.write_report
    assert c["written_count"] >= 40
    assert c["exact_match"]
    assert not c["duplicate_application"]
    assert c["missing"] == [] and c["unexpected"] == []
    assert result.boundary["gap_free"]
    assert result.receiver_stats["old"].faults == 1
    # Old cluster owns the low seqs, new cluster owns the rest.
    assert pool.writer_rows["old"] == list(
        range(1, max(pool.writer_rows["old"]) + 1))
    journal.close()
