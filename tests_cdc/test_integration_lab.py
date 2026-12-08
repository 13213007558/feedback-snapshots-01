"""End-to-end cutover against two real PostgreSQL clusters.

This test only runs inside the batch Linux fixture, which exports the
``LAB_OLD_*`` / ``LAB_NEW_*`` coordinates and credentials.  Everywhere else it
skips, so the suite stays green on a host without PostgreSQL.

It asserts the full contract from the brief:

* continuous writes on both clusters, zero failed writes;
* an old-slot disconnect after read but before receipt;
* every committed transaction applied exactly once (no loss, no duplicate);
* redelivery is traceable and never re-applied;
* the old slot's last confirmed txn and new slot's first authoritative txn are
  reported with a gap-free sequence boundary;
* slot backlog returns to the stable range within two seconds of recovery.
"""

import os
import sys
import tempfile
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cdc_migration.journal import ReceiverJournal
from cdc_migration.orchestrator import MigrationOrchestrator
from cdc_migration.topology import Topology

REQUIRED = (
    "LAB_OLD_HOST", "LAB_OLD_PORT", "LAB_NEW_HOST", "LAB_NEW_PORT",
    "LAB_USER", "LAB_PASSWORD", "LAB_DB",
)


@pytest.mark.skipif(
    not all(os.environ.get(k) for k in REQUIRED),
    reason="LAB PostgreSQL fixture coordinates not present",
)
def test_full_cutover_over_two_real_clusters():
    topo = Topology.from_env()
    with tempfile.TemporaryDirectory() as state_dir:
        journal = ReceiverJournal(os.path.join(state_dir, "receiver.db"))
        try:
            orch = MigrationOrchestrator(
                topology=topo,
                journal=journal,
                state_dir=state_dir,
                rate_per_sec=25.0,
            )
            result = orch.execute(
                pre_cutover_writes=40,
                post_cutover_writes=40,
            )
        finally:
            journal.close()

    c = result.consistency

    # Zero failed writes while load containers keep committing.
    assert result.write_report["zero_failed"], result.write_report

    # Exact, gap-free, duplicate-free coverage across both clusters.
    assert c["contiguous_writes"]
    assert c["written_count"] >= 80
    assert c["missing"] == []
    assert c["unexpected"] == []
    assert not c["duplicate_application"]
    assert c["exact_match"]

    # The read-before-ack fault happened and the receiver recovered.
    old_stats = result.receiver_stats["old"]
    assert old_stats.faults >= 1
    assert old_stats.reconnects >= 2

    # Authoritative boundary is present and gap-free across old/new.
    boundary = result.boundary
    assert boundary["old_last"] is not None
    assert boundary["new_first"] is not None
    assert boundary["gap_free"]
    plan = result.plan.describe()
    assert plan["old_last_confirmed_commit_lsn"]
    assert plan["new_first_authoritative_commit_lsn"]
    assert (plan["first_authoritative_new_seq"]
            == plan["fence_seq"] + 1)

    # Backlog recovered into the stable range within the two-second window.
    assert c["backlog_settled_within_2s"], c
