import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cdc_migration.journal import ReceiverJournal
from cdc_migration.lsn import lsn_str


def _rows(*seqs):
    return [
        {"seq": s, "op": "INSERT", "table": "orders",
         "payload": {"seq": s, "marker": f"m-{s}"}}
        for s in seqs
    ]


def test_apply_is_atomic_and_idempotent(tmp_path):
    j = ReceiverJournal(str(tmp_path / "j.db"))
    result = j.apply_transaction("old", 0x400, 0x100, 555, _rows(1, 2, 3))
    assert result.applied is True
    assert result.flush_lsn == 0x400
    assert j.applied_count("old") == 3

    # Redelivery of the same commit LSN must not re-apply.
    again = j.apply_transaction("old", 0x400, 0x100, 555, _rows(1, 2, 3),
                                observed_lsn=0x410)
    assert again.applied is False
    assert again.redelivered_rows == 3
    assert j.applied_count("old") == 3
    assert j.redelivery_count() == 1
    redel = j.redeliveries()[0]
    assert redel["commit_lsn"] == 0x400
    assert redel["observed_lsn"] == 0x410
    j.close()


def test_journal_persists_across_reopen(tmp_path):
    path = str(tmp_path / "j.db")
    j = ReceiverJournal(path)
    j.apply_transaction("new", 0x900, 0x800, 10, _rows(40, 41))
    j.record_slot_advance("slot_new", "new", 0x900, 0x900, 10, 41)
    j.close()

    reopened = ReceiverJournal(path)
    assert reopened.applied_count("new") == 2
    assert reopened.get_confirmed_flush("slot_new") == 0x900
    # A reconnect re-presents commit 0x900 and is de-duped.
    assert reopened.has_transaction("new", 0x900)
    reopened.close()


def test_slot_advance_is_monotonic(tmp_path):
    j = ReceiverJournal(str(tmp_path / "j.db"))
    j.record_slot_advance("slot", "old", 0x500, 0x500, 1, 5)
    with pytest.raises(ValueError):
        j.record_slot_advance("slot", "old", 0x400, 0x400, 1, 4)
    assert j.get_confirmed_flush("slot") == 0x500
    j.close()


def test_boundary_is_gap_free(tmp_path):
    j = ReceiverJournal(str(tmp_path / "j.db"))
    j.record_cutover_fence(fence_seq=3, old_slot="s_old", new_slot="s_new")
    j.apply_transaction("old", 0x300, 0x100, 1, _rows(1, 2, 3))
    j.apply_transaction("new", 0x200, 0x100, 9, _rows(4, 5))
    boundary = j.resolve_boundary()
    assert boundary["fence_seq"] == 3
    assert boundary["old_max_seq"] == 3
    assert boundary["new_min_seq"] == 4
    assert boundary["gap_free"] is True
    j.close()
