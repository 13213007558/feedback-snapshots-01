import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cdc_migration.lsn import LSN, lsn_int, lsn_str
from cdc_migration.decoder import StreamDecoder


def test_lsn_roundtrip_and_ordering():
    assert lsn_str(0) == "0/00000000"
    value = (0x16 << 32) | 0xB3748
    text = lsn_str(value)
    assert text == "16/000B3748"
    assert lsn_int(text) == value
    assert LSN(text) == LSN(value)
    assert LSN(10) < LSN("0/0000000B")
    assert sorted([LSN(30), LSN(2), LSN(10)]) == [LSN(2), LSN(10), LSN(30)]
    assert hash(LSN("1/2")) == hash(LSN((1 << 32) + 2))


def test_decoder_groups_transaction_and_ignores_other_tables():
    dec = StreamDecoder(target_table="orders")
    assert dec.feed(0x100, "BEGIN 555") is None
    assert dec.feed(0x200,
                    "table public.orders: INSERT: seq=7 source='old' "
                    "marker='m-7'") is None
    assert dec.feed(0x300,
                    "table public.audit: INSERT: note='ignored, comma'") is None
    txn = dec.feed(0x400, "COMMIT 555 (at 0/00000400)")
    assert txn is not None
    assert txn.xid == 555
    assert len(txn.changes) == 1
    change = txn.changes[0]
    assert change.table == "orders"
    assert change.seq == 7
    assert change.payload["source"] == "old"
    assert txn.commit_lsn == 0x400


def test_decoder_handles_quoted_comma_and_null():
    dec = StreamDecoder(target_table="orders")
    dec.feed(0x10, "BEGIN 1")
    txn = None
    dec.feed(0x20,
             "table public.orders: INSERT: seq=1 note='a, b' val=null")
    txn = dec.feed(0x30, "COMMIT 1 (at 0/00000030)")
    payload = txn.changes[0].payload
    assert payload["note"] == "a, b"
    assert payload["val"] is None
