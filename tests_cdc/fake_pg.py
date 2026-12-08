"""In-memory fake of the psycopg2 logical replication protocol.

It models the behaviour the receiver relies on, without a real server:

* a slot retains every WAL message whose LSN is >= its confirmed_flush LSN;
* ``send_feedback(flush_lsn=...)`` only ever moves confirmed_flush forward;
* on reconnect, ``start_replication`` replays all retained messages;
* ``read_message`` returns None when the retained stream is drained;
* a disconnect raises OperationalError / InterfaceError like a dropped socket.

This makes the crash-window and idempotency guarantees testable with no
PostgreSQL, while a separate test exercises the real protocol in the lab.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

import psycopg2


@dataclass
class FakeMessage:
    data_start: int
    payload: str
    wal_end: int = 0


class FakeReplicationCursor:
    def __init__(self, backend: "FakeBackend", slot: str):
        self.backend = backend
        self.slot = slot
        self._stream: List[FakeMessage] = []
        self._pos = 0
        self.closed = False
        self.write_lsn = 0
        self.flush_lsn = 0
        self.apply_lsn = 0
        self.wal_end = 0

    # slot management (called on a fresh cursor) ---------------------------

    def create_replication_slot(self, slot_name, slot_type=None,
                                output_plugin=None):
        if slot_name in self.backend.slots:
            raise psycopg2.errors.DuplicateObject("slot exists")
        self.backend.slots[slot_name] = FakeSlot(slot_name)

    # streaming -------------------------------------------------------------

    def start_replication(self, slot_name=None, slot_type=None, start_lsn=0,
                          timeline=0, options=None, decode=False,
                          status_interval=10):
        slot = self.backend.slots[slot_name]
        self.slot = slot_name
        # The receiver resumes from its durable journal checkpoint; the slot's
        # own confirmed flush is the lower bound it can never move before.
        self._resume_lsn = max(int(start_lsn), slot.confirmed_flush)
        self._pos = 0

    def read_message(self):
        if self.closed:
            raise psycopg2.InterfaceError("cursor closed")
        if self.backend.fail_next_read:
            self.backend.fail_next_read = False
            raise psycopg2.OperationalError(
                "injected short disconnect after read, before receipt")
        slot = self.backend.slots[self.slot]
        retained = [
            FakeMessage(lsn, text)
            for lsn, text in slot.wal
            if lsn >= self._resume_lsn
        ]
        if self._pos >= len(retained):
            return None
        msg = retained[self._pos]
        self._pos += 1
        return msg

    def send_feedback(self, write_lsn=0, flush_lsn=0, apply_lsn=0,
                      reply=False, force=False):
        slot = self.backend.slots[self.slot]
        # Monotonic, exactly like libpq/the server.
        if flush_lsn > slot.confirmed_flush:
            slot.confirmed_flush = flush_lsn
        self.write_lsn = max(self.write_lsn, write_lsn)
        self.flush_lsn = max(self.flush_lsn, flush_lsn)
        self.apply_lsn = max(self.apply_lsn, apply_lsn)

    def close(self):
        self.closed = True


class FakeReplicationConnection:
    def __init__(self, backend: "FakeBackend", *args, **kwargs):
        self.backend = backend
        self.closed = False

    def cursor(self):
        return FakeReplicationCursor(self.backend, slot="<none>")

    def commit(self):
        pass

    def close(self):
        self.closed = True


@dataclass
class FakeSlot:
    name: str
    confirmed_flush: int = 0
    wal: List[tuple] = None  # list[(lsn, text)]

    def __post_init__(self):
        if self.wal is None:
            self.wal = []


class FakeBackend:
    """Shared backend a receiver connects to repeatedly."""

    def __init__(self):
        self.slots: Dict[str, FakeSlot] = {}
        self.fail_next_read = False

    def make_connection(self, *args, **kwargs):
        return FakeReplicationConnection(self, *args, **kwargs)

    def emit(self, slot: str, lsn: int, text: str):
        self.slots[slot].wal.append((lsn, text))

    def emit_transaction(self, slot: str, base_lsn: int, xid: int,
                         seq_values: List[int], step: int = 0x100):
        """Emit BEGIN/INSERT.../COMMIT lines like test_decoding."""
        begin_lsn = base_lsn
        self.emit(slot, begin_lsn, f"BEGIN {xid}")
        lsn = begin_lsn + step
        for seq in seq_values:
            self.emit(
                slot, lsn,
                f"table public.orders: INSERT: seq={seq} "
                f"source='old' marker='m-{seq}'")
            lsn += step
        commit_lsn = lsn
        self.emit(slot, commit_lsn, f"COMMIT {xid} (at {_fmt(commit_lsn)})")
        return commit_lsn


def _fmt(lsn: int) -> str:
    return f"{lsn >> 32 & 0xFFFFFFFF:X}/{lsn & 0xFFFFFFFF:08X}"
