"""SQLite evidence ledger for deliveries, settlements and business effects.

The ledger is the independent accounting source for the acceptance report.
Completion rows are keyed by the side-qualified business id, so a redelivery
of a retried old-segment task can never record a second successful effect.
"""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    business_id TEXT NOT NULL,
    side TEXT NOT NULL,
    batch_no INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    session_id TEXT NOT NULL,
    channel_number INTEGER NOT NULL,
    delivery_tag INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    redelivered INTEGER NOT NULL,
    received_at REAL NOT NULL,
    settled_at REAL,
    settlement TEXT,
    frame_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_deliveries_business ON deliveries(business_id);
CREATE INDEX IF NOT EXISTS idx_deliveries_session ON deliveries(session_id);

CREATE TABLE IF NOT EXISTS completions (
    business_id TEXT PRIMARY KEY,
    side TEXT NOT NULL,
    batch_no INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    recorded_at REAL NOT NULL,
    effect_attempts INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""


class CompletionLedger:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(self.path))
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def event(self, kind: str, **detail: Any) -> None:
        import json
        self._db.execute(
            'INSERT INTO events(at, kind, detail) VALUES (?, ?, ?)',
            (time.monotonic(), kind, json.dumps(detail, sort_keys=True, ensure_ascii=False)))
        self._db.commit()

    def record_delivery(self, *, business_id: str, side: str, batch_no: int, seq: int,
                        session_id: str, channel_number: int, delivery_tag: int,
                        attempt: int, redelivered: bool) -> int:
        cur = self._db.execute(
            'INSERT INTO deliveries(business_id, side, batch_no, seq, session_id, '
            'channel_number, delivery_tag, attempt, redelivered, received_at) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            (business_id, side, batch_no, seq, session_id, channel_number,
             delivery_tag, attempt, 1 if redelivered else 0, time.monotonic()))
        self._db.commit()
        return int(cur.lastrowid)

    def mark_settled(self, delivery_row_id: int, settlement: str,
                      frame: Optional[dict[str, Any]] = None) -> None:
        import json
        self._db.execute(
            'UPDATE deliveries SET settled_at=?, settlement=?, frame_json=? WHERE id=?',
            (time.monotonic(), settlement,
             json.dumps(frame or {}, sort_keys=True) if frame is not None else None,
             delivery_row_id))
        self._db.commit()

    def delivery_attempts(self, business_id: str) -> int:
        row = self._db.execute(
            'SELECT COALESCE(MAX(attempt), 0) AS n FROM deliveries WHERE business_id=?',
            (business_id,)).fetchone()
        return int(row['n'])

    def record_completion(self, *, business_id: str, side: str, batch_no: int,
                          seq: int) -> bool:
        """Record one business effect. Returns True only for the first effect."""
        now = time.monotonic()
        try:
            self._db.execute(
                'INSERT INTO completions(business_id, side, batch_no, seq, recorded_at) '
                'VALUES (?, ?, ?, ?, ?)',
                (business_id, side, batch_no, seq, now))
            self._db.commit()
            return True
        except sqlite3.IntegrityError:
            self._db.execute(
                'UPDATE completions SET effect_attempts=effect_attempts+1 WHERE business_id=?',
                (business_id,))
            self._db.commit()
            return False

    def completion_count(self, side: Optional[str] = None) -> int:
        if side is None:
            return int(self._db.execute('SELECT COUNT(*) AS n FROM completions').fetchone()['n'])
        return int(self._db.execute(
            'SELECT COUNT(*) AS n FROM completions WHERE side=?', (side,)).fetchone()['n'])

    def completion_keys(self, side: str) -> list[tuple[int, int]]:
        rows = self._db.execute(
            'SELECT batch_no, seq FROM completions WHERE side=? ORDER BY batch_no, seq',
            (side,)).fetchall()
        return [(int(r['batch_no']), int(r['seq'])) for r in rows]

    def delivery_rows(self, side: Optional[str] = None) -> list[sqlite3.Row]:
        if side is None:
            return list(self._db.execute('SELECT * FROM deliveries ORDER BY id'))
        return list(self._db.execute(
            'SELECT * FROM deliveries WHERE side=? ORDER BY id', (side,)))

    def settled_frames(self) -> list[sqlite3.Row]:
        return list(self._db.execute(
            "SELECT * FROM deliveries WHERE settlement IS NOT NULL ORDER BY id"))

    def event_rows(self) -> list[sqlite3.Row]:
        return list(self._db.execute('SELECT * FROM events ORDER BY id'))

    def stats(self) -> dict[str, Any]:
        rows = self.delivery_rows()
        stats: dict[str, Any] = {
            'deliveries': len(rows),
            'redelivered': sum(1 for r in rows if r['redelivered']),
            'acks': sum(1 for r in rows if r['settlement'] == 'ack'),
            'nacks': sum(1 for r in rows if r['settlement'] == 'nack'),
            'completions': self.completion_count(),
        }
        for side in ('old', 'new'):
            side_rows = [r for r in rows if r['side'] == side]
            stats[f'{side}_deliveries'] = len(side_rows)
            stats[f'{side}_redelivered'] = sum(1 for r in side_rows if r['redelivered'])
            stats[f'{side}_nacks'] = sum(1 for r in side_rows if r['settlement'] == 'nack')
            stats[f'{side}_completions'] = self.completion_count(side)
        return stats
