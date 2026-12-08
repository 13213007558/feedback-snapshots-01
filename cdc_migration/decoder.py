"""Decode ``test_decoding`` logical stream messages into row changes.

``test_decoding`` emits one text line per WAL record, grouped by explicit
``BEGIN``/``COMMIT`` lines.  Only the ``orders`` workload table is decoded;
catalog noise and other relations are ignored.  A best-effort parser is used so
the receiver is robust to quoting in payload values.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

_BEGIN_RE = re.compile(r"^BEGIN\s+(?P<xid>\d+)(?:\s|$)")
_COMMIT_RE = re.compile(
    r"^COMMIT\s+(?P<xid>\d+)(?:\s|$).*?(?P<lsn>[0-9A-Fa-f]+/[0-9A-Fa-f]+)"
)
_TABLE_RE = re.compile(r"^table\s+(?P<table>[\w\.]+):\s*(?P<rest>.*)$")
_INSERT_RE = re.compile(r"^INSERT:\s*(?P<cols>.*)$")


def _split_top_level(text: str) -> List[str]:
    """Split whitespace separated ``k=v`` pairs, respecting quoted values."""
    parts: List[str] = []
    buf: List[str] = []
    in_quote = False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "'":
            # doubled single quote is an escaped quote
            if in_quote and i + 1 < len(text) and text[i + 1] == "'":
                buf.append("''")
                i += 2
                continue
            in_quote = not in_quote
            buf.append(ch)
        elif ch.isspace() and not in_quote:
            if buf:
                parts.append("".join(buf).strip())
                buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _parse_value(raw: str) -> Any:
    raw = raw.strip()
    if raw.lower() == "null":
        return None
    if len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'":
        return raw[1:-1].replace("''", "'")
    try:
        return int(raw)
    except ValueError:
        pass
    try:
        return float(raw)
    except ValueError:
        pass
    return raw


def _parse_columns(cols: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for pair in _split_top_level(cols):
        if "=" not in pair:
            continue
        key, value = pair.split("=", 1)
        out[key.strip()] = _parse_value(value)
    return out


@dataclass
class DecodedChange:
    op: str
    table: str
    seq: Optional[int]
    payload: Dict[str, Any]


@dataclass
class DecodedTransaction:
    xid: int
    changes: List[DecodedChange] = field(default_factory=list)
    begin_lsn: int = 0
    commit_lsn: int = 0


@dataclass
class StreamDecoder:
    """Stateful decoder fed one logical message at a time.

    Call :meth:`feed` with ``(data_start_lsn, text)``.  It returns a
    :class:`DecodedTransaction` exactly once, when its COMMIT line arrives.
    """

    target_table: str = "orders"
    _current: Optional[DecodedTransaction] = None

    def feed(self, data_start: int, text: str) -> Optional[DecodedTransaction]:
        text = (text or "").strip()
        begin = _BEGIN_RE.match(text)
        if begin:
            self._current = DecodedTransaction(
                xid=int(begin.group("xid")), begin_lsn=int(data_start)
            )
            return None

        commit = _COMMIT_RE.match(text)
        if commit:
            txn = self._current
            if txn is None:
                return None
            txn.commit_lsn = int(data_start)
            self._current = None
            # only surface transactions that actually touched our table
            return txn if txn.changes else None

        if self._current is None:
            return None

        table_match = _TABLE_RE.match(text)
        if not table_match:
            return None
        table = table_match.group("table").split(".")[-1]
        rest = table_match.group("rest")
        insert = _INSERT_RE.match(rest)
        if not insert or table != self.target_table:
            return None

        columns = _parse_columns(insert.group("cols"))
        seq = columns.get("seq")
        self._current.changes.append(
            DecodedChange(
                op="INSERT",
                table=table,
                seq=int(seq) if isinstance(seq, int) else None,
                payload=columns,
            )
        )
        return None
