"""Structured trace of everything the reader does.

Every socket read, every stream addressing operation (``seek``/``tell``), and
every terminal disposition of a record is appended here.  Keeping the trace
separate from control flow means callers can both assert on it in tests and
feed it to a logger in production without changing the parsing logic.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import List, NamedTuple, Optional


class EventType(str, Enum):
    READ = "read"
    SEEK = "seek"
    TELL = "tell"
    WAIT = "wait"
    DELIVER = "deliver"
    REJECT = "reject"
    EOF = "eof"


class Event(NamedTuple):
    kind: EventType
    offset: int
    detail: str = ""
    nbytes: Optional[int] = None
    record_offset: Optional[int] = None
    version: Optional[int] = None

    def as_dict(self):
        return {
            "kind": self.kind.value,
            "offset": self.offset,
            "detail": self.detail,
            "nbytes": self.nbytes,
            "record_offset": self.record_offset,
            "version": self.version,
        }


@dataclass
class Journal:
    events: List[Event] = field(default_factory=list)

    def _add(self, kind, offset, detail="", nbytes=None,
             record_offset=None, version=None):
        event = Event(kind, offset, detail, nbytes, record_offset, version)
        self.events.append(event)
        return event

    def record_read(self, offset, nbytes):
        return self._add(EventType.READ, offset, "read", nbytes=nbytes)

    def record_seek(self, offset, whence_name, target):
        return self._add(EventType.SEEK, offset,
                         f"seek {whence_name} -> {target}")

    def record_tell(self, offset):
        return self._add(EventType.TELL, offset, "tell")

    def record_wait(self, offset, have, need, record_offset):
        return self._add(EventType.WAIT, offset, "wait",
                         nbytes=need - have, record_offset=record_offset)

    def record_deliver(self, record_offset, version, size):
        return self._add(EventType.DELIVER, record_offset, "deliver",
                         nbytes=size, record_offset=record_offset,
                         version=version)

    def record_reject(self, record_offset, version, size, reason):
        return self._add(EventType.REJECT, record_offset, reason,
                         nbytes=size, record_offset=record_offset,
                         version=version)

    def record_eof(self, offset, record_offset, reason):
        return self._add(EventType.EOF, offset, reason,
                         record_offset=record_offset)

    def kinds(self):
        return [event.kind for event in self.events]

    def of(self, kind):
        return [event for event in self.events if event.kind == kind]

    def clear(self):
        self.events.clear()
